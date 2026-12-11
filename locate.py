#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""MAC -> AP 定位（AOS8 Cluster UAC/AAC 控制转发分离 + L2/L3 双表 + Bridge/Tunnel 转发模式感知）。

v4.0.0 Aruba 无线专家级重构:
  * Cluster 成员自动发现: 登录首台可达 MD 后通过 `show lc-cluster group-membership` 自动发现集群其余节点，
    彻底消除"只填 1 台 MD IP 导致锚定在其它 UAC/AAC 的在线终端被误判 NOT_FOUND 离线"的现网痛点。
  * UAC / AAC 真分离对账: AAC 命中 L2 `Association Table` / `station-table` 时，不再误把 AAC 当作无 IP 的 UAC；
    继续跨集群检索持有真实 IPv4 / Role / Datapath Session 的主用 UAC（剔除 S-UAC 备机代理阴影行）。
  * VAP 转发模式 (Tunnel / Decrypt-Tunnel / Bridge / Split-Tunnel) 感知:
    从 `show ap bss-table` 提取 `fm` 列；Bridge 本地桥接 SSID 下 AC 无 L3 user-table 属正常架构，绝不误报 DHCP 故障！
  * 会话池复用 (`ArubaSessionPool`): 同一台 AC 在定位 → AP 路由 → AP 状态校验全程仅 login 一次。
"""
import argparse
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from aruba_ro import (ArubaSessionPool, ArubaError, ArubaAuthError,  # noqa: E402
                      EmptyResponse, save_raw)

IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
IPV4_FIND_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")

FM_MAP = {
    "T": "Tunnel",
    "D": "Decrypt-Tunnel",
    "B": "Bridge",
    "S": "Split-Tunnel",
}


def log(msg):
    print("[%s] %s" % (time.strftime("%H:%M:%S"), msg), flush=True)


def norm_mac(s):
    """接受 aa:bb:.. / aa-bb-.. / aabb.ccdd.eeff / 裸12位hex -> 小写冒号格式。"""
    h = re.sub(r"[^0-9a-fA-F]", "", s or "")
    if len(h) != 12:
        raise ValueError("MAC %r 无法归一化: 需要 12 位 hex" % s)
    h = h.lower()
    return ":".join(h[i:i + 2] for i in range(0, 12, 2))


def _is_valid_unicast_ipv4(ip):
    if not ip or not IPV4_RE.match(ip):
        return False
    parts = [int(x) for x in ip.split(".")]
    if any(p > 255 for p in parts):
        return False
    if parts[0] in (0, 127) or parts[0] >= 224:
        return False
    return True


def _discover_cluster_peers(c):
    """只读执行 show lc-cluster group-membership，提取集群内全部控制器 IPv4 地址。"""
    peers = []
    try:
        r = c.run("show lc-cluster group-membership")
    except ArubaError:
        return []
    candidates = []
    for rows in r.tables.values():
        for row in rows or []:
            if not isinstance(row, dict):
                continue
            for k, v in row.items():
                if v and re.search(r"ip|addr|peer|node|member", str(k), re.I):
                    for m in IPV4_FIND_RE.findall(str(v)):
                        candidates.append(m)
            # 若列名不规范，扫描整行文本中的 IPv4（排除掩码 255.x）
            for v in row.values():
                if v:
                    for m in IPV4_FIND_RE.findall(str(v)):
                        candidates.append(m)
    for line in r.text_lines():
        if re.search(r"connected|leader|member|self|uac|aac|peer|node\s+ip", line, re.I):
            for m in IPV4_FIND_RE.findall(line):
                candidates.append(m)
    seen = set()
    for ip in candidates:
        if _is_valid_unicast_ipv4(ip) and ip not in seen:
            seen.add(ip)
            peers.append(ip)
    return peers


def _is_standby_user_row(u):
    """识别 AOS8 Cluster S-UAC 备机镜像行（Flags 或 Type 含 Standby 'S' 标记）。"""
    utype = str(u.get("Type") or u.get("Flags") or "").strip()
    # AOS8 user-table Type 列常见如 'LW' (Local Wireless), 'SW' (Standby Wireless), '(S)' 等
    if re.search(r"\bstandby\b|\(s\)", utype, re.I):
        return True
    if re.match(r"^S[A-Z]*$", utype) and "WIRELESS" not in utype.upper():
        return True
    return False


def _score_user_row(u):
    """对同一终端在多台 AC 上的 user-table 表项打分，精准选出主用 UAC (Active UAC + IPv4)。"""
    ip = (u.get("IP") or "").strip()
    has_v4 = bool(_is_valid_unicast_ipv4(ip))
    has_v6 = bool(ip and ":" in ip)
    standby = _is_standby_user_row(u)
    has_role = bool((u.get("Role") or "").strip())
    return (
        1 if not standby else 0,
        2 if has_v4 else (1 if has_v6 else 0),
        1 if has_role else 0,
    )


def _pick_primary_user(urows):
    """同一 MAC 在 user-table 常有 IPv4 + fe80:: 两行（或主备行），优先选非备机有效 IPv4 行。"""
    if not urows:
        return None, False, []
    ips = []
    for u in urows:
        ip = (u.get("IP") or "").strip()
        if ip and ip not in ips:
            ips.append(ip)
    ranked = sorted(urows, key=_score_user_row, reverse=True)
    best = ranked[0]
    has_v4 = any(_is_valid_unicast_ipv4((u.get("IP") or "").strip()) for u in urows)
    return best, has_v4, ips


def _wireless_from_user(u, mac):
    """user-table 形态的行 -> assoc 形态。非无线/无 AP 返回 None。"""
    ut = (u.get("User Type") or "").upper()
    ap_name = (u.get("AP name") or "").strip()
    if ut and ut != "WIRELESS":
        return None
    if not ap_name or ap_name.lower() in ("n/a", "none", "-"):
        return None
    ebp = (u.get("Essid/Bssid/Phy") or "").split("/")
    return {"mac": mac, "Name": ap_name,
            "bssid": ebp[1].strip().lower() if len(ebp) > 1 else None,
            "essid": ebp[0].strip() if ebp else None,
            "phy": ebp[2].strip() if len(ebp) > 2 else None,
            "assoc. time": u.get("Age(d:h:m)"),
            "_shape": "user-table"}


def _query_user_mac_fast(c, mac):
    """单命令快速探测 `show user mac <MAC>`: 同时提取 Association Table (L2) 与 Users (L3)。"""
    try:
        r = c.run("show user mac %s" % mac)
    except EmptyResponse:
        return [], [], None
    assoc_rows = []
    user_rows = []
    for x in r.table("Association Table", required=False):
        try:
            if norm_mac(x.get("mac") or "") == mac:
                assoc_rows.append(x)
        except ValueError:
            continue
    for u in r.table("Users", required=False):
        try:
            if norm_mac(u.get("MAC") or "") == mac:
                user_rows.append(u)
                if not assoc_rows:
                    a = _wireless_from_user(u, mac)
                    if a:
                        assoc_rows.append(a)
        except ValueError:
            continue
    # 某些 AOS8 小版本 show user mac 返回其它表名但含 IP / Role / MAC 列（严格跳过 '... Stats' 统计键值表）
    if not user_rows and not assoc_rows:
        for tname, trows in r.tables.items():
            if tname in ("Association Table", "Users") or str(tname).strip().lower().endswith("stats"):
                continue
            for row in trows or []:
                if not isinstance(row, dict):
                    continue
                mraw = row.get("MAC") or row.get("mac") or ""
                try:
                    if mraw and norm_mac(mraw) == mac:
                        if "IP" in row or "Role" in row:
                            user_rows.append(row)
                            a = _wireless_from_user(row, mac)
                            if a:
                                assoc_rows.append(a)
                        elif row.get("Name") or row.get("AP name"):
                            assoc_rows.append(row)
                except ValueError:
                    continue
    return assoc_rows, user_rows, r


def _user_row_full(c, mac):
    """全量 user-table 客户端过滤兜底。返回 (行列表, Result)。"""
    r = c.run("show user-table")
    rows = []
    for x in r.table("Users", required=False):
        try:
            if norm_mac(x.get("MAC") or "") == mac:
                rows.append(x)
        except ValueError:
            continue
    return rows, r


def _station_by_mac(c, mac):
    """L2 视图: show station-table 客户端过滤(抓 Tunnel 下 DHCP 失败或 Bridge 本地转发终端)。"""
    try:
        r = c.run("show station-table")
    except ArubaError:
        return [], None
    matched = []
    for _tname, trows in r.tables.items():
        for x in trows or []:
            if not isinstance(x, dict):
                continue
            mval = (x.get("MAC") or x.get("mac") or x.get("Station MAC") or "").strip()
            try:
                if mval and norm_mac(mval) == mac:
                    matched.append(x)
            except ValueError:
                continue
    return matched, r


def _assoc_from_station(st, mac):
    ap_name = (st.get("AP name") or st.get("AP Name") or st.get("Name") or "").strip()
    if not ap_name:
        return None
    bssid = (st.get("BSSID") or st.get("bssid") or "").strip().lower() or None
    essid = (st.get("Essid") or st.get("ESSID") or st.get("essid") or "").strip() or None
    phy = (st.get("Phy") or st.get("PHY") or st.get("phy") or "").strip() or None
    uac_hint = (st.get("UAC") or st.get("User Anchor") or "").strip() or None
    return {"mac": mac, "Name": ap_name, "bssid": bssid, "essid": essid,
            "phy": phy, "assoc. time": st.get("Age(d:h:m)") or st.get("assoc. time"),
            "role": st.get("Role"), "vlan": st.get("Vlan") or st.get("VLAN"),
            "uac_hint": uac_hint, "_shape": "station-table"}


def _ap_db_row(c, ap_name, require_up=True):
    """查询 ap database。require_up=True 时严格剔除 Status=Down 的历史残留幽灵记录，防止误判旧控制器为 AAC！"""
    r = c.run("show ap database")
    candidates = [x for x in r.table("AP Database", required=False)
                  if x.get("Name") == ap_name]
    if require_up:
        candidates = [
            x for x in candidates
            if str(x.get("Status") or "").strip().lower().startswith("up")
        ]
    if not candidates:
        return None, r

    def _db_rank(row):
        st = str(row.get("Status") or "").strip().lower()
        flags = str(row.get("Flags") or "").strip()
        is_up = 1 if st.startswith("up") else 0
        # Flags 含 'S' (Standby) 的优先级低于主用 AAC
        is_active = 0 if ("S" in flags and "2" in flags) else 1
        has_sw = 1 if _is_valid_unicast_ipv4(str(row.get("Switch IP") or "").strip()) else 0
        return (is_up, is_active, has_sw)

    candidates.sort(key=_db_rank, reverse=True)
    return candidates[0], r


def _active_ap_and_bss(c, ap_name, bssid=None):
    """优先使用单 AP 快速查询 `show ap active ap-name <AP>` + `show ap bss-table ap-name <AP>`，
    并同时从 Cluster Role / cluster 列提取权威 Active AAC IP（如 'U (AAC=192.0.2.5)' -> '192.0.2.5'）。"""
    from collect import parse_active_ap, parse_bss_rows
    from aruba_ro import validate_cli_arg
    safe_ap = validate_cli_arg(ap_name, "AP名称", allow_space=True)
    ap_info = None
    r = None
    try:
        r_fast = c.run("show ap active ap-name %s" % safe_ap)
        r = r_fast
        for x in r_fast.table("Active AP Table", required=False):
            if x.get("Name") == ap_name:
                ap_info = parse_active_ap(x, current_host=c.host)
                break
    except ArubaError:
        pass
    if ap_info is None:
        r = c.run("show ap active")
        for x in r.table("Active AP Table", required=False):
            if x.get("Name") == ap_name:
                ap_info = parse_active_ap(x, current_host=c.host)
                break
    bss_map = {}
    try:
        rb = c.run("show ap bss-table ap-name %s" % safe_ap)
        bss_map = parse_bss_rows(rb.table("Aruba AP BSS Table", required=False), current_host=c.host)
    except ArubaError:
        pass
    bss_entry = bss_map.get((bssid or "").lower()) if bssid else None
    if not bss_entry and len(bss_map) == 1:
        bss_entry = list(bss_map.values())[0]
    if ap_info is not None and not ap_info.get("aac_ip"):
        for b in ([bss_entry] if bss_entry else []) + list(bss_map.values()):
            if b and b.get("aac_ip"):
                ap_info["aac_ip"] = b["aac_ip"]
                break
    return ap_info, bss_entry, r


def _assoc_age_s(a):
    t = str((a or {}).get("assoc. time") or "").strip()
    m = re.match(r"^(\d+):(\d+):(\d+)$", t)
    if m:
        d, h, mi = (int(x) for x in m.groups())
        return d * 86400 + h * 3600 + mi * 60
    parts = re.findall(r"(\d+)\s*([dhms])", t, re.I)
    mult = {"d": 86400, "h": 3600, "m": 60, "s": 1}
    return sum(int(v) * mult[u.lower()] for v, u in parts) if parts else (1 << 30)


def locate(hosts, user, password, mac, port=None, timeout=30, outdir=None,
           logger=None, verify_tls=False, auto_cluster=True):
    """跨集群 L2(AAC) + L3(UAC) 双平面精准定位，支持自动发现 Cluster 成员与 Bridge/Tunnel 识别。"""
    _log = logger or log
    mac = norm_mac(mac)
    seed_hosts = []
    for h in hosts:
        hs = (h or "").strip()
        if hs and hs not in seed_hosts:
            seed_hosts.append(hs)

    out = {"mac": mac, "queried": [], "hits": [], "found": False,
           "auto_discovered_hosts": [],
           "l2_only_dhcp_fault": False, "bridge_mode_l2_only": False,
           "forwarding_mode": None, "uac_host": None, "aac_host": None,
           "command_audit": [], "ts": time.strftime("%Y-%m-%d %H:%M:%S")}
    tag_i = 0

    def _dump(res):
        nonlocal tag_i
        if outdir and res is not None:
            save_raw(os.path.join(outdir, "locate_%02d.json" % tag_i), res)
            tag_i += 1

    with ArubaSessionPool(user, password, port=port, timeout=timeout,
                          verify_tls=verify_tls) as pool:
        search_hosts = list(seed_hosts)
        cluster_checked = False
        pending_full_scan = []  # [(host, q_dict)] — Stage 1 快速探测未命中节点，按需进入 Stage 2 兜底
        idx = 0
        # ---- Stage 1: 全集群轻量级 `show user mac <MAC>` 快速扫描 (~70-150ms/节点) ----
        while idx < len(search_hosts):
            host = search_hosts[idx]
            idx += 1
            q = {"host": host, "auto_discovered": host not in seed_hosts}
            out["queried"].append(q)
            try:
                c = pool.get(host, stage="定位")
            except Exception as e:
                q["error"] = "%s: %s" % (type(e).__name__, str(e)[:200])
                _log("%s 登录失败: %s" % (host, q["error"]))
                continue
            q["port"] = c.port

            # 首台可达 AC 自动探测 Cluster 成员，防止漏查其它 UAC/AAC 节点
            if auto_cluster and not cluster_checked:
                cluster_checked = True
                peers = _discover_cluster_peers(c)
                new_peers = [p for p in peers if p not in search_hosts]
                if new_peers:
                    search_hosts.extend(new_peers)
                    out["auto_discovered_hosts"].extend(new_peers)
                    _log("Cluster 自动发现其余成员节点: %s" % ", ".join(new_peers))

            try:
                assoc, fast_urows, r = _query_user_mac_fast(c, mac)
                _dump(r)
                urows = list(fast_urows)
                full_checked = False
                # AOS 8.13 等版本在 UAC 上 show user mac 命中 Association Table 但不返回 Users 表：
                # 仅在已命中 assoc 的节点立即补查一次本机 user-table 获取 IP/Role，避免无谓拉取其余空节点万行大表！
                if assoc and not urows:
                    full_checked = True
                    try:
                        full_urows, ur = _user_row_full(c, mac)
                        _dump(ur)
                        urows = full_urows
                    except ArubaError as e:
                        q["user_table_note"] = str(e)[:120]

                primary_u, has_v4, ips = _pick_primary_user(urows)
                if not assoc and primary_u:
                    a = _wireless_from_user(primary_u, mac)
                    if a:
                        assoc = [a]

                if assoc:
                    is_standby = bool(primary_u and _is_standby_user_row(primary_u))
                    hit = {
                        "host": host, "port": c.port, "kind": "wireless",
                        "assoc": assoc, "user": primary_u, "user_rows": urows,
                        "has_l3_user": bool(urows), "is_standby_uac": is_standby,
                        "has_ipv4": has_v4, "ips": ips,
                    }
                    out["hits"].append(hit)
                    q["found"] = True
                    _log("%s: 命中无线关联 (AP=%s, L3表项=%s, IPv4=%s%s)" % (
                        host, assoc[0].get("Name"),
                        "有" if urows else "无(纯AAC或L2关联)",
                        "有" if has_v4 else "无",
                        ", S-UAC备机" if is_standby else ""))
                elif urows:
                    out["hits"].append({
                        "host": host, "port": c.port, "kind": "non_wireless",
                        "user": primary_u, "user_rows": urows,
                        "has_l3_user": True,
                        "is_standby_uac": bool(primary_u and _is_standby_user_row(primary_u)),
                        "has_ipv4": has_v4, "ips": ips,
                    })
                    q["found"] = "non_wireless"
                    _log("%s: user-table 有该 MAC 但无无线关联 (Type=%s)" % (
                        host, (primary_u or {}).get("User Type")))
                else:
                    pending_full_scan.append((host, q, full_checked))
            except Exception as e:
                q["error"] = "%s: %s" % (type(e).__name__, str(e)[:200])
                _log("%s 查询失败: %s" % (host, q["error"]))
            finally:
                pool.flush_audit(host, "定位")

        # ---- Stage 2: 仅当 Stage 1 未同时集齐「无线 L2 关联 + 主用 UAC IPv4 表项」时，才对未命中节点做全量表兜底 ----
        has_stage1_assoc = any(h["kind"] in ("wireless", "l2_only") for h in out["hits"])
        has_stage1_active_v4 = any(
            h.get("has_ipv4") and not h.get("is_standby_uac") for h in out["hits"]
        )
        if pending_full_scan and not (has_stage1_assoc and has_stage1_active_v4):
            for host, q, already_ut in pending_full_scan:
                try:
                    c = pool.get(host, stage="定位")
                    urows = []
                    if not already_ut:
                        try:
                            urows, ur = _user_row_full(c, mac)
                            _dump(ur)
                        except ArubaError as e:
                            q["user_table_note"] = str(e)[:120]
                    primary_u, has_v4, ips = _pick_primary_user(urows)
                    assoc = []
                    if primary_u:
                        a = _wireless_from_user(primary_u, mac)
                        if a:
                            assoc = [a]
                    if assoc:
                        is_standby = bool(primary_u and _is_standby_user_row(primary_u))
                        out["hits"].append({
                            "host": host, "port": c.port, "kind": "wireless",
                            "assoc": assoc, "user": primary_u, "user_rows": urows,
                            "has_l3_user": True, "is_standby_uac": is_standby,
                            "has_ipv4": has_v4, "ips": ips,
                        })
                        q["found"] = True
                        _log("%s: user-table 兜底命中无线关联 (AP=%s, IPv4=%s)" % (
                            host, assoc[0].get("Name"), "有" if has_v4 else "无"))
                    elif urows:
                        out["hits"].append({
                            "host": host, "port": c.port, "kind": "non_wireless",
                            "user": primary_u, "user_rows": urows,
                            "has_l3_user": True,
                            "is_standby_uac": bool(primary_u and _is_standby_user_row(primary_u)),
                            "has_ipv4": has_v4, "ips": ips,
                        })
                        q["found"] = "non_wireless"
                        _log("%s: user-table 有该 MAC 但无无线关联 (Type=%s)" % (
                            host, (primary_u or {}).get("User Type")))
                    elif not has_stage1_assoc:
                        # 仅当全集群尚未找到任何 L2 关联时才拉取全量 station-table
                        st_rows, sr = _station_by_mac(c, mac)
                        _dump(sr)
                        assocs = [x for x in (_assoc_from_station(s, mac) for s in st_rows) if x]
                        if assocs:
                            out["hits"].append({
                                "host": host, "port": c.port, "kind": "l2_only",
                                "assoc": assocs, "station": st_rows[0],
                                "user": None, "user_rows": [], "has_l3_user": False,
                                "is_standby_uac": False, "has_ipv4": False, "ips": [],
                            })
                            q["found"] = "l2_only"
                            _log("%s: L2 station-table 命中 (AP=%s), 本节点无 L3 user 表项"
                                 % (host, assocs[0]["Name"]))
                        else:
                            q["found"] = False
                            _log("%s: 未找到 %s" % (host, mac))
                    else:
                        q["found"] = False
                        _log("%s: 未找到 %s" % (host, mac))
                except Exception as e:
                    q["error"] = "%s: %s" % (type(e).__name__, str(e)[:200])
                    _log("%s 兜底查询失败: %s" % (host, q["error"]))
                finally:
                    pool.flush_audit(host, "定位")
        else:
            for host, q, _ in pending_full_scan:
                q["found"] = False

        # ---- 跨节点合并 UAC (L3 用户锚点) 与 AAC (L2 AP 锚点) ----
        whits = [h for h in out["hits"] if h["kind"] == "wireless"]
        l2hits = [h for h in out["hits"] if h["kind"] == "l2_only"]
        active_hits = whits + l2hits

        if not active_hits:
            ok_queries = [q for q in out["queried"] if "error" not in q]
            if not ok_queries:
                errs = [q["error"] for q in out["queried"]]
                if errs and all(e.startswith("ArubaAuthError") for e in errs):
                    out["verdict"] = "ALL_HOSTS_AUTH_FAILED"
                    out["statement"] = ("所有给定 AC 均可达但拒绝登录（凭证错误：账号或密码；"
                                        "AOS8 管理账号区分大小写）。这不是「终端不在线」的证据。")
                else:
                    out["verdict"] = "ALL_HOSTS_UNREACHABLE"
                    out["statement"] = ("所有给定 AC 均登录失败（网络不可达/端口不对/凭证错误），"
                                        "未能执行任何查询。这不是「终端不在线」的证据。")
            elif out["hits"]:
                out["verdict"] = "NON_WIRELESS"
                out["statement"] = ("该 MAC 在 user-table 中存在但无无线关联"
                                    "（可能是有线或 VPN 终端）。无法做 AP 空口归因。")
            else:
                out["verdict"] = "NOT_FOUND"
                out["statement"] = ("所有已查询 AC (%s) 的 L2(station-table) 与 L3(user-table) 均未找到该 MAC。"
                                    "终端已离线/连不上 Wi-Fi/漫游出管辖/开启了随机私有 MAC，将自动拉取历史连接证据。"
                                    % ", ".join(q["host"] for q in ok_queries))
            pool.close_all("定位")
            out["command_audit"] = list(pool.audit_log)
            return out

        # 选最新 L2 关联记录 (assoc. time 最短者)
        ap_names = sorted({a.get("Name") for h in active_hits for a in h["assoc"] if a.get("Name")})
        if len(ap_names) > 1:
            out["roam_warning"] = ("该 MAC 同时出现在多个 AP: %s（漫游切换中或陈旧表项，"
                                   "已按关联时间最新者为准）" % ap_names)

        best_assoc = min((a for h in active_hits for a in h["assoc"]), key=_assoc_age_s)
        assoc_hit = next(h for h in active_hits if best_assoc in h["assoc"])
        ap_name = best_assoc.get("Name")

        # 独立选举最佳 L3 UAC（解决 AAC 有 assoc 但无 user，而另一台 MD 才是真 UAC 的跨节点分离场景！）
        l3_candidates = [h for h in out["hits"] if h.get("user")]
        best_uac_hit = None
        if l3_candidates:
            best_uac_hit = max(
                l3_candidates,
                key=lambda h: (
                    1 if not h.get("is_standby_uac") else 0,
                    1 if h.get("has_ipv4") else 0,
                    len(h.get("ips") or []),
                    1 if h["host"] == assoc_hit["host"] else 0,
                ),
            )

        is_l2_only = (best_uac_hit is None)
        uac_host = best_uac_hit["host"] if best_uac_hit else assoc_hit["host"]
        all_ips = []
        for h in l3_candidates:
            for ip in (h.get("ips") or []):
                if ip not in all_ips:
                    all_ips.append(ip)
        has_ipv4 = any(_is_valid_unicast_ipv4(ip) for ip in all_ips)

        out.update({
            "found": True,
            "ap_name": ap_name,
            "bssid": (best_assoc.get("bssid") or "").lower(),
            "essid": best_assoc.get("essid"),
            "phy": best_assoc.get("phy"),
            "assoc_age_s": _assoc_age_s(best_assoc),
            "assoc": best_assoc,
            "user": best_uac_hit.get("user") if best_uac_hit else None,
            "user_rows": best_uac_hit.get("user_rows") if best_uac_hit else [],
            "has_ipv4": has_ipv4,
            "ips": all_ips,
            "found_on": uac_host,
            "uac_host": uac_host,
        })

        # ---- 权威定位 AP Active AAC（优先从实时 Active AP / BSS Table 提取 Cluster Role AAC=...，免疫 ap database 历史 Down 残影！）----
        probe_order = []
        for h in [assoc_hit["host"], uac_host] + list(search_hosts):
            if h and h not in probe_order:
                probe_order.append(h)

        collect_host = None
        db, db_host = None, None
        pre_host, pre_ap_info, pre_bss_entry = None, None, None

        # Step 1: 在已命中的控制器上用单 AP 极速指令 `show ap active ap-name <AP>` + `bss-table` 读取实时 Cluster AAC
        for h in probe_order[:2]:
            try:
                c_p = pool.get(h, stage="AP路由")
                ai, be, r_act = _active_ap_and_bss(c_p, ap_name, out["bssid"])
                _dump(r_act)
                pool.flush_audit(h, "AP路由")
                if ai is not None or be is not None:
                    pre_host, pre_ap_info, pre_bss_entry = h, ai, be
                    cand_aac = (ai or {}).get("aac_ip") or (be or {}).get("aac_ip")
                    if _is_valid_unicast_ipv4(cand_aac):
                        collect_host = cand_aac
                        db_host = h
                        db = {
                            "Name": ap_name,
                            "Status": "Up",
                            "Switch IP": cand_aac,
                            "Cluster Role": (ai or {}).get("cluster_role") or (be or {}).get("cluster"),
                            "_source": "active_ap_cluster_role",
                        }
                        _log("从 %s 实时 Active/BSS 表锁定权威 AAC=%s (Cluster Role: %s)" % (
                            h, cand_aac, db.get("Cluster Role")))
                    break
            except Exception as e:
                _log("%s active/bss 快速路由跳过: %s" % (h, str(e)[:120]))

        # Step 2: 若单机非 Cluster 模式（无 Cluster Role 列），回退查询 ap database（严格要求 Status=Up，过滤历史 Down 幽灵行！）
        stale_down_rows = []
        if not collect_host:
            for h in probe_order:
                try:
                    c = pool.get(h, stage="AP路由")
                    db_cand, r_db = _ap_db_row(c, ap_name, require_up=True)
                    _dump(r_db)
                    pool.flush_audit(h, "AP路由")
                    if db_cand is not None:
                        db, db_host = db_cand, h
                        sw = (db.get("Switch IP") or "").strip()
                        collect_host = sw if _is_valid_unicast_ipv4(sw) else h
                        break
                    for x in r_db.table("AP Database", required=False):
                        if x.get("Name") == ap_name:
                            stale_down_rows.append((h, x))
                except Exception as e:
                    _log("%s ap database 查询跳过: %s" % (h, str(e)[:120]))

        if not collect_host and pre_ap_info is not None and pre_host:
            collect_host = pre_host
            db_host = pre_host
            db = {"Name": ap_name, "Status": "Up", "Switch IP": pre_host, "_source": "active_ap_fallback"}

        if not collect_host:
            if stale_down_rows:
                out["ap_db"] = stale_down_rows[0][1]
                out["ap_db_host"] = stale_down_rows[0][0]
                out["verdict"] = "AP_NOT_ACTIVE"
                out["statement"] = ("AP %s 在已查询 AC (%s) 中仅存在历史 Down 记录，当前未找到 Status=Up 的活跃 AAC"
                                    % (ap_name, ",".join(search_hosts)))
            else:
                out["verdict"] = "AP_NOT_IN_DATABASE"
                out["statement"] = "AP %s 不在已查询 AC (%s) 的 ap database / active 表中" % (
                    ap_name, ",".join(search_hosts))
            pool.close_all("AP路由")
            out["command_audit"] = list(pool.audit_log)
            return out

        out["ap_db"] = db
        out["ap_db_host"] = db_host
        out["collect_host"] = collect_host
        out["aac_host"] = collect_host
        out["collect_port"] = None

        try:
            c_aac = pool.get(collect_host, stage="AP状态")
        except Exception as e:
            out["verdict"] = "COLLECT_HOST_UNREACHABLE"
            out["statement"] = ("AP 归属控制器(AAC) %s 无法用给定凭证登录: %s。"
                                % (collect_host, str(e)[:200]))
            pool.close_all("AP状态")
            out["command_audit"] = list(pool.audit_log)
            return out

        try:
            out["collect_port"] = c_aac.port
            if collect_host == pre_host and pre_ap_info is not None:
                ap_info, bss_entry = pre_ap_info, pre_bss_entry
            else:
                ap_info, bss_entry, r = _active_ap_and_bss(c_aac, ap_name, out["bssid"])
                _dump(r)
                # 二次校验：若目标节点自身又指向了另一台最新切换的 Active AAC，再跟随跳转一次
                hop_aac = (ap_info or {}).get("aac_ip") or (bss_entry or {}).get("aac_ip")
                if _is_valid_unicast_ipv4(hop_aac) and hop_aac != collect_host:
                    _log("AAC %s 指示 AP 最新主用 AAC 已切换至 %s，自动跟随跳转" % (collect_host, hop_aac))
                    pool.flush_audit(collect_host, "AP状态")
                    collect_host = hop_aac
                    out["collect_host"] = collect_host
                    out["aac_host"] = collect_host
                    c_aac = pool.get(collect_host, stage="AP状态")
                    out["collect_port"] = c_aac.port
                    ap_info, bss_entry, r2 = _active_ap_and_bss(c_aac, ap_name, out["bssid"])
                    _dump(r2)

            if ap_info is None:
                out["verdict"] = "AP_NOT_ACTIVE"
                out["statement"] = "AP %s 在 AAC %s 上不在 active 表（可能刚掉线或正在切换控制器）" % (
                    ap_name, collect_host)
                pool.close_all("AP状态")
                out["command_audit"] = list(pool.audit_log)
                return out
            out["ap_info"] = ap_info
            if bss_entry:
                fm_code = bss_entry.get("fm")
                out["forwarding_mode_code"] = fm_code
                out["forwarding_mode"] = bss_entry.get("forwarding_mode") or FM_MAP.get(fm_code)
                if not out.get("essid") and bss_entry.get("essid"):
                    out["essid"] = bss_entry.get("essid")
        finally:
            pool.flush_audit(collect_host, "AP状态")

        # 若 station-table 中给出了明确的 UAC IP 且此前未在种子列表中查到 L3 user，补查一次真实 UAC！
        uac_hint = best_assoc.get("uac_hint")
        if is_l2_only and _is_valid_unicast_ipv4(uac_hint) and uac_hint not in probe_order:
            try:
                c_uac = pool.get(uac_hint, stage="UAC补查")
                _, urows_h, rh = _query_user_mac_fast(c_uac, mac)
                _dump(rh)
                pool.flush_audit(uac_hint, "UAC补查")
                if urows_h:
                    pu, hv4, hips = _pick_primary_user(urows_h)
                    is_l2_only = False
                    out.update({
                        "user": pu, "user_rows": urows_h, "has_ipv4": hv4,
                        "ips": hips, "found_on": uac_hint, "uac_host": uac_hint,
                    })
                    _log("按 station-table UAC 指引(%s)补查命中真实 L3 用户表项 (IP=%s)" % (
                        uac_hint, (pu or {}).get("IP")))
            except Exception:
                pass

        # ---- Bridge vs Tunnel 模式 L2/L3 状态最终判定 ----
        is_bridge = (out.get("forwarding_mode") == "Bridge")
        if is_l2_only and is_bridge:
            out["verdict"] = "FOUND"
            out["l2_only_dhcp_fault"] = False
            out["bridge_mode_l2_only"] = True
            out["statement"] = (
                "MAC %s -> AP %s (ESSID %s, Bridge 本地桥接转发模式); "
                "流量在 AP 本地直出交换机，控制器无 L3 user-table 属正常架构; 采集 AAC %s:%s"
                % (mac, ap_name, out.get("essid"), collect_host, out["collect_port"]))
        elif is_l2_only:
            age_s = out.get("assoc_age_s") or 0
            out["verdict"] = "L2_ONLY_NO_IP"
            out["l2_only_dhcp_fault"] = True
            age_hint = "（刚关联 %ds，可能正处于 802.1X/DHCP 握手阶段）" % age_s if age_s < 15 else ""
            out["statement"] = (
                "MAC %s 仅在 L2 关联到 AP %s (%s 模式)%s，跨集群 UAC 均未查到 L3 IP 表项"
                "（疑似 802.1X/4-Way 卡死或 DHCP 获取失败）; 采集 AAC %s:%s"
                % (mac, ap_name, out.get("forwarding_mode") or "Tunnel",
                   age_hint, collect_host, out["collect_port"]))
        else:
            out["verdict"] = "FOUND"
            out["l2_only_dhcp_fault"] = False
            out["statement"] = (
                "MAC %s -> AP %s (BSSID %s, ESSID %s, %s, %s 模式); UAC=%s, AAC=%s:%s"
                % (mac, ap_name, out["bssid"], out["essid"], out["phy"],
                   out.get("forwarding_mode") or "Tunnel",
                   out["uac_host"], collect_host, out["collect_port"]))

        pool.close_all("定位")
        out["command_audit"] = list(pool.audit_log)
        return out


def offline_evidence(hosts, user, password, mac, port=None, timeout=30,
                     logger=None, verify_tls=False, auto_cluster=True):
    """连接故障 / 离线终端多 AC 历史取证（支持自动扩展 Cluster 节点，全部只读 show）。"""
    from collect import (probe_clock, probe_auth_tracebuf, probe_blacklist,
                         probe_user_log, probe_cluster_health, probe_aaa_servers)
    _log = logger or log
    mac = norm_mac(mac)
    search_hosts = []
    for h in hosts:
        hs = (h or "").strip()
        if hs and hs not in search_hosts:
            search_hosts.append(hs)

    out = {"mac": mac, "ts": time.time(),
           "iso": time.strftime("%Y-%m-%d %H:%M:%S"),
           "hosts": search_hosts, "per_host": {}, "command_audit": []}

    def ghost_filter(rows):
        return [x for x in rows
                if isinstance(x, dict) and any(v not in (None, "") for v in x.values())]

    with ArubaSessionPool(user, password, port=port, timeout=timeout,
                          verify_tls=verify_tls) as pool:
        cluster_checked = False
        idx = 0
        while idx < len(search_hosts):
            host = search_hosts[idx]
            idx += 1
            hrec = {"host": host}
            try:
                c = pool.get(host, stage="离线取证")
            except Exception as e:
                hrec["error"] = "%s: %s" % (type(e).__name__, str(e)[:200])
                out["per_host"][host] = hrec
                _log("%s 离线取证登录失败: %s" % (host, hrec["error"]))
                continue
            hrec["port"] = c.port

            if auto_cluster and not cluster_checked:
                cluster_checked = True
                peers = _discover_cluster_peers(c)
                new_peers = [p for p in peers if p not in search_hosts]
                if new_peers:
                    search_hosts.extend(new_peers)
                    _log("离线取证自动扩展 Cluster 其余节点: %s" % ", ".join(new_peers))

            try:
                hrec["clock"] = probe_clock(c)
                try:
                    r = c.run("show ap client trail-info %s" % mac)
                    tabs = {}
                    for name in ("Client Trail Info", "Deauth Reason",
                                 "Mobility Trail", "Alerts"):
                        tabs[name] = ghost_filter(r.table(name, required=False))
                    hrec["trail_info"] = {"tables": tabs}
                    _log("%s: trail-info Deauth=%d 漫游=%d Alerts=%d" % (
                        host, len(tabs["Deauth Reason"]),
                        len(tabs["Mobility Trail"]), len(tabs["Alerts"])))
                except ArubaError as e:
                    hrec["trail_info"] = {"error": str(e)[:200]}
                hrec["user_log"] = probe_user_log(c, mac)
                hrec["auth_tracebuf"] = probe_auth_tracebuf(c, mac)
                hrec["blacklist"] = probe_blacklist(c, mac)
                if idx == 1:
                    hrec["cluster_health"] = probe_cluster_health(c)
                    hrec["aaa_servers"] = probe_aaa_servers(c)
                if hrec["blacklist"].get("blacklisted"):
                    _log("%s: 命中黑名单!" % host)
            except Exception as e:
                hrec["error"] = "%s: %s" % (type(e).__name__, str(e)[:200])
            finally:
                pool.flush_audit(host, "离线取证")
            out["per_host"][host] = hrec
        pool.close_all("离线取证")
        out["command_audit"] = list(pool.audit_log)
    return out


def resolve_ap_host(hosts, user, password, ap_name, port=None, timeout=25,
                    logger=None, verify_tls=False, auto_cluster=True):
    """在多 AC/cluster 中查找指定 AP 的归属采集控制器(Active AAC):
    优先通过 `show ap active ap-name <AP>` / `bss-table` 读取实时 Cluster Role (AAC=...)，
    回退 `show ap database` 时严格要求 Status=Up，彻底免疫非 AAC 节点残留的 Status=Down 幽灵记录！"""
    _log = logger or log
    search_hosts = [h.strip() for h in hosts if h and h.strip()]
    with ArubaSessionPool(user, password, port=port, timeout=timeout,
                          verify_tls=verify_tls) as pool:
        cluster_checked = False
        idx = 0
        while idx < len(search_hosts):
            h = search_hosts[idx]
            idx += 1
            try:
                c = pool.get(h, stage="AP路由")
            except Exception as e:
                _log("%s 查询 AP 归属登录失败: %s" % (h, str(e)[:120]))
                continue
            if auto_cluster and not cluster_checked:
                cluster_checked = True
                for p in _discover_cluster_peers(c):
                    if p not in search_hosts:
                        search_hosts.append(p)
            try:
                ai, be, _ = _active_ap_and_bss(c, ap_name)
                cand_aac = (ai or {}).get("aac_ip") or (be or {}).get("aac_ip")
                if _is_valid_unicast_ipv4(cand_aac):
                    _log("从 %s 实时 Active/BSS 表锁定 AP %s 权威 AAC=%s" % (h, ap_name, cand_aac))
                    return cand_aac, {
                        "Name": ap_name, "Status": "Up", "Switch IP": cand_aac,
                        "Cluster Role": (ai or {}).get("cluster_role") or (be or {}).get("cluster"),
                    }
                db, _ = _ap_db_row(c, ap_name, require_up=True)
                if db is not None:
                    sw = (db.get("Switch IP") or "").strip()
                    return (sw if _is_valid_unicast_ipv4(sw) else h), db
                if ai is not None:
                    return h, {"Name": ap_name, "Status": "Up", "Switch IP": h}
            except Exception as e:
                _log("%s 查询 AP 归属失败: %s" % (h, str(e)[:120]))
    return None, None


def render(o):
    L = ["=" * 74, "MAC 定位结果 (AOS8 UAC/AAC 双平面): %s" % o["mac"], "=" * 74]
    for q in o["queried"]:
        L.append("  AC %-16s found=%s%s%s" % (
            q["host"], q.get("found"),
            " [Cluster自动发现]" if q.get("auto_discovered") else "",
            ("  ERROR " + q["error"]) if q.get("error") else ""))
    L.append("")
    L.append("判定: %s" % o.get("verdict"))
    L.append(o.get("statement", ""))
    if o.get("roam_warning"):
        L.append("WARN: " + o["roam_warning"])
    if o.get("found"):
        a = o["assoc"]
        L.append("")
        L.append("  AP / 转发模式 : %s (%s)" % (o["ap_name"], o.get("forwarding_mode") or "Tunnel"))
        L.append("  UAC / AAC     : UAC=%s  |  AAC=%s:%s" % (
            o.get("uac_host"), o.get("collect_host"), o.get("collect_port")))
        L.append("  BSSID         : %s" % o["bssid"])
        L.append("  ESSID / PHY   : %s / %s" % (o["essid"], o["phy"]))
        L.append("  关联时长      : %s" % a.get("assoc. time"))
        u = o.get("user") or {}
        if u:
            L.append("  IP / Role     : %s / %s (IPv4=%s)" % (
                u.get("IP"), u.get("Role"),
                "有" if o.get("has_ipv4") else "缺失"))
        elif o.get("bridge_mode_l2_only"):
            L.append("  L2 / L3       : Bridge 本地桥接模式（控制器无 L3 用户表项属正常架构）")
        elif o.get("l2_only_dhcp_fault"):
            L.append("  L2 / L3       : Tunnel 模式仅 L2 关联，跨 UAC 均无 IP（疑似认证/DHCP 故障）")
        if o.get("collect_host"):
            L.append("  下一步采集    : collect.py --host %s --ap %s ... --victim-mac %s --user-host %s"
                     % (o["collect_host"], o["ap_name"], o["mac"], o.get("uac_host") or o["collect_host"]))
    return "\n".join(L)


def main():
    ap = argparse.ArgumentParser(description="MAC -> AP 定位(AOS8 UAC/AAC 双表只读, 支持 Cluster 自动发现)")
    ap.add_argument("--hosts", required=True, help="AC IP, 逗号分隔多个(支持单节点自动发现全集群)")
    ap.add_argument("--user", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--mac", required=True)
    ap.add_argument("--port", type=int, default=None)
    ap.add_argument("--timeout", type=float, default=30.0)
    ap.add_argument("--verify-tls", action="store_true", default=False)
    ap.add_argument("--no-auto-cluster", action="store_true", default=False,
                    help="禁用从 lc-cluster 自动发现其余集群成员")
    ap.add_argument("--outdir", default="", help="原始响应落盘目录(可选)")
    ap.add_argument("--json", default="", help="定位结果 JSON 输出路径")
    a = ap.parse_args()
    hosts = [h.strip() for h in a.hosts.split(",") if h.strip()]
    if a.outdir:
        os.makedirs(a.outdir, exist_ok=True)
    o = locate(hosts, a.user, a.password, a.mac, port=a.port,
               timeout=a.timeout, outdir=a.outdir or None,
               verify_tls=a.verify_tls, auto_cluster=not a.no_auto_cluster)
    print(render(o))
    if a.json:
        os.makedirs(os.path.dirname(os.path.abspath(a.json)), exist_ok=True)
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump(o, f, ensure_ascii=False, indent=1)
        print("\n-> %s" % a.json)
    return 0 if o.get("found") else 2


if __name__ == "__main__":
    sys.exit(main())
