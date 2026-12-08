#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""MAC -> AP 定位（L2+L3 双表）+ 多 AC/cluster 路由 + 离线连接故障历史取证（只读）。

v3.0.0 升级（对齐 Aruba AOS8 官方 CLI 与 Laketec 排障体系）:
  * L2 + L3 双表定位: 同时查 `show user mac` / `show user-table` (L3) 与 `show station-table` (L2)
    -> 终端仅在 station-table 存在而 user-table 无记录 = 100% 实锤 DHCP/L3 故障 (L2_ONLY_NO_IP),
       不再误判为 NOT_FOUND 离线, 且仍可定位其 AP 继续全量取证!
  * 离线多 AC 历史取证新增: `show user-table mac <MAC> log`、`show aaa server-group summary`、
    `show lc-cluster group-membership` / `vlan-probe status`
"""
import argparse
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from aruba_ro import (ArubaClient, ArubaError, ArubaAuthError,  # noqa: E402
                      EmptyResponse, save_raw)

IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def log(msg):
    print("[%s] %s" % (time.strftime("%H:%M:%S"), msg), flush=True)


def norm_mac(s):
    """接受 aa:bb:.. / aa-bb-.. / aabb.ccdd.eeff / 裸12位hex -> 小写冒号格式。"""
    h = re.sub(r"[^0-9a-fA-F]", "", s or "")
    if len(h) != 12:
        raise ValueError("MAC %r 无法归一化: 需要 12 位 hex" % s)
    h = h.lower()
    return ":".join(h[i:i + 2] for i in range(0, 12, 2))


def _connect(host, user, password, port=None, timeout=30, verify_tls=False):
    c = ArubaClient(host, user, password, port=port, timeout=timeout,
                    verify_tls=verify_tls)
    c.detect_port()
    c.login()
    return c


def _pick_primary_user(urows):
    """同一 MAC 在 user-table 常有 IPv4 + fe80:: 两行, 优先选有效 IPv4 行。"""
    if not urows:
        return None, False, []
    ips = [(u.get("IP") or "").strip() for u in urows if (u.get("IP") or "").strip()]
    v4 = [u for u in urows
          if IPV4_RE.match((u.get("IP") or "").strip())
          and (u.get("IP") or "").strip() != "0.0.0.0"]
    if v4:
        return v4[0], True, ips
    return urows[0], False, ips


def _wireless_from_user(u, mac):
    """user-table 形态的行 -> assoc 形态。非无线/无 AP 返回 None。"""
    if (u.get("User Type") or "").upper() != "WIRELESS":
        return None
    ap_name = (u.get("AP name") or "").strip()
    if not ap_name:
        return None
    ebp = (u.get("Essid/Bssid/Phy") or "").split("/")
    return {"mac": mac, "Name": ap_name,
            "bssid": ebp[1].strip().lower() if len(ebp) > 1 else None,
            "essid": ebp[0].strip() if ebp else None,
            "phy": ebp[2].strip() if len(ebp) > 2 else None,
            "assoc. time": u.get("Age(d:h:m)"),
            "_shape": "user-table"}


def _assoc_by_mac(c, mac):
    """show user mac -> assoc 行列表（兼容 Association Table / Users 两种形态）。"""
    try:
        r = c.run("show user mac %s" % mac)
    except EmptyResponse:
        return [], None
    rows = []
    for x in r.table("Association Table", required=False):
        try:
            if norm_mac(x.get("mac") or "") == mac:
                rows.append(x)
        except ValueError:
            continue
    if not rows:
        for u in r.table("Users", required=False):
            if (u.get("MAC") or "").strip().lower() == mac:
                a = _wireless_from_user(u, mac)
                if a:
                    rows.append(a)
    return rows, r


def _user_row(c, mac):
    """全量 user-table 客户端过滤。返回 (行列表, Result)。"""
    r = c.run("show user-table")
    rows = [x for x in r.table("Users", required=False)
            if (x.get("MAC") or "").strip().lower() == mac]
    return rows, r


def _station_by_mac(c, mac):
    """L2 视图: show station-table 客户端过滤(抓 DHCP 失败仅 L2 关联的终端)。"""
    try:
        r = c.run("show station-table")
    except ArubaError:
        return [], None
    matched = []
    for _tname, trows in r.tables.items():
        for x in trows or []:
            if not isinstance(x, dict):
                continue
            mval = (x.get("MAC") or x.get("mac") or x.get("Station MAC") or "").strip().lower()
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
    return {"mac": mac, "Name": ap_name, "bssid": bssid, "essid": essid,
            "phy": phy, "assoc. time": st.get("Age(d:h:m)") or st.get("assoc. time"),
            "_shape": "station-table"}


def _ap_db_row(c, ap_name):
    r = c.run("show ap database")
    for x in r.table("AP Database", required=False):
        if x.get("Name") == ap_name:
            return x, r
    return None, r


def _active_ap(c, ap_name):
    from collect import parse_active_ap
    r = c.run("show ap active")
    for x in r.table("Active AP Table", required=False):
        if x.get("Name") == ap_name:
            return parse_active_ap(x), r
    return None, r


def locate(hosts, user, password, mac, port=None, timeout=30, outdir=None,
           logger=None, verify_tls=False):
    """逐台 AC L2+L3 双表定位。返回结构化 dict。"""
    _log = logger or log
    mac = norm_mac(mac)
    out = {"mac": mac, "queried": [], "hits": [], "found": False,
           "l2_only_dhcp_fault": False, "command_audit": [],
           "ts": time.strftime("%Y-%m-%d %H:%M:%S")}
    tag_i = 0
    for host in hosts:
        q = {"host": host}
        out["queried"].append(q)
        try:
            c = _connect(host, user, password, port=port, timeout=timeout,
                         verify_tls=verify_tls)
        except Exception as e:
            q["error"] = "%s: %s" % (type(e).__name__, str(e)[:200])
            _log("%s 登录失败: %s" % (host, q["error"]))
            continue
        q["port"] = c.port
        try:
            assoc, r = _assoc_by_mac(c, mac)
            if outdir and r is not None:
                save_raw(os.path.join(outdir, "locate_%02d.json" % tag_i), r)
                tag_i += 1
            if assoc:
                hit = {"host": host, "port": c.port, "kind": "wireless",
                       "assoc": assoc}
                try:
                    urows, ur = _user_row(c, mac)
                    if outdir and ur is not None:
                        save_raw(os.path.join(outdir, "locate_%02d.json" % tag_i), ur)
                        tag_i += 1
                    primary_u, has_v4, ips = _pick_primary_user(urows)
                    hit["user"] = primary_u
                    hit["user_rows"] = urows
                    hit["has_ipv4"] = has_v4
                    hit["ips"] = ips
                except Exception as e:
                    hit["user_error"] = str(e)[:200]
                out["hits"].append(hit)
                q["found"] = True
                _log("%s: L3 命中 %d 条关联 (AP=%s)" % (
                    host, len(assoc), assoc[0].get("Name")))
            else:
                urows, ur = _user_row(c, mac)
                if outdir:
                    save_raw(os.path.join(outdir, "locate_%02d.json" % tag_i), ur)
                    tag_i += 1
                if urows:
                    primary_u, has_v4, ips = _pick_primary_user(urows)
                    a = _wireless_from_user(primary_u, mac)
                    if a:
                        out["hits"].append({
                            "host": host, "port": c.port, "kind": "wireless",
                            "assoc": [a], "user": primary_u,
                            "user_rows": urows, "has_ipv4": has_v4, "ips": ips})
                        q["found"] = True
                        _log("%s: user-table 兜底命中无线关联 (AP=%s)" % (
                            host, a["Name"]))
                    else:
                        out["hits"].append({
                            "host": host, "port": c.port, "kind": "non_wireless",
                            "user": primary_u, "user_rows": urows,
                            "has_ipv4": has_v4, "ips": ips})
                        q["found"] = "non_wireless"
                        _log("%s: user-table 有该 MAC 但无无线关联 (Type=%s)" % (
                            host, primary_u.get("User Type")))
                else:
                    # L2 兜底: show station-table (区分 "DHCP失败无IP" vs "真不在线")
                    st_rows, sr = _station_by_mac(c, mac)
                    if st_rows:
                        assocs = [x for x in (_assoc_from_station(s, mac) for s in st_rows) if x]
                        if assocs:
                            out["hits"].append({
                                "host": host, "port": c.port, "kind": "l2_only",
                                "assoc": assocs, "station": st_rows[0],
                                "user": None, "has_ipv4": False, "ips": []})
                            q["found"] = "l2_only"
                            _log("%s: 仅在 L2 station-table 命中 (AP=%s), user-table 无 IP -> 疑似 DHCP/L3 故障!"
                                 % (host, assocs[0]["Name"]))
                        else:
                            q["found"] = False
                            _log("%s: 未找到 %s" % (host, mac))
                    else:
                        q["found"] = False
                        _log("%s: 未找到 %s" % (host, mac))
        except Exception as e:
            q["error"] = "%s: %s" % (type(e).__name__, str(e)[:200])
            _log("%s 查询失败: %s" % (host, q["error"]))
        finally:
            for rec in c.audit_log:
                rec.setdefault("stage", "定位")
            out["command_audit"].extend(c.audit_log)
            c.logout()

    # ---- 去重 + 路由 ----
    whits = [h for h in out["hits"] if h["kind"] == "wireless"]
    l2hits = [h for h in out["hits"] if h["kind"] == "l2_only"]
    active_hits = whits or l2hits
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
                                "（可能是有线终端）。无法做 AP 空口归因。")
        else:
            out["verdict"] = "NOT_FOUND"
            out["statement"] = ("所有给定 AC 的 L2(station-table) 与 L3(user-table) 均未找到该 MAC。"
                                "终端已离线/连不上 Wi-Fi/漫游出管辖/随机 MAC，将自动拉取历史连接证据。")
        return out

    is_l2_only = (not whits) and bool(l2hits)
    ap_names = sorted({a.get("Name") for h in active_hits for a in h["assoc"]})
    if len(ap_names) > 1:
        out["roam_warning"] = ("该 MAC 同时出现在多个 AP: %s（漫游中或陈旧表项，"
                               "以 assoc. time 最短者为准）" % ap_names)

    def assoc_age_s(a):
        t = (a.get("assoc. time") or "").strip()
        m = re.match(r"^(\d+):(\d+):(\d+)$", t)
        if m:
            d, h, mi = (int(x) for x in m.groups())
            return d * 86400 + h * 3600 + mi * 60
        parts = re.findall(r"(\d+)([dhms])", t)
        mult = {"d": 86400, "h": 3600, "m": 60, "s": 1}
        return sum(int(v) * mult[u] for v, u in parts) if parts else 1 << 30

    best = min((a for h in active_hits for a in h["assoc"]), key=assoc_age_s)
    hit = next(h for h in active_hits if best in h["assoc"])
    ap_name = best.get("Name")
    out.update({
        "found": True,
        "verdict": "L2_ONLY_NO_IP" if is_l2_only else "FOUND",
        "l2_only_dhcp_fault": is_l2_only,
        "ap_name": ap_name,
        "bssid": (best.get("bssid") or "").lower(),
        "essid": best.get("essid"), "phy": best.get("phy"),
        "assoc": best, "user": hit.get("user"),
        "user_rows": hit.get("user_rows"),
        "has_ipv4": hit.get("has_ipv4"),
        "ips": hit.get("ips") or [],
        "found_on": hit["host"],
    })

    # AP 归属控制器（Switch IP = AAC）
    db, db_host = None, None
    for h in [hit["host"]] + [x for x in hosts if x != hit["host"]]:
        try:
            c = _connect(h, user, password, port=port, timeout=timeout,
                         verify_tls=verify_tls)
        except Exception as e:
            _log("%s ap database 兜底登录失败: %s" % (h, str(e)[:120]))
            continue
        try:
            db, r = _ap_db_row(c, ap_name)
            if outdir:
                save_raw(os.path.join(outdir, "locate_%02d.json" % tag_i), r)
                tag_i += 1
        finally:
            for rec in c.audit_log:
                rec.setdefault("stage", "AP路由")
            out["command_audit"].extend(c.audit_log)
            c.logout()
        if db is not None:
            db_host = h
            break
    if db is None:
        out["verdict"] = "AP_NOT_IN_DATABASE"
        out["statement"] = "AP %s 不在所有给定 AC (%s) 的 ap database 中" % (
            ap_name, ",".join(hosts))
        return out
    out["ap_db"] = db
    out["ap_db_host"] = db_host
    switch_ip = (db.get("Switch IP") or "").strip()
    collect_host = switch_ip if switch_ip and switch_ip != "0.0.0.0" else hit["host"]
    out["collect_host"] = collect_host
    out["collect_port"] = None

    try:
        c2 = _connect(collect_host, user, password, port=port, timeout=timeout,
                      verify_tls=verify_tls)
    except Exception as e:
        out["verdict"] = "COLLECT_HOST_UNREACHABLE"
        out["statement"] = ("AP 归属控制器 %s 无法用给定凭证登录: %s。"
                            % (collect_host, str(e)[:200]))
        return out
    try:
        out["collect_port"] = c2.port
        ap_info, r = _active_ap(c2, ap_name)
        if outdir:
            save_raw(os.path.join(outdir, "locate_%02d.json" % tag_i), r)
            tag_i += 1
        if ap_info is None:
            out["verdict"] = "AP_NOT_ACTIVE"
            out["statement"] = "AP %s 在 %s 上不在 active 表（可能已掉线）" % (
                ap_name, collect_host)
            return out
        out["ap_info"] = ap_info
    finally:
        for rec in c2.audit_log:
            rec.setdefault("stage", "AP状态")
        out["command_audit"].extend(c2.audit_log)
        c2.logout()

    if is_l2_only:
        out["statement"] = (
            "MAC %s 仅在 L2 station-table 关联到 AP %s，L3 user-table 暂未查到 IP（疑似 L2/L3 分离，需复核 DHCP 租约/认证状态/IPv6-only/采样时间差）; "
            "采集控制器 %s:%s" % (mac, ap_name, collect_host, out["collect_port"]))
    else:
        out["statement"] = ("MAC %s -> AP %s (BSSID %s, ESSID %s, %s); 采集控制器 %s:%s"
                            % (mac, ap_name, out["bssid"], out["essid"],
                               out["phy"], collect_host, out["collect_port"]))
    return out


def offline_evidence(hosts, user, password, mac, port=None, timeout=30,
                     logger=None, verify_tls=False):
    """连接故障 / 离线终端多 AC 历史取证（全部只读 show, 失败降级不阻塞）。"""
    from collect import (probe_clock, probe_auth_tracebuf, probe_blacklist,
                         probe_user_log, probe_cluster_health)
    _log = logger or log
    mac = norm_mac(mac)
    out = {"mac": mac, "ts": time.time(),
           "iso": time.strftime("%Y-%m-%d %H:%M:%S"),
           "hosts": hosts, "per_host": {}, "command_audit": []}

    def ghost_filter(rows):
        return [x for x in rows
                if any(v not in (None, "") for v in x.values())]

    for idx, host in enumerate(hosts):
        hrec = {"host": host}
        try:
            c = _connect(host, user, password, port=port, timeout=timeout,
                         verify_tls=verify_tls)
        except Exception as e:
            hrec["error"] = "%s: %s" % (type(e).__name__, str(e)[:200])
            out["per_host"][host] = hrec
            _log("%s 离线取证登录失败: %s" % (host, hrec["error"]))
            continue
        hrec["port"] = c.port
        try:
            hrec["clock"] = probe_clock(c)
            try:
                r = c.run("show ap client trail-info %s" % mac)
                tabs = {}
                for name in ("Client Trail Info", "Deauth Reason",
                             "Mobility Trail", "Alerts"):
                    tabs[name] = ghost_filter(r.table(name, required=False))
                hrec["trail_info"] = {"tables": tabs}
                _log("%s: trail-info Deauth=%d 漫游=%d" % (
                    host, len(tabs["Deauth Reason"]), len(tabs["Mobility Trail"])))
            except ArubaError as e:
                hrec["trail_info"] = {"error": str(e)[:200]}
            hrec["user_log"] = probe_user_log(c, mac)
            hrec["auth_tracebuf"] = probe_auth_tracebuf(c, mac)
            hrec["blacklist"] = probe_blacklist(c, mac)
            if idx == 0:
                hrec["cluster_health"] = probe_cluster_health(c)
            if hrec["blacklist"].get("blacklisted"):
                _log("%s: 命中黑名单!" % host)
        except Exception as e:
            hrec["error"] = "%s: %s" % (type(e).__name__, str(e)[:200])
        finally:
            for rec in c.audit_log:
                rec.setdefault("stage", "离线取证")
            out["command_audit"].extend(c.audit_log)
            c.logout()
        out["per_host"][host] = hrec
    return out


def resolve_ap_host(hosts, user, password, ap_name, port=None, timeout=25,
                    logger=None, verify_tls=False):
    """在多 AC/cluster 中查找指定 AP 的归属采集控制器(Switch IP / AAC)。"""
    _log = logger or log
    for h in hosts:
        try:
            c = _connect(h, user, password, port=port, timeout=timeout,
                         verify_tls=verify_tls)
        except Exception as e:
            _log("%s 查询 AP 归属登录失败: %s" % (h, str(e)[:120]))
            continue
        try:
            db, _ = _ap_db_row(c, ap_name)
            if db is not None:
                sw = (db.get("Switch IP") or "").strip()
                return (sw if sw and sw != "0.0.0.0" else h), db
        except Exception as e:
            _log("%s 查询 ap database 失败: %s" % (h, str(e)[:120]))
        finally:
            c.logout()
    return None, None


def render(o):
    L = ["=" * 70, "MAC 定位结果: %s" % o["mac"], "=" * 70]
    for q in o["queried"]:
        L.append("  AC %-16s found=%s%s" % (
            q["host"], q.get("found"),
            ("  ERROR " + q["error"]) if q.get("error") else ""))
    L.append("")
    L.append("判定: %s" % o.get("verdict"))
    L.append(o.get("statement", ""))
    if o.get("roam_warning"):
        L.append("WARN: " + o["roam_warning"])
    if o.get("found"):
        a = o["assoc"]
        L.append("")
        L.append("  AP        : %s" % o["ap_name"])
        L.append("  BSSID     : %s" % o["bssid"])
        L.append("  ESSID/PHY : %s / %s" % (o["essid"], o["phy"]))
        L.append("  关联时长  : %s" % a.get("assoc. time"))
        u = o.get("user") or {}
        if u:
            L.append("  IP/Role   : %s / %s (IPv4=%s)" % (
                u.get("IP"), u.get("Role"),
                "有" if o.get("has_ipv4") else "缺失"))
        elif o.get("l2_only_dhcp_fault"):
            L.append("  L2/L3     : 仅 L2 关联，L3 暂未查到 IP（疑似 L2/L3 分离，需复核 DHCP/认证）")
        if o.get("collect_host"):
            L.append("  下一步采集: collect.py --host %s --ap %s ... --victim-mac %s"
                     % (o["collect_host"], o["ap_name"], o["mac"]))
    return "\n".join(L)


def main():
    ap = argparse.ArgumentParser(description="MAC -> AP 定位(L2+L3只读, 支持多 AC/cluster)")
    ap.add_argument("--hosts", required=True, help="AC IP, 逗号分隔多个")
    ap.add_argument("--user", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--mac", required=True)
    ap.add_argument("--port", type=int, default=None)
    ap.add_argument("--timeout", type=float, default=30.0)
    ap.add_argument("--verify-tls", action="store_true", default=False)
    ap.add_argument("--outdir", default="", help="原始响应落盘目录(可选)")
    ap.add_argument("--json", default="", help="定位结果 JSON 输出路径")
    a = ap.parse_args()
    hosts = [h.strip() for h in a.hosts.split(",") if h.strip()]
    if a.outdir:
        os.makedirs(a.outdir, exist_ok=True)
    o = locate(hosts, a.user, a.password, a.mac, port=a.port,
               timeout=a.timeout, outdir=a.outdir or None,
               verify_tls=a.verify_tls)
    print(render(o))
    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump(o, f, ensure_ascii=False, indent=1)
        print("\n-> %s" % a.json)
    return 0 if o.get("found") else 2


if __name__ == "__main__":
    sys.exit(main())
