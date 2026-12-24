#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Aruba AOS8 全栈 6 维专家级无线故障因果归因引擎（v4.0.1，纯只读诊断）。

v4.0.0 Aruba ACMX / Principal Escalation 专家级重构:
  1. 接入、认证与漫游深度解码 (ACCESS):
     - 真正解析 `auth-tracebuf`、`user-table mac log`、`trail-info Alerts / Deauth`、`client-match history` 内容:
       精准区分 WPA2/3 密码错误(4-Way/MIC/SAE)、802.1X 终端无响应(EAP Timeout)、RADIUS 拒绝(Access-Reject)、
       RADIUS 超时、802.11w PMF/加密套件不兼容、Captive Portal 强制门户未认证拦截(`logon` 角色 / `R` 重定向)、
       Trail DHCP/ARP/DNS 告警、乒乓漫游(A->B->A) 与 Bridge 本地转发模式正常无 L3 表项。
  2. 终端双向射频与链路预算物理模型 (CLIENT_RF):
     - 废除一刀切 `PHY <= 100Mbps` 误报（兼容 1x1 HT20 72Mbps / VHT20 86.7Mbps / 20MHz 高密最佳实践），改为基于协商能力上限的动态速率效率模型；
     - 同时分析下行 `Tx MCS` + 上行 `Rx MCS` + Legacy 回退 + `20/40/80/160MHz` 频宽坍塌 + `NSS` 空间流跌落；
     - 联合 `Last_ACK_SNR` (20MHz 控制帧) 与 `Last_Rx_SNR` (宽频数据帧) + `AP EIRP` 实证上下行链路预算不对称；
     - 纳入 `Tx Dropped After Retry`（硬件重传耗尽后的真实二层丢包）并校准 A-MPDU 正常重传基线；
     - 识别 **802.11 PowerSave DTIM 休眠唤醒延迟** 与 **跨网段路由固定基底延迟**，彻底根治把息屏手机 Ping 100ms 误判为射频故障的行业通病。
  3. 空口、频谱与主副信道重叠四象限细分 (AIRTIME):
     - 硬件级空口下界保护 `max(client_airtime, ap_radio_airtime)`，杜绝高密聚焦采样或信道后缀差异引发假性外部干扰；
     - 精确 IEEE 5GHz (`UNII-1/2a/2c/2e/3/4` 含 ch144/ch165，`E/S/+/-` 频宽自动识别) + 6GHz + 2.4GHz(非 1/6/11 邻频审计)；
     - 区分：① 同频 Wi-Fi 争用 (CCI)、② 40/80MHz 主副信道错位隐藏节点碰撞 (OBSS Primary-on-Secondary / ACI)、
       ③ 非 Wi-Fi 物理层干扰 (高 Noise Floor + PHY/PLCP 错误帧)、④ 多 VAP 信标空口税膨胀 (SSID Bloat) + 本地 ARM 调频历史。
  4. AP 硬件与隧道维 (AP_TUNNEL):
     - GRE 首末增量丢包/分片 + Tunnel 模式 MTU/MSS 分片相关性 + 有线口降速/半双工 + CPU/内存水位。
  5. Cluster 与策略防火墙维 (POLICY_UPSTREAM):
     - 自动剥离局域网广播/组播/NetBIOS/mDNS 背景噪音 `D` 与外部入向扫描拦截，仅对真实出向业务 ACL `D` 与漫游状态丢失 `DY` 告警；
     - Datapath `B` 实时限速命中 + Role 带宽合约 + Cluster 终端所属 VLAN 探针核验 + Bridge 模式自适应。
  6. 上游网络双向会话定界维 (UPSTREAM):
     - 修正 AOS8 `Y` (No-SYN 中途建流) 语义，结合正反向五元组包数配对 (`Fwd Pkts >= 2, Rev Pkts == 0`) 实锤真正的上游/DNS 黑洞。
  7. 因果链推理 + 卡顿打点闭环定界 + ArubaOS 8 可执行排障/优化处方 (Playbook)。
"""
import argparse
import calendar
import datetime
import json
import os
import re
import sys
import time

TX_TIME_KEYS = ["Tx Time Data", "Tx Time Data Transmitted"]
RX_TIME_KEYS = ["Rx Time Data"]
TX_BYTES_KEYS = ["Tx Data Bytes", "Tx Data Bytes Transmitted"]
RX_BYTES_KEYS = ["Rx Data Bytes"]

MIN_RETRY_PKTS = 50
IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
TX_MCS_KEY_RE = re.compile(r"^Tx\s+(?:Data\s+)?Frames\s+MCS\s*(\d+)\s*:?$", re.I)
RX_MCS_KEY_RE = re.compile(r"^Rx\s+(?:Data\s+)?Frames\s+MCS\s*(\d+)\s*:?$", re.I)
TX_MCS_TOTAL_RE = re.compile(r"^Tx\s+(?:Data\s+)?Frames\s+MCS\s*:?$", re.I)
RX_MCS_TOTAL_RE = re.compile(r"^Rx\s+(?:Data\s+)?Frames\s+MCS\s*:?$", re.I)
BW_KEY_RE = re.compile(r"^(Tx|Rx)\s+(?:Data\s+)?Frames\s+(?:BW\s*)?(20|40|80|160)\s*(?:MHz)?\s*:?$", re.I)
NSS_KEY_RE = re.compile(r"^(Tx|Rx)\s+(?:Data\s+)?Frames\s+Nss\s*(\d+)\s*:?$", re.I)
LEGACY_RATE_RE = re.compile(r"^(Tx|Rx)\s+(?:Data\s+)?Frames\s+(1|2|5\.5|6|9|11|12|18|24|36|48|54)\s*Mbps\s*:?$", re.I)

# IEEE 802.11 5GHz 标准信道绑定表 (UNII-1 / 2A / 2C / 2E / 3 / 4)
_5G_40_PAIRS = [
    (36, 40), (44, 48), (52, 56), (60, 64),
    (100, 104), (108, 112), (116, 120), (124, 128), (132, 136), (140, 144),
    (149, 153), (157, 161), (165, 169), (173, 177),
]
_5G_80_BLOCKS = [
    {36, 40, 44, 48},
    {52, 56, 60, 64},
    {100, 104, 108, 112},
    {116, 120, 124, 128},
    {132, 136, 140, 144},
    {149, 153, 157, 161},
    {165, 169, 173, 177},
]
_5G_160_BLOCKS = [
    {36, 40, 44, 48, 52, 56, 60, 64},
    {100, 104, 108, 112, 116, 120, 124, 128},
    {149, 153, 157, 161, 165, 169, 173, 177},
]

CAPTIVE_ROLE_RE = re.compile(r"^(logon|guest[-_]?logon|cp[-_]?logon|captive.*|pre[-_]?auth|unauth.*)$", re.I)


def gi(kv, keys, default=None):
    for k in keys:
        v = kv.get(k)
        if v is None or v == "":
            continue
        try:
            return int(str(v).strip().replace(",", ""))
        except ValueError:
            continue
    return default


def gi_regex(kv, pattern):
    """汇总 kv 中所有键名匹配正则的整数计数器之和（适配不同芯片驱动命名变体）。"""
    tot, hit = 0, False
    rx = re.compile(pattern, re.I) if isinstance(pattern, str) else pattern
    for k, v in (kv or {}).items():
        if rx.search(str(k)):
            try:
                tot += int(str(v).strip().replace(",", ""))
                hit = True
            except (ValueError, TypeError):
                continue
    return tot if hit else None


def pct(a, b):
    return (a / b * 100.0) if b else 0.0


def _pos_delta_series(vals):
    total, resets, pairs = 0, 0, 0
    prev = None
    for v in vals:
        if v is None:
            prev = None
            continue
        if prev is not None:
            pairs += 1
            if v >= prev:
                total += (v - prev)
            else:
                resets += 1
                total += v
        prev = v
    return (total if pairs > 0 else None), resets, pairs


def _parse_int_list(s):
    if not s:
        return []
    out = []
    for tok in str(s).split():
        try:
            out.append(int(tok))
        except ValueError:
            continue
    return out


def _percentile(vals, p):
    if not vals:
        return None
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(round((len(s) - 1) * p / 100.0))))
    return s[idx]


def _parse_chan_token(chan_str):
    s = str(chan_str or "").strip()
    m = re.match(r"^(\d+)([EeSs+\-]*)$", s)
    if not m:
        m2 = re.match(r"^(\d+)", s)
        return (int(m2.group(1)) if m2 else None), ""
    return int(m.group(1)), m.group(2).upper()


def _infer_width_mhz(chan_str=None, width_str=None):
    if width_str:
        m = re.match(r"^(\d+)", str(width_str).strip())
        if m:
            return int(m.group(1))
    _, suf = _parse_chan_token(chan_str)
    if "S" in suf:
        return 160
    if "E" in suf:
        return 80
    if "+" in suf or "-" in suf:
        return 40
    return 20


def _extract_mcs_profile(st_seq, direction="tx"):
    """提取客户端下行(Tx)或上行(Rx) MCS 帧分布(优先窗口增量, 若无增量则回退末轮累计作参考)。
    同时识别空索引总计行 (`Tx/Rx Data Frames MCS :`) 用于总量一致性校验，不混入各档分布。"""
    key_re = TX_MCS_KEY_RE if direction == "tx" else RX_MCS_KEY_RE
    tot_re = TX_MCS_TOTAL_RE if direction == "tx" else RX_MCS_TOTAL_RE
    mcs_keys = {}
    tot_key = None
    for kv in st_seq:
        for k in kv:
            ks = k.strip()
            m = key_re.match(ks)
            if m:
                mcs_keys[int(m.group(1))] = k
            elif tot_key is None and tot_re.match(ks):
                tot_key = k
    if not mcs_keys:
        return {"dist": {}, "total": 0, "low_pct": None, "high_pct": None,
                "dominant": None, "source": None, "reported_total": None, "sum_mismatch": False}
    dist_delta = {}
    for idx, key in sorted(mcs_keys.items()):
        d, _, _ = _pos_delta_series([gi(kv, [key]) for kv in st_seq])
        if d and d > 0:
            dist_delta[str(idx)] = d
    tot_d = sum(dist_delta.values())
    reported_total = None
    if tot_d > 0:
        dist, src = dist_delta, "window_delta"
        if tot_key:
            rt, _, _ = _pos_delta_series([gi(kv, [tot_key]) for kv in st_seq])
            reported_total = rt
    else:
        last_kv = next((kv for kv in reversed(st_seq) if kv), {})
        dist = {}
        for idx, key in sorted(mcs_keys.items()):
            v = gi(last_kv, [key])
            if v and v > 0:
                dist[str(idx)] = v
        src = "cumulative" if dist else None
        if tot_key and dist:
            reported_total = gi(last_kv, [tot_key])
    tot = sum(dist.values())
    if not tot:
        return {"dist": {}, "total": 0, "low_pct": None, "high_pct": None,
                "dominant": None, "source": None, "reported_total": reported_total, "sum_mismatch": False}
    low = sum(v for k, v in dist.items() if int(k) <= 3)
    high = sum(v for k, v in dist.items() if int(k) >= 7)
    dom = int(max(dist.items(), key=lambda kv: kv[1])[0])
    sum_mismatch = bool(
        reported_total is not None and reported_total > 0
        and abs(reported_total - tot) > max(10, int(reported_total * 0.05))
    )
    return {
        "dist": dist, "total": tot,
        "low_pct": round(pct(low, tot), 1),
        "high_pct": round(pct(high, tot), 1),
        "dominant": dom, "source": src,
        "reported_total": reported_total,
        "sum_mismatch": sum_mismatch,
    }


def _extract_phy_Link_details(st_seq):
    """提取采样窗口内的频宽(20/40/80/160MHz)坍塌、空间流(NSS)分布与 Legacy(1-54M) 降级占比。"""
    bw_dist = {"tx": {}, "rx": {}}
    nss_dist = {"tx": {}, "rx": {}}
    legacy_frames = {"tx": 0, "rx": 0}

    bw_keys, nss_keys, leg_keys = {}, {}, {}
    for kv in st_seq:
        for k in kv:
            ks = k.strip()
            mb = BW_KEY_RE.match(ks)
            if mb:
                bw_keys[(mb.group(1).lower(), mb.group(2))] = k
                continue
            mn = NSS_KEY_RE.match(ks)
            if mn:
                nss_keys[(mn.group(1).lower(), mn.group(2))] = k
                continue
            ml = LEGACY_RATE_RE.match(ks)
            if ml:
                leg_keys[(ml.group(1).lower(), ml.group(2))] = k

    for (d_dir, bw), k in bw_keys.items():
        val, _, _ = _pos_delta_series([gi(kv, [k]) for kv in st_seq])
        if val and val > 0:
            bw_dist[d_dir][bw] = val
    for (d_dir, nss), k in nss_keys.items():
        val, _, _ = _pos_delta_series([gi(kv, [k]) for kv in st_seq])
        if val and val > 0:
            nss_dist[d_dir][nss] = val
    for (d_dir, _rate), k in leg_keys.items():
        val, _, _ = _pos_delta_series([gi(kv, [k]) for kv in st_seq])
        if val and val > 0:
            legacy_frames[d_dir] += val

    tx_bw_tot = sum(bw_dist["tx"].values())
    tx_20_pct = round(pct(bw_dist["tx"].get("20", 0), tx_bw_tot), 1) if tx_bw_tot >= MIN_RETRY_PKTS else None
    return {
        "bw_dist": bw_dist,
        "nss_dist": nss_dist,
        "legacy_tx_frames": legacy_frames["tx"],
        "legacy_rx_frames": legacy_frames["rx"],
        "tx_20mhz_pct": tx_20_pct,
    }


def _compute_datapath_session_delta(start_dp, end_dp, start_ts, end_ts, client_ip,
                                    ac_mgmt_ips=None):
    """计算首末两次 datapath session 快照之间的五元组增量流量（字节/包/速率）。
    自动过滤采集器自身访问控制器管理面(4343/443/22)的流量，避免测量污染。"""
    if not start_dp or not end_dp:
        return {"available": False, "reason": "仅采集到单次 datapath 快照，无法计算会话增量"}
    if start_ts is None or end_ts is None or end_ts <= start_ts:
        return {"available": False, "reason": "缺少有效的首末时间戳"}
    sf = start_dp.get("flow_snapshots")
    ef = end_dp.get("flow_snapshots")
    if sf is None or ef is None:
        return {"available": False, "reason": "历史采集数据未包含 flow_snapshots"}

    dt = max(0.001, float(end_ts) - float(start_ts))
    ac_ips = set(ac_mgmt_ips or ())
    mgmt_ports = {"4343", "443", "22"}

    def _is_self_mgmt(r):
        if not ac_ips:
            return False
        s_ip, d_ip = str(r.get("src") or "").strip(), str(r.get("dst") or "").strip()
        s_p, d_p = str(r.get("sport") or "").strip(), str(r.get("dport") or "").strip()
        return ((d_ip in ac_ips and d_p in mgmt_ports)
                or (s_ip in ac_ips and s_p in mgmt_ports))

    def _fkey(r):
        return (str(r.get("src") or ""), str(r.get("dst") or ""),
                str(r.get("prot") or ""), str(r.get("sport") or ""),
                str(r.get("dport") or ""))

    smap = {_fkey(r): r for r in sf if not _is_self_mgmt(r)}
    delta_flows = []
    dl_bytes = ul_bytes = dl_pkts = ul_pkts = 0
    matched_count = new_count = reset_count = self_filtered = 0

    for r in ef:
        if _is_self_mgmt(r):
            self_filtered += 1
            continue
        k = _fkey(r)
        eb = r.get("bytes")
        ep = r.get("pkts")
        if eb is None and ep is None:
            continue
        eb_v = int(eb or 0)
        ep_v = int(ep or 0)
        prev = smap.get(k)
        if prev is not None:
            sb_v = int(prev.get("bytes") or 0)
            sp_v = int(prev.get("pkts") or 0)
            if eb_v < sb_v or ep_v < sp_v:
                reset_count += 1
                continue
            db = eb_v - sb_v
            dp = ep_v - sp_v
            is_new = False
            matched_count += 1
        else:
            db = eb_v
            dp = ep_v
            is_new = True
            new_count += 1

        if db <= 0 and dp <= 0:
            continue

        direction = r.get("dir")
        if not direction and client_ip:
            if r.get("dst") == client_ip and r.get("src") != client_ip:
                direction = "dl"
            elif r.get("src") == client_ip and r.get("dst") != client_ip:
                direction = "ul"
            else:
                direction = "other"

        if direction == "dl":
            dl_bytes += db
            dl_pkts += dp
        elif direction == "ul":
            ul_bytes += db
            ul_pkts += dp

        rate_mbps = round((db * 8.0) / dt / 1e6, 3)
        rate_pps = round(dp / dt, 1)
        delta_flows.append({
            "src": r.get("src"), "dst": r.get("dst"),
            "prot": r.get("prot"), "sport": r.get("sport"), "dport": r.get("dport"),
            "dir": direction or "other", "flags": r.get("flags") or "",
            "delta_bytes": db, "delta_pkts": dp,
            "rate_mbps": rate_mbps, "rate_pps": rate_pps,
            "end_bytes": eb_v, "end_pkts": ep_v,
            "is_new": is_new,
        })

    delta_flows.sort(key=lambda x: (x["delta_bytes"], x["delta_pkts"]), reverse=True)
    dl_mbps = round((dl_bytes * 8.0) / dt / 1e6, 3)
    ul_mbps = round((ul_bytes * 8.0) / dt / 1e6, 3)
    top_dl = next((x for x in delta_flows if x["dir"] == "dl"), None)
    top_ul = next((x for x in delta_flows if x["dir"] == "ul"), None)
    heavy_dl = dl_mbps >= 10.0 or (top_dl is not None and (top_dl["rate_mbps"] >= 5.0 or top_dl["delta_bytes"] >= 50 * 1024 * 1024))
    heavy_ul = ul_mbps >= 10.0 or (top_ul is not None and (top_ul["rate_mbps"] >= 5.0 or top_ul["delta_bytes"] >= 50 * 1024 * 1024))
    return {
        "available": True,
        "window_s": round(dt, 1),
        "matched_flows": matched_count,
        "new_flows": new_count,
        "reset_flows": reset_count,
        "active_delta_flows": len(delta_flows),
        "delta_dl_bytes": dl_bytes,
        "delta_ul_bytes": ul_bytes,
        "delta_dl_pkts": dl_pkts,
        "delta_ul_pkts": ul_pkts,
        "delta_dl_mbps": dl_mbps,
        "delta_ul_mbps": ul_mbps,
        "heavy_download": heavy_dl,
        "heavy_upload": heavy_ul,
        "top_delta_flows": delta_flows[:15],
    }


def _analyze_global_datapath(meta):
    """分析全局 `show datapath session` 多轮快照（默认 5 次 × 5s），
    按五元组计算逐轮增量流量，归因并排序高流量客户端。"""
    samples = [s for s in (meta.get("global_datapath_samples") or [])
               if isinstance(s, dict) and s.get("available") and s.get("flows") is not None]
    if len(samples) < 2:
        return {"available": False, "snapshots": len(samples), "top_clients": []}

    umap = meta.get("global_user_map") or {}
    target_mac = (meta.get("victim_mac") or "").strip().lower()
    target_ip = ((meta.get("client_context") or {}).get("ip") or "").strip()
    target_ap = (meta.get("ap") or "").strip()
    ac_ips = {str(meta.get(k) or "").strip() for k in ("host", "user_host", "uac_host") if meta.get(k)}

    def _is_priv(ip_s):
        s = str(ip_s or "").strip()
        return (s.startswith("10.") or s.startswith("192.168.")
                or bool(re.match(r"^172\.(?:1[6-9]|2\d|3[01])\.", s)))

    def _to_flow_map(snap):
        mp = {}
        for f in snap.get("flows") or []:
            if isinstance(f, (list, tuple)) and len(f) >= 7:
                src, dst, prot, sport, dport = str(f[0]), str(f[1]), str(f[2]), str(f[3]), str(f[4])
                pkts, bts = int(f[5] or 0), int(f[6] or 0)
                dest = str(f[8]) if len(f) >= 9 else ""
            elif isinstance(f, dict):
                src = str(f.get("src") or "")
                dst = str(f.get("dst") or "")
                prot = str(f.get("prot") or "")
                sport = str(f.get("sport") or "")
                dport = str(f.get("dport") or "")
                pkts = int(f.get("pkts") or 0)
                bts = int(f.get("bytes") or 0)
                dest = str(f.get("dest") or "")
            else:
                continue
            mp[(src, dst, prot, sport, dport)] = (pkts, bts, dest)
        return mp

    def _is_client_ip(ip_s, dest_s):
        if ip_s in ac_ips:
            return False
        if ip_s in umap:
            return True
        if not umap and _is_priv(ip_s):
            return True
        # 若 dest 为 tunnel 隧道接口且为私网 IP，也视为无线客户端
        if dest_s and "tunnel" in dest_s.lower() and _is_priv(ip_s):
            return True
        return False

    fmaps = [_to_flow_map(s) for s in samples]
    client_stats = {}

    def _ensure(ip_s):
        if ip_s not in client_stats:
            u = umap.get(ip_s) or {}
            mac = (u.get("mac") or "").lower() or None
            client_stats[ip_s] = {
                "ip": ip_s,
                "mac": mac,
                "name": u.get("name"),
                "hostname": u.get("hostname"),
                "ap_name": u.get("ap_name"),
                "essid": u.get("essid"),
                "role": u.get("role"),
                "forward_mode": u.get("forward_mode"),
                "user_type": u.get("user_type"),
                "dl_bytes": 0, "ul_bytes": 0,
                "dl_pkts": 0, "ul_pkts": 0,
                "peak_dl_mbps": 0.0, "peak_ul_mbps": 0.0, "peak_total_mbps": 0.0,
                "active_flows": 0,
                "is_target": bool((target_ip and ip_s == target_ip) or (target_mac and mac == target_mac)),
                "same_ap": bool(target_ap and u.get("ap_name") and u.get("ap_name") == target_ap),
                "wireless_tunnel": False,
            }
        return client_stats[ip_s]

    total_dt = 0.0
    intervals = 0
    for i in range(1, len(samples)):
        t_prev = samples[i - 1].get("ts")
        t_cur = samples[i].get("ts")
        if t_prev is None or t_cur is None or t_cur <= t_prev:
            continue
        dt_i = max(0.001, float(t_cur) - float(t_prev))
        total_dt += dt_i
        intervals += 1
        prev_m = fmaps[i - 1]
        cur_m = fmaps[i]
        iv_dl = {}
        iv_ul = {}

        for (src, dst, prot, sport, dport), (c_pkts, c_bytes, dest) in cur_m.items():
            prev_val = prev_m.get((src, dst, prot, sport, dport))
            if prev_val is not None:
                p_pkts, p_bytes, _ = prev_val
                if c_bytes < p_bytes or c_pkts < p_pkts:
                    continue
                db = c_bytes - p_bytes
                dp = c_pkts - p_pkts
            else:
                db = c_bytes
                dp = c_pkts
            if db <= 0 and dp <= 0:
                continue

            is_tun = bool(dest and "tunnel" in dest.lower())
            if _is_client_ip(dst, dest):
                cs = _ensure(dst)
                cs["dl_bytes"] += db
                cs["dl_pkts"] += dp
                cs["active_flows"] += 1
                if is_tun:
                    cs["wireless_tunnel"] = True
                iv_dl[dst] = iv_dl.get(dst, 0) + db
            if _is_client_ip(src, dest):
                cs = _ensure(src)
                cs["ul_bytes"] += db
                cs["ul_pkts"] += dp
                cs["active_flows"] += 1
                if is_tun:
                    cs["wireless_tunnel"] = True
                iv_ul[src] = iv_ul.get(src, 0) + db

        for ip_k in set(list(iv_dl.keys()) + list(iv_ul.keys())):
            cs = client_stats[ip_k]
            dl_mbps = (iv_dl.get(ip_k, 0) * 8.0) / dt_i / 1e6
            ul_mbps = (iv_ul.get(ip_k, 0) * 8.0) / dt_i / 1e6
            tot_mbps = dl_mbps + ul_mbps
            if dl_mbps > cs["peak_dl_mbps"]:
                cs["peak_dl_mbps"] = round(dl_mbps, 3)
            if ul_mbps > cs["peak_ul_mbps"]:
                cs["peak_ul_mbps"] = round(ul_mbps, 3)
            if tot_mbps > cs["peak_total_mbps"]:
                cs["peak_total_mbps"] = round(tot_mbps, 3)

    if total_dt <= 0:
        return {"available": False, "snapshots": len(samples), "top_clients": []}

    sum_all_bytes = sum(c["dl_bytes"] + c["ul_bytes"] for c in client_stats.values())
    rows = []
    for cs in client_stats.values():
        tot_b = cs["dl_bytes"] + cs["ul_bytes"]
        if tot_b <= 0:
            continue
        avg_dl = round((cs["dl_bytes"] * 8.0) / total_dt / 1e6, 3)
        avg_ul = round((cs["ul_bytes"] * 8.0) / total_dt / 1e6, 3)
        avg_tot = round(avg_dl + avg_ul, 3)
        share = round((tot_b / sum_all_bytes * 100.0), 1) if sum_all_bytes > 0 else 0.0
        high = bool(avg_tot >= 5.0 or cs["peak_total_mbps"] >= 10.0 or (share >= 25.0 and tot_b >= 1024 * 1024))
        row = dict(cs)
        row.update({
            "total_bytes": tot_b,
            "avg_dl_mbps": avg_dl,
            "avg_ul_mbps": avg_ul,
            "avg_total_mbps": avg_tot,
            "share_pct": share,
            "high_traffic": high,
        })
        rows.append(row)

    rows.sort(key=lambda x: (x["total_bytes"], x["peak_total_mbps"]), reverse=True)
    return {
        "available": True,
        "snapshots": len(samples),
        "intervals": intervals,
        "window_s": round(total_dt, 1),
        "total_clients_seen": len(rows),
        "total_bytes": sum_all_bytes,
        "max_sessions": max(s.get("total_sessions", 0) for s in samples),
        "high_traffic_count": sum(1 for r in rows if r["high_traffic"]),
        "top_clients": rows[:20],
    }


def _merge_datapath_sessions(meta):
    """合并首末两次 datapath session 快照：
    - 区分真实出向业务 ACL 拦截 (business_deny) vs 广播/NetBIOS 背景噪音 (noise_deny) vs 入向扫描保护 (inbound_deny)；
    - 合并双向零回包上游黑洞 (unanswered / dns_unanswered) 与 No-SYN (Y) / 状态丢失阻断 (DY) / Portal 重定向 (R) / 限速 (B)。
    """
    dps = []
    dp_start = ((meta.get("client_evidence_start") or {}).get("commands") or {}).get("datapath_sessions")
    if dp_start and dp_start.get("available"):
        dps.append(("client_evidence_start", dp_start))
    for idx_m, dp_m in enumerate(meta.get("datapath_samples") or []):
        if dp_m and dp_m.get("available"):
            dps.append(("datapath_sample_%d" % (idx_m + 1), dp_m))
    dp_end = ((meta.get("client_evidence_end") or {}).get("commands") or {}).get("datapath_sessions")
    if dp_end and dp_end.get("available"):
        dps.append(("client_evidence_end", dp_end))
    if not dps:
        return {"available": False, "deny_count": 0, "business_deny_count": 0,
                "noise_deny_count": 0, "inbound_deny_count": 0,
                "nosyn_count": 0, "nosyn_drop_count": 0,
                "unanswered_count": 0, "dns_unanswered_count": 0,
                "redirect_count": 0, "bw_policed_count": 0,
                "persisted_deny": 0, "persisted_business_deny": 0,
                "persisted_nosyn": 0, "persisted_unanswered": 0,
                "deny_samples": [], "business_deny_samples": [],
                "nosyn_samples": [], "unanswered_samples": [],
                "redirect_samples": [], "total_sessions": 0}

    from collect import _is_background_noise_flow

    d_phases, biz_d_phases, y_phases, unans_phases = {}, {}, {}, {}
    d_rows, biz_d_rows, y_rows, unans_rows, redir_rows, bw_rows = [], [], [], [], [], []
    noise_cnt, inbound_cnt, nosyn_drop_cnt, dns_unans_cnt, bw_cnt, bw_self_cnt = 0, 0, 0, 0, 0, 0
    nosyn_zero_cnt = 0
    ac_mgmt_ips = {str(meta.get(k) or "").strip() for k in ("host", "user_host", "uac_host") if meta.get(k)}
    ac_mgmt_ports = {"4343", "443", "22"}
    def _is_self_diag_flow(r):
        s_ip, d_ip = str(r.get("src") or "").strip(), str(r.get("dst") or "").strip()
        s_p, d_p = str(r.get("sport") or "").strip(), str(r.get("dport") or "").strip()
        return ((d_ip in ac_mgmt_ips and d_p in ac_mgmt_ports)
                or (s_ip in ac_mgmt_ips and s_p in ac_mgmt_ports))
    client_ip = dps[-1][1].get("ip")

    for phase, dp in dps:
        noise_cnt = max(noise_cnt, dp.get("noise_deny_count", 0))
        inbound_cnt = max(inbound_cnt, dp.get("inbound_deny_count", 0))
        nosyn_drop_cnt = max(nosyn_drop_cnt, dp.get("nosyn_drop_count", 0))
        dns_unans_cnt = max(dns_unans_cnt, dp.get("dns_unanswered_count", 0))
        raw_bw_samples = dp.get("bw_policed_samples") or []
        if raw_bw_samples:
            self_in_smp = sum(1 for br in raw_bw_samples if _is_self_diag_flow(br))
            real_in_smp = len(raw_bw_samples) - self_in_smp
            bw_self_cnt = max(bw_self_cnt, self_in_smp)
            for br in raw_bw_samples:
                if not _is_self_diag_flow(br) and br not in bw_rows:
                    bw_rows.append(br)
            # 若样本全部为采集器自身管理流量，则不把该快照计数算作限速命中
            if real_in_smp == 0 and self_in_smp > 0:
                bw_self_cnt = max(bw_self_cnt, int(dp.get("bw_policed_count", 0) or 0))
            else:
                bw_cnt = max(bw_cnt, max(0, int(dp.get("bw_policed_count", 0) or 0) - self_in_smp))
        else:
            bw_cnt = max(bw_cnt, dp.get("bw_policed_count", 0))

        # 兼容新版 business_deny_samples 与旧版/测试合成数据仅含 deny_samples 的情况
        raw_denies = dp.get("deny_samples") or []
        has_explicit_biz = "business_deny_samples" in dp
        biz_source = dp.get("business_deny_samples") or []

        for r in raw_denies:
            if _is_self_diag_flow(r):
                bw_self_cnt += 0  # 已在统一管理面过滤中排除
                continue
            k = (r.get("src"), r.get("dst"), r.get("prot"), r.get("dport"), r.get("flags"))
            if k not in d_phases:
                d_phases[k] = set()
                d_rows.append(r)
            d_phases[k].add(phase)
            if not has_explicit_biz:
                is_noise = _is_background_noise_flow(
                    r.get("src"), r.get("dst"), r.get("prot"), r.get("sport"), r.get("dport"))
                is_inb = bool(client_ip and r.get("dst") == client_ip and r.get("src") != client_ip and "C" in str(r.get("flags") or ""))
                if is_noise:
                    noise_cnt += 1
                elif is_inb:
                    inbound_cnt += 1
                else:
                    biz_source.append(r)
                if "Y" in str(r.get("flags") or ""):
                    nosyn_drop_cnt += 1

        for r in biz_source:
            k = (r.get("src"), r.get("dst"), r.get("prot"), r.get("dport"), r.get("flags"))
            if k not in biz_d_phases:
                biz_d_phases[k] = set()
                biz_d_rows.append(r)
            biz_d_phases[k].add(phase)

        for r in dp.get("nosyn_samples") or []:
            flags_s = str(r.get("flags") or "")
            # 若已被 D 丢弃(DY)、属于广播/NetBIOS/SMB 噪音、或为采集器自身管理面流量，统一排除
            if "D" in flags_s or r.get("noise") or _is_self_diag_flow(r):
                continue
            # 零包零字节占位表项单独统计，不计入有效 Y(No-SYN) 候选数
            if (r.get("pkts") or 0) == 0 and (r.get("bytes") or 0) == 0:
                nosyn_zero_cnt += 1
                continue
            k = (r.get("src"), r.get("dst"), r.get("prot"), r.get("dport"), r.get("flags"))
            if k not in y_phases:
                y_phases[k] = set()
                y_rows.append(r)
            y_phases[k].add(phase)

        for r in dp.get("unanswered_samples") or []:
            if _is_self_diag_flow(r):
                continue
            k = (r.get("src"), r.get("dst"), r.get("prot"), r.get("dport"))
            if k not in unans_phases:
                unans_phases[k] = set()
                unans_rows.append(r)
            unans_phases[k].add(phase)

        for r in dp.get("redirect_samples") or []:
            if r not in redir_rows:
                redir_rows.append(r)

    persisted_d = sum(1 for ps in d_phases.values() if len(ps) >= 2)
    persisted_biz_d = sum(1 for ps in biz_d_phases.values() if len(ps) >= 2)
    persisted_y = sum(1 for ps in y_phases.values() if len(ps) >= 2)
    persisted_u = sum(1 for ps in unans_phases.values() if len(ps) >= 2)
    dp_first = dps[0][1]
    dp_last = dps[-1][1]
    ts_start = dp_first.get("ts") or (meta.get("client_evidence_start") or {}).get("ts")
    ts_end = dp_last.get("ts") or (meta.get("client_evidence_end") or {}).get("ts")
    session_delta = _compute_datapath_session_delta(dp_first, dp_last, ts_start, ts_end, client_ip,
                                                    ac_mgmt_ips=ac_mgmt_ips)
    sample_series = []
    prev_dp, prev_ts = None, None
    for idx_s, (_ph, dp_s) in enumerate(dps):
        cur_ts = dp_s.get("ts")
        if cur_ts is None and _ph == "client_evidence_start":
            cur_ts = (meta.get("client_evidence_start") or {}).get("ts")
        elif cur_ts is None and _ph == "client_evidence_end":
            cur_ts = (meta.get("client_evidence_end") or {}).get("ts")
        iv_dl_mbps, iv_ul_mbps = None, None
        if prev_dp is not None and cur_ts is not None and prev_ts is not None and cur_ts > prev_ts:
            dt_i = max(0.001, float(cur_ts) - float(prev_ts))
            d_dl = (dp_s.get("total_dl_bytes") or 0) - (prev_dp.get("total_dl_bytes") or 0)
            d_ul = (dp_s.get("total_ul_bytes") or 0) - (prev_dp.get("total_ul_bytes") or 0)
            if d_dl >= 0:
                iv_dl_mbps = round((d_dl * 8.0) / dt_i / 1e6, 3)
            if d_ul >= 0:
                iv_ul_mbps = round((d_ul * 8.0) / dt_i / 1e6, 3)
        sample_series.append({
            "seq": idx_s + 1,
            "phase": _ph,
            "ts": cur_ts,
            "iso": dp_s.get("iso") or "",
            "total_sessions": dp_s.get("total_sessions", 0),
            "total_dl_bytes": dp_s.get("total_dl_bytes", 0),
            "total_ul_bytes": dp_s.get("total_ul_bytes", 0),
            "interval_dl_mbps": iv_dl_mbps,
            "interval_ul_mbps": iv_ul_mbps,
        })
        prev_dp, prev_ts = dp_s, cur_ts
    if session_delta.get("available"):
        session_delta["sample_count"] = len(dps)
        session_delta["sample_series"] = sample_series
    return {
        "available": True,
        "host": dp_last.get("host"), "ip": client_ip,
        "snapshots": len(dps),
        "sample_series": sample_series,
        "total_sessions": max(dp.get("total_sessions", 0) for _, dp in dps),
        "deny_count": len(d_rows), "persisted_deny": persisted_d,
        "business_deny_count": len(biz_d_rows), "persisted_business_deny": persisted_biz_d,
        "noise_deny_count": noise_cnt, "inbound_deny_count": inbound_cnt,
        "nosyn_count": len(y_rows), "persisted_nosyn": persisted_y,
        "nosyn_zero_placeholder_count": nosyn_zero_cnt,
        "nosyn_drop_count": nosyn_drop_cnt,
        "unanswered_count": len(unans_rows), "persisted_unanswered": persisted_u,
        "dns_unanswered_count": dns_unans_cnt,
        "redirect_count": len(redir_rows), "redirect_samples": redir_rows[:15],
        "bw_policed_count": bw_cnt, "bw_policed_self_filtered": bw_self_cnt,
        "bw_policed_samples": bw_rows[:15],
        "deny_samples": d_rows[:25],
        "business_deny_samples": biz_d_rows[:25],
        "nosyn_samples": y_rows[:25],
        "unanswered_samples": unans_rows[:25],
        "session_delta": session_delta,
    }


def analyze(path, hog_share=30.0, min_airtime_pct=1.0, verbose=True,
            victim_mac=None, offline_data=None):
    with open(path, encoding="utf-8") as f:
        d = json.load(f)
    meta, snaps = d["meta"], d["snaps"]
    if len(snaps) < 2:
        raise ValueError("需要至少 2 轮快照才能差分, 当前 %d" % len(snaps))
    s0, s1 = snaps[0], snaps[-1]
    dt = max(0.001, s1["ts"] - s0["ts"])
    out = {"meta": meta, "window_s": dt, "rounds": len(snaps),
           "radio": {}, "clients": [], "verdict": {}}

    vaps_per_radio = meta.get("vaps_per_radio") or {}

    # ---- radio 侧（含频谱底噪、PHY/FCS 错误帧、干扰占比与管理帧空口税）----
    for rd in s0["radios"].keys():
        kvs = [(s["radios"].get(rd) or {}).get("kv", {}) for s in snaps]
        cb = [gi(k, ["Channel Busy 1s"]) for k in kvs]
        cb = [x for x in cb if x is not None]
        cb64 = [gi(k, ["Channel Busy 64s"]) for k in kvs]
        cb64 = [x for x in cb64 if x is not None]
        nf = [gi(k, ["Current Noise Floor"]) for k in kvs]
        # ArubaOS radio-stats 返回无符号正数底噪幅度（如 "92" 代表 -92 dBm），统一归一化为负 dBm！
        nf = [(-abs(x) if x > 0 else x) for x in nf if x is not None]

        tx_t, _, _ = _pos_delta_series([gi(k, TX_TIME_KEYS) for k in kvs])
        rx_t, _, _ = _pos_delta_series([gi(k, RX_TIME_KEYS) for k in kvs])
        tx_b, _, _ = _pos_delta_series([gi(k, TX_BYTES_KEYS) for k in kvs])
        rx_b, _, _ = _pos_delta_series([gi(k, RX_BYTES_KEYS) for k in kvs])
        tx_t, rx_t, tx_b, rx_b = tx_t or 0, rx_t or 0, tx_b or 0, rx_b or 0

        mb_all, mb_per_round_max = [], []
        intf_all = []
        cca_our_all, cca_other_all, cca_intf_all = [], [], []
        for k in kvs:
            pts = _parse_int_list(k.get("Ch Busy perct @ beacon intvl"))
            if pts:
                mb_all.extend(pts)
                mb_per_round_max.append(max(pts))
            else:
                mb_per_round_max.append(None)
            ipts = _parse_int_list(
                k.get("Interference TimePerct @ beacon intvl")
                or k.get("Non-WiFi Busy @ beacon intvl"))
            if ipts:
                intf_all.extend(ipts)
            # AOS 8.13 原生硬件 CCA 三分法（本 BSS / 他 BSS / 非 Wi-Fi 干扰）
            c_our = gi(k, ["CCA percentage of our bss"])
            c_oth = gi(k, ["CCA percentage of other bss"])
            c_int = gi(k, ["CCA percentage of interference"])
            if c_our is not None:
                cca_our_all.append(c_our)
            if c_oth is not None:
                cca_other_all.append(c_oth)
            if c_int is not None:
                cca_intf_all.append(c_int)
                intf_all.append(c_int)

        wmm_vo, _, _ = _pos_delta_series([gi(k, ["Tx WMM [VO] Dropped"]) for k in kvs])
        wmm_vi, _, _ = _pos_delta_series([gi(k, ["Tx WMM [VI] Dropped"]) for k in kvs])
        wmm_be, _, _ = _pos_delta_series([gi(k, ["Tx WMM [BE] Dropped"]) for k in kvs])
        ps_to, _, _ = _pos_delta_series([gi(k, ["Tx Powersave Queue Timeouts"]) for k in kvs])
        drop_ret, _, _ = _pos_delta_series([gi(k, ["Tx Dropped After Retry"]) for k in kvs])
        drop_nb, _, _ = _pos_delta_series([gi(k, ["Tx Dropped No Buffer"]) for k in kvs])
        ch_chg, _, _ = _pos_delta_series([gi(k, ["Channel Changes"]) for k in kvs])
        rad_rst, _, _ = _pos_delta_series([gi(k, ["Total Radio Resets"]) for k in kvs])

        # 物理层真实错帧 (CRC / FCS / PLCP / PHY Error) 与 PHY Events 严格拆分，绝不把 PHY Events 混入错帧率！
        phy_errs, _, _ = _pos_delta_series([
            gi_regex(k, r"^(?:Rx\s+)?(?:PHY|PLCP|FCS|CRC)\s+Err") for k in kvs])
        phy_events, _, _ = _pos_delta_series([
            gi_regex(k, r"^(?:Rx\s+)?PHY\s+Event") for k in kvs])
        rts_ok, _, _ = _pos_delta_series([gi(k, ["Tx RTS Success"]) for k in kvs])
        rts_fail, _, _ = _pos_delta_series([gi(k, ["Tx RTS Failed"]) for k in kvs])
        anul_rej, _, _ = _pos_delta_series([
            gi_regex(k, r"^ANUL\s+(?:Assoc|Auth|Max\s+STA|Dos\s+STA)\s+Rejects") for k in kvs])
        tx_frm_tot, _, _ = _pos_delta_series([gi(k, ["Tx Frames Transmitted"]) for k in kvs])
        rx_frm_tot, _, _ = _pos_delta_series([gi(k, ["Rx Frames Received"]) for k in kvs])
        tx_mgmt, _, _ = _pos_delta_series([
            gi_regex(k, r"^Tx\s+(?:Mgmt|Management|Beacon)\s+Frames") for k in kvs])
        bcast_frm, _, _ = _pos_delta_series([
            gi_regex(k, r"^(?:Tx|Rx)\s+(?:Broadcast|Multicast|Bcast|Mcast)\s+(?:Data\s+)?Frames") for k in kvs])

        ap_tx_pct = pct(tx_t / 1e6, dt)
        ap_rx_pct = pct(rx_t / 1e6, dt)
        phy_err_per_s = round((phy_errs or 0) / dt, 1) if (phy_errs is not None and dt) else None
        phy_events_per_s = round((phy_events or 0) / dt, 1) if (phy_events is not None and dt) else None
        rx_err_ratio_pct = (
            round(pct(phy_errs, (rx_frm_tot or 0) + phy_errs), 1)
            if (phy_errs is not None and rx_frm_tot is not None and (rx_frm_tot + phy_errs) >= 50)
            else None
        )
        mgmt_share_pct = round(pct(tx_mgmt, tx_frm_tot), 1) if (tx_mgmt is not None and tx_frm_tot and tx_frm_tot >= 100) else None

        out["radio"][rd] = {
            "band": None, "eirp": None, "max_eirp": None, "width_mhz": 20,
            "vaps_count": vaps_per_radio.get(str(rd)),
            "eirp_asymmetry_risk": False,
            "channel_busy_1s_avg": sum(cb) / len(cb) if cb else None,
            "channel_busy_1s_p95": _percentile(cb, 95) if cb else None,
            "channel_busy_1s_max": max(cb) if cb else None,
            "channel_busy_1s_min": min(cb) if cb else None,
            "channel_busy_64s_avg": sum(cb64) / len(cb64) if cb64 else None,
            "channel_busy_series": cb,
            "microburst_max": max(mb_all) if mb_all else None,
            "microburst_p95": _percentile(mb_all, 95) if mb_all else None,
            "microburst_over_50_cnt": sum(1 for x in mb_all if x >= 50) if mb_all else 0,
            "microburst_samples": len(mb_all),
            "microburst_per_round_max": mb_per_round_max,
            "interference_peak_pct": max(intf_all) if intf_all else None,
            "interference_avg_pct": round(sum(intf_all) / len(intf_all), 1) if intf_all else None,
            "cca_our_bss_avg_pct": round(sum(cca_our_all) / len(cca_our_all), 1) if cca_our_all else None,
            "cca_other_bss_avg_pct": round(sum(cca_other_all) / len(cca_other_all), 1) if cca_other_all else None,
            "cca_interference_avg_pct": round(sum(cca_intf_all) / len(cca_intf_all), 1) if cca_intf_all else None,
            "noise_floor": nf[-1] if nf else None,
            "noise_floor_avg": round(sum(nf) / len(nf), 1) if nf else None,
            "noise_floor_min": min(nf) if nf else None,
            "noise_floor_max": max(nf) if nf else None,
            "phy_fcs_errors": phy_errs,
            "phy_err_per_s": phy_err_per_s,
            "phy_events_delta": phy_events,
            "phy_events_per_s": phy_events_per_s,
            "rx_err_ratio_pct": rx_err_ratio_pct,
            "rts_success_delta": rts_ok,
            "rts_failed_delta": rts_fail,
            "rts_fail_pct": (round(pct(rts_fail, (rts_ok or 0) + rts_fail), 1)
                             if (rts_fail is not None and ((rts_ok or 0) + rts_fail) >= 20) else None),
            "anul_rejects_delta": anul_rej or 0,
            "mgmt_frame_share_pct": mgmt_share_pct,
            "bcast_mcast_frames": bcast_frm,
            "tx_frames_delta": tx_frm_tot, "rx_frames_delta": rx_frm_tot,
            "wmm_vo_drops": wmm_vo or 0, "wmm_vi_drops": wmm_vi or 0,
            "wmm_be_drops": wmm_be or 0,
            "wmm_total_drops": (wmm_vo or 0) + (wmm_vi or 0) + (wmm_be or 0),
            "ps_queue_timeouts": ps_to or 0,
            "tx_dropped_after_retry": drop_ret or 0,
            "tx_dropped_no_buffer": drop_nb or 0,
            "channel_changes": ch_chg or 0, "radio_resets": rad_rst or 0,
            "ap_tx_airtime_us": tx_t, "ap_rx_airtime_us": rx_t,
            "ap_tx_airtime_pct": ap_tx_pct, "ap_rx_airtime_pct": ap_rx_pct,
            "ap_total_airtime_pct": ap_tx_pct + ap_rx_pct,
            "ap_tx_bytes": tx_b, "ap_rx_bytes": rx_b,
            "ap_tx_throughput_mbps": tx_b * 8 / dt / 1e6 if dt else 0,
            "ap_rx_throughput_mbps": rx_b * 8 / dt / 1e6 if dt else 0,
        }

    for r in (meta.get("ap_info") or {}).get("radios", []):
        k = str(r.get("radio"))
        if k in out["radio"]:
            eirp = r.get("eirp")
            chan_s = r.get("chan")
            out["radio"][k]["band"] = r.get("band")
            out["radio"][k]["chan"] = chan_s
            out["radio"][k]["ht"] = r.get("ht")
            out["radio"][k]["width_mhz"] = r.get("width_mhz") or _infer_width_mhz(chan_s)
            out["radio"][k]["eirp"] = eirp
            out["radio"][k]["max_eirp"] = r.get("max_eirp")
            out["radio"][k]["eirp_asymmetry_risk"] = False
            out["radio"][k]["clients_at_start"] = r.get("clients")

    # ---- client 侧（全轮正向差分 + 双向 Tx/Rx MCS + 频宽/空间流/Legacy + 双 SNR）----
    ct_by_round = [{r["mac"]: r for r in s["client_table"]["rows"]} for s in snaps]
    st_by_round = [s.get("stations") or {} for s in snaps]
    all_macs = sorted({m for ct in ct_by_round for m in ct})
    rows = []
    for mac in all_macs:
        ct_seq = [ct.get(mac) for ct in ct_by_round]
        present_ct = [c for c in ct_seq if c is not None]
        first_c, last_c = present_ct[0], present_ct[-1]
        st_seq = [(st.get(mac) or {}).get("kv", {}) for st in st_by_round]
        st_errs = [(st.get(mac) or {}).get("error") for st in st_by_round
                   if (st.get(mac) or {}).get("error")]

        rec = {
            "mac": mac,
            "essid": last_c.get("essid") or first_c.get("essid"),
            "radio": last_c.get("radio") if last_c.get("radio") is not None else first_c.get("radio"),
            "bss_chan": last_c.get("bss_chan") or first_c.get("bss_chan"),
            "bss_band": last_c.get("bss_band") or first_c.get("bss_band"),
            "forwarding_mode": last_c.get("forwarding_mode") or first_c.get("forwarding_mode"),
            "phy_type": last_c.get("phy_type") or first_c.get("phy_type"),
            "ht_state": last_c.get("ht_state") or first_c.get("ht_state"),
            "tx_chains": last_c.get("tx_chains") or first_c.get("tx_chains"),
            "mfp_status": last_c.get("mfp_status") or first_c.get("mfp_status"),
            "uapsd": last_c.get("uapsd") or first_c.get("uapsd"),
            "twt": last_c.get("twt") or first_c.get("twt"),
            "ps_qlen_max": max([c.get("ps_qlen") for c in present_ct if c.get("ps_qlen") is not None], default=0),
            "present_both": bool(ct_seq[0] and ct_seq[-1]),
            "rounds_present": len(present_ct),
        }

        tx_pkts, rst_txp, _ = _pos_delta_series([c["tx_pkts"] if c else None for c in ct_seq])
        rx_pkts, _, _ = _pos_delta_series([c["rx_pkts"] if c else None for c in ct_seq])
        tx_ret, _, _ = _pos_delta_series([c["tx_retries"] if c else None for c in ct_seq])
        # 优先交叉参考 client-stats advanced 中的精确数据帧重传计数（兼容 AOS 8.13 'Tx Data Transmitted Retried'）
        st_tx_df, _, _ = _pos_delta_series([gi(k, ["Tx Data Frames", "Tx Data Transmitted", "Tx Data Frames Transmitted"]) for k in st_seq])
        st_tx_ret, _, _ = _pos_delta_series([gi(k, ["Tx Data Transmitted Retried", "Tx Data Frames Retried", "Tx Retry Frames", "Tx Success With Retry"]) for k in st_seq])

        rec["tx_pkts"] = tx_pkts
        rec["rx_pkts"] = rx_pkts
        rec["tx_retries"] = tx_ret
        rec["counter_resets"] = rst_txp
        if st_tx_df and st_tx_df >= MIN_RETRY_PKTS and st_tx_ret is not None:
            rec["retry_rate_pct"] = min(100.0, pct(st_tx_ret, st_tx_df))
            rec["retry_sample_sufficient"] = True
        else:
            rec["retry_rate_pct"] = min(100.0, pct(tx_ret, tx_pkts)) if (tx_ret is not None and tx_pkts) else (0.0 if tx_pkts == 0 else None)
            rec["retry_sample_sufficient"] = bool(tx_pkts is not None and tx_pkts >= MIN_RETRY_PKTS)

        ack_snrs = [c["ack_snr"] for c in present_ct if c.get("ack_snr") is not None]
        rx_snrs = [c["rx_snr"] for c in present_ct if c.get("rx_snr") is not None]
        hcs = [c["health_c"] for c in present_ct if c.get("health_c") is not None]
        rx_rates = [c["rx_rate"] for c in present_ct if c.get("rx_rate") is not None]
        tx_rates = [c["tx_rate"] for c in present_ct if c.get("tx_rate") is not None]
        ps_states = [c.get("ps_state") for c in present_ct if c.get("ps_state")]

        rec["ack_snr_start"] = ack_snrs[0] if ack_snrs else None
        rec["ack_snr_end"] = ack_snrs[-1] if ack_snrs else None
        rec["ack_snr_min"] = min(ack_snrs) if ack_snrs else None
        rec["ack_snr_avg"] = round(sum(ack_snrs) / len(ack_snrs), 1) if ack_snrs else None
        rec["ack_snr_delta"] = (ack_snrs[-1] - ack_snrs[0]) if len(ack_snrs) >= 2 else None
        rec["rx_snr_end"] = rx_snrs[-1] if rx_snrs else None
        rec["rx_snr_min"] = min(rx_snrs) if rx_snrs else None
        rec["rx_snr_avg"] = round(sum(rx_snrs) / len(rx_snrs), 1) if rx_snrs else None
        rec["snr_gap_db"] = (
            round(rec["ack_snr_avg"] - rec["rx_snr_avg"], 1)
            if (rec["ack_snr_avg"] is not None and rec["rx_snr_avg"] is not None) else None
        )

        rec["health_c_start"] = hcs[0] if hcs else None
        rec["health_c_end"] = hcs[-1] if hcs else None
        rec["health_c_min"] = min(hcs) if hcs else None
        rec["health_c_delta"] = (hcs[-1] - hcs[0]) if len(hcs) >= 2 else None
        rec["tx_rate_end"] = last_c.get("tx_rate")
        rec["tx_rate_min"] = min(tx_rates) if tx_rates else None
        rec["tx_rate_avg"] = round(sum(tx_rates) / len(tx_rates), 1) if tx_rates else None
        rec["rx_rate_end"] = last_c.get("rx_rate")
        rec["rx_rate_min"] = min(rx_rates) if rx_rates else None
        rec["rx_rate_avg"] = round(sum(rx_rates) / len(rx_rates), 1) if rx_rates else None
        rec["idle_end"] = last_c.get("idle")
        rec["ps_state_end"] = last_c.get("ps_state")
        rec["ps_awake_ratio"] = (
            round(sum(1 for p in ps_states if "awake" in p.lower() or "active" in p.lower()) / len(ps_states), 2)
            if ps_states else None)

        tx_b, _, _ = _pos_delta_series([gi(k, TX_BYTES_KEYS) for k in st_seq])
        rx_b, _, _ = _pos_delta_series([gi(k, RX_BYTES_KEYS) for k in st_seq])
        bytes_src = "station-stats" if tx_b is not None else None
        if tx_b is None:
            ct_tb, _, _ = _pos_delta_series([c.get("tx_bytes") if c else None for c in ct_seq])
            if ct_tb is not None:
                tx_b, bytes_src = ct_tb, "client-table"
        if rx_b is None:
            ct_rb, _, _ = _pos_delta_series([c.get("rx_bytes") if c else None for c in ct_seq])
            if ct_rb is not None:
                rx_b = ct_rb
        rec["tx_bytes"] = tx_b
        rec["rx_bytes"] = rx_b
        rec["bytes_source"] = bytes_src

        tx_a, _, _ = _pos_delta_series([gi(k, TX_TIME_KEYS) for k in st_seq])
        rx_a, _, _ = _pos_delta_series([gi(k, RX_TIME_KEYS) for k in st_seq])
        rec["tx_airtime_us"] = tx_a
        rec["rx_airtime_us"] = rx_a
        rec["airtime_us"] = (tx_a + rx_a) if (tx_a is not None and rx_a is not None) else None

        peak_round_pct = 0.0
        for i in range(1, len(snaps)):
            dtr = max(0.001, snaps[i]["ts"] - snaps[i - 1]["ts"])
            t0, t1 = gi(st_seq[i - 1], TX_TIME_KEYS), gi(st_seq[i], TX_TIME_KEYS)
            r0, r1 = gi(st_seq[i - 1], RX_TIME_KEYS), gi(st_seq[i], RX_TIME_KEYS)
            if None not in (t0, t1, r0, r1) and t1 >= t0 and r1 >= r0:
                rp = pct(((t1 - t0) + (r1 - r0)) / 1e6, dtr)
                if rp > peak_round_pct:
                    peak_round_pct = rp
        rec["peak_round_airtime_pct"] = round(peak_round_pct, 3)

        # 双向 MCS 0-13 分布 + 频宽/空间流/Legacy 物理画像
        rec["mcs"] = _extract_mcs_profile(st_seq, direction="tx")
        rec["rx_mcs"] = _extract_mcs_profile(st_seq, direction="rx")
        rec["phy_details"] = _extract_phy_Link_details(st_seq)

        # 上行重传率 + 终端级真实丢包 (Tx Dropped After Retry / WMM / PS / Decrypt Error)
        rx_df, _, _ = _pos_delta_series([gi(k, ["Rx Data Frames"]) for k in st_seq])
        rx_df_ret, _, _ = _pos_delta_series([gi(k, ["Rx Data Frames Retried", "Rx Retry Frames"]) for k in st_seq])
        rec["rx_data_frames"] = rx_df
        rec["rx_data_retried"] = rx_df_ret
        rec["rx_retry_rate_pct"] = (
            min(100.0, pct(rx_df_ret, rx_df)) if (rx_df_ret is not None and rx_df) else None)
        rec["rx_retry_sample_sufficient"] = bool(rx_df is not None and rx_df >= MIN_RETRY_PKTS)

        c_vo, _, _ = _pos_delta_series([gi(k, ["Tx WMM [VO] Dropped"]) for k in st_seq])
        c_vi, _, _ = _pos_delta_series([gi(k, ["Tx WMM [VI] Dropped"]) for k in st_seq])
        c_be, _, _ = _pos_delta_series([gi(k, ["Tx WMM [BE] Dropped"]) for k in st_seq])
        c_ps, _, _ = _pos_delta_series([gi(k, ["Tx Powersave Queue Timeouts"]) for k in st_seq])
        c_dr, _, _ = _pos_delta_series([gi(k, ["Tx Dropped After Retry"]) for k in st_seq])
        c_nb, _, _ = _pos_delta_series([gi(k, ["Tx Dropped No Buffer"]) for k in st_seq])
        c_ma, _, _ = _pos_delta_series([gi(k, ["Tx Missed ACKs"]) for k in st_seq])
        c_mr, _, _ = _pos_delta_series([gi(k, ["Tx Multiple Retries"]) for k in st_seq])
        c_uapsd_d, _, _ = _pos_delta_series([gi(k, ["Tx UAPSD OverflowDrop"]) for k in st_seq])
        c_eap_d, _, _ = _pos_delta_series([gi(k, ["Tx EAPOL Frames Dropped"]) for k in st_seq])
        c_fd, _, _ = _pos_delta_series([gi(k, ["Tx Frames Dropped"]) for k in st_seq])
        c_ag_ok, _, _ = _pos_delta_series([gi(k, ["Tx AGGR Good"]) for k in st_seq])
        c_ag_un, _, _ = _pos_delta_series([gi(k, ["Tx AGGR Unaggr"]) for k in st_seq])
        tx_ideal, _, _ = _pos_delta_series([gi(k, ["Tx Time Data (Ideal)"]) for k in st_seq])
        c_dec_err, _, _ = _pos_delta_series([
            gi_regex(k, r"^Rx\s+(?:Decrypt|MIC|TKIP|CCMP)\s+(?:Err|Fail|Drop)") for k in st_seq])
        rec["wmm_vo_drops"] = c_vo or 0
        rec["wmm_vi_drops"] = c_vi or 0
        rec["wmm_be_drops"] = c_be or 0
        rec["ps_timeouts"] = c_ps or 0
        rec["tx_dropped_after_retry"] = c_dr or 0
        rec["tx_dropped_no_buffer"] = c_nb or 0
        rec["tx_missed_acks"] = c_ma or 0
        rec["tx_multiple_retries"] = c_mr or 0
        rec["tx_uapsd_overflow"] = c_uapsd_d or 0
        rec["tx_eapol_dropped"] = c_eap_d or 0
        rec["tx_frames_dropped"] = c_fd or 0
        rec["rx_decrypt_errors"] = c_dec_err or 0
        ag_tot = (c_ag_ok or 0) + (c_ag_un or 0)
        rec["ampdu_aggr_pct"] = round(pct(c_ag_ok or 0, ag_tot), 1) if ag_tot >= 20 else None
        rec["airtime_inflation_ratio"] = (
            round(tx_a / float(tx_ideal), 2)
            if (tx_a and tx_ideal and tx_ideal >= 1000) else None
        )
        last_st_kv = next((kv for kv in reversed(st_seq) if kv), {})
        rd_nf = (out["radio"].get(str(rec.get("radio"))) or {}).get("noise_floor")
        rd_nf_abs = abs(rd_nf) if rd_nf is not None else None
        ctl_snrs = {}
        for ci in range(4):
            sv = gi(last_st_kv, ["Rx Last SNR CTL%d" % ci])
            # 过滤 2x2 AP 未装配天线链 (CTL2/CTL3) 返回的无效底噪幅值哨兵（如 92 = |-92 dBm|；真实 Wi-Fi SNR 不可能 >=85 dB）
            if sv is not None and 0 < sv < 85 and (rd_nf_abs is None or sv != rd_nf_abs):
                ctl_snrs["CTL%d" % ci] = sv
        rec["ctl_chain_snrs"] = ctl_snrs
        rec["ctl_chain_imbalance_db"] = (
            (max(ctl_snrs.values()) - min(ctl_snrs.values()))
            if len(ctl_snrs) >= 2 else None
        )

        rec["tx_throughput_mbps"] = (tx_b * 8 / dt / 1e6) if (tx_b is not None and dt) else None
        rec["rx_throughput_mbps"] = (rx_b * 8 / dt / 1e6) if (rx_b is not None and dt) else None
        max_rates = [gi(k, ["Max Negotiated Tx Rate (Kbps)", "Max Negotiated Rate (Kbps)"]) for k in st_seq
                     if gi(k, ["Max Negotiated Tx Rate (Kbps)", "Max Negotiated Rate (Kbps)"]) is not None]
        rec["max_tx_rate_kbps"] = max_rates[-1] if max_rates else None
        if rec["max_tx_rate_kbps"] and rec["max_tx_rate_kbps"] > 0 and rec["tx_rate_avg"]:
            max_mbps = rec["max_tx_rate_kbps"] / 1000.0
            rec["tx_rate_efficiency_pct"] = round(min(100.0, pct(rec["tx_rate_avg"], max_mbps)), 1)
        else:
            rec["tx_rate_efficiency_pct"] = None
        rec["station_error"] = st_errs[-1] if st_errs else None
        rows.append(rec)

    tot_air = sum(r["airtime_us"] for r in rows if r["airtime_us"])
    tot_txb = sum(r["tx_bytes"] for r in rows if r["tx_bytes"])
    tot_rxb = sum(r["rx_bytes"] for r in rows if r["rx_bytes"])
    for r in rows:
        r["airtime_share_pct"] = pct(r["airtime_us"], tot_air) if r["airtime_us"] else 0.0
        r["tx_bytes_share_pct"] = pct(r["tx_bytes"], tot_txb) if r["tx_bytes"] else 0.0
        r["airtime_pct_of_window"] = pct((r["airtime_us"] or 0) / 1e6, dt)
        r["airtime_pct_of_channel"] = r["airtime_pct_of_window"]
    rows.sort(key=lambda r: -(r["airtime_us"] or 0))
    out["clients"] = rows
    out["total_client_airtime_us"] = tot_air
    out["total_client_airtime_pct_of_window"] = pct(tot_air / 1e6, dt)
    out["total_tx_bytes"] = tot_txb
    out["total_rx_bytes"] = tot_rxb

    # ---- 5G + 2.4G + 6G 同频与主副重叠信道邻居（先于 per_radio 计算，以便注入频谱细分定界）----
    out["cochannel_5g"] = _cochannel_band(meta, out["radio"], band="5GHz")
    out["cochannel_24g"] = _cochannel_band(meta, out["radio"], band="2.4GHz")

    # ---- 分 radio 归集（硬件级 ap_air_pct 下界保护 + radio-summary 交叉兜底）----
    rs_by_band = {}
    for rs_r in ((meta.get("radio_summary") or {}).get("radios") or []):
        if isinstance(rs_r, dict) and rs_r.get("band"):
            rs_by_band[str(rs_r["band"]).lower()] = rs_r

    out["per_radio"] = {}
    for rd, rv in out["radio"].items():
        mine = [r for r in rows if str(r.get("radio")) == rd]
        air = sum(r["airtime_us"] or 0 for r in mine)
        cli_air_pct = pct(air / 1e6, dt)
        ap_air_pct = rv.get("ap_total_airtime_pct") or 0.0
        missing_st = [r["mac"] for r in mine
                      if r["airtime_us"] is None and ((r.get("tx_pkts") or 0) + (r.get("rx_pkts") or 0)) > 0]
        # 硬件级不变式：本 AP 在该射频上的真实空口占用绝不可能低于 radio-stats 的 Tx+Rx Data Time！
        eff_own_pct = max(cli_air_pct, ap_air_pct)
        rs_match = rs_by_band.get(str(rv.get("band") or "").lower()) or {}
        cb_avg = rv["channel_busy_1s_avg"]
        if cb_avg is None and rs_match.get("util_pct") is not None:
            cb_avg = float(rs_match["util_pct"])
        nf_val = rv.get("noise_floor")
        if nf_val is None and rs_match.get("noise_floor") is not None:
            nf_val = rs_match["noise_floor"]
        intf_pk = rv.get("interference_peak_pct")
        if intf_pk is None and rs_match.get("interference_pct") is not None:
            intf_pk = rs_match["interference_pct"]
        cc_key = "cochannel_24g" if (rv.get("band") or "").startswith("2.4") else "cochannel_5g"
        cc_rd = ((out.get(cc_key) or {}).get("radios") or {}).get(str(rd)) or {}
        out["per_radio"][rd] = {
            "band": rv.get("band"), "chan": rv.get("chan"),
            "width_mhz": rv.get("width_mhz"), "vaps_count": rv.get("vaps_count"),
            "eirp": rv.get("eirp"), "eirp_asymmetry_risk": False,
            "noise_floor": nf_val,
            "phy_err_per_s": rv.get("phy_err_per_s"),
            "phy_events_per_s": rv.get("phy_events_per_s"),
            "rx_err_ratio_pct": rv.get("rx_err_ratio_pct"),
            "interference_peak_pct": intf_pk,
            "interference_avg_pct": rv.get("interference_avg_pct"),
            "cca_our_bss_avg_pct": rv.get("cca_our_bss_avg_pct"),
            "cca_other_bss_avg_pct": rv.get("cca_other_bss_avg_pct"),
            "cca_interference_avg_pct": rv.get("cca_interference_avg_pct"),
            "rs_tm_avg": rs_match.get("tm_avg"),
            "mgmt_frame_share_pct": rv.get("mgmt_frame_share_pct"),
            "n_strong_fresh_neighbors": cc_rd.get("n_strong_fresh", 0),
            "n_pri_sec_collisions": cc_rd.get("n_pri_sec_collisions", 0),
            "non_standard_24g_chan": cc_rd.get("non_standard_24g_chan", False),
            "channel_busy_avg_pct": cb_avg,
            "channel_busy_p95_pct": rv.get("channel_busy_1s_p95"),
            "channel_busy_max_pct": rv["channel_busy_1s_max"],
            "channel_busy_samples": len(rv.get("channel_busy_series") or []),
            "microburst_max": rv.get("microburst_max"), "microburst_p95": rv.get("microburst_p95"),
            "microburst_samples": rv.get("microburst_samples", 0),
            "n_clients": len(mine), "clients": [r["mac"] for r in mine],
            "client_airtime_us": air, "client_airtime_pct_of_window": cli_air_pct,
            "ap_radio_airtime_pct": ap_air_pct, "effective_own_airtime_pct": eff_own_pct,
            "missing_station_stats_clients": missing_st,
            "client_tx_bytes": sum(r["tx_bytes"] or 0 for r in mine),
            "external_busy_pct": None,
        }

    # ---- 顶层判定 ----
    busiest_rd = max(
        out["per_radio"].keys(),
        key=lambda k: out["per_radio"][k]["channel_busy_avg_pct"] or -1,
    ) if out["per_radio"] else None
    bpr = out["per_radio"].get(busiest_rd) if busiest_rd else {}
    own = max(
        out["total_client_airtime_pct_of_window"],
        max((pr.get("ap_radio_airtime_pct") or 0.0 for pr in out["per_radio"].values()), default=0.0),
    )
    max_cb = (bpr.get("channel_busy_avg_pct") or 0.0) if bpr else 0.0
    hogs = [r for r in rows
            if r["airtime_share_pct"] >= hog_share
            and r["airtime_pct_of_window"] >= min_airtime_pct]
    v = {"hog_share_threshold_pct": hog_share,
         "min_airtime_pct_of_window": min_airtime_pct,
         "own_airtime_pct_of_window": own, "busiest_radio": busiest_rd,
         "max_channel_busy_avg_pct": max_cb,
         "hogs": [r["mac"] for r in hogs],
         "external_busy_pct": None}
    if hogs:
        v["conclusion"] = "HYPOTHESIS_B_SUPPORTED"
        v["statement"] = ("存在 airtime 占比 >= %.0f%% 且占窗口 >= %.1f%% 的客户端: %s"
                          % (hog_share, min_airtime_pct, ", ".join(v["hogs"])))
    else:
        v["conclusion"] = "HYPOTHESIS_B_REJECTED"
        v["statement"] = ("无客户端同时满足 airtime 占比 >= %.0f%% 且占窗口 >= %.1f%%; "
                          "本 AP 射频数据空口占窗口 %.3f%%"
                          % (hog_share, min_airtime_pct, own))
    if tot_txb:
        top = max(rows, key=lambda r: r["tx_bytes"] or 0)
        v["top_tx_client"] = top["mac"]
        v["top_tx_share_pct"] = top["tx_bytes_share_pct"]
        v["top_tx_throughput_mbps"] = top["tx_throughput_mbps"]
        v["hypothesis_a"] = ("OBSERVED" if top["tx_bytes_share_pct"] >= 50 else "NO_DOMINANT")
    out["verdict"] = v

    # ---- 受害者相关性检验（校准 Wi-Fi 4/5/6 A-MPDU 重传基线 + 动态速率模型 + L2 真实丢包）----
    victims = []
    for r in rows:
        reasons = []
        if (r.get("tx_dropped_after_retry") or 0) > 0:
            reasons.append("重传耗尽丢包 %d 帧" % r["tx_dropped_after_retry"])
        rr = r.get("retry_rate_pct")
        if rr is not None and rr >= 18.0 and r.get("retry_sample_sufficient"):
            reasons.append("下行重传率 %.1f%%" % rr)
        rxr = r.get("rx_retry_rate_pct")
        if rxr is not None and rxr >= 20.0 and r.get("rx_retry_sample_sufficient"):
            reasons.append("上行重传率 %.1f%%" % rxr)
        tr = r.get("tx_rate_end")
        eff = r.get("tx_rate_efficiency_pct")
        if tr is not None and (r.get("tx_pkts") or 0) >= MIN_RETRY_PKTS:
            if tr <= 24 or (eff is not None and eff <= 20.0 and tr <= 72):
                reasons.append("下行 PHY 速率劣化至 %s Mbps" % tr)
        if not reasons:
            continue
        rd = str(r.get("radio"))
        pr = out["per_radio"].get(rd, {})
        attr, sub_attr, note = _classify_airtime_attribution(pr, min_airtime_pct)
        victims.append({
            "mac": r["mac"], "radio": rd, "reasons": reasons,
            "own_airtime_pct_of_window": r["airtime_pct_of_window"],
            "radio_channel_busy_avg": pr.get("channel_busy_avg_pct"),
            "radio_channel_busy_p95": pr.get("channel_busy_p95_pct"),
            "radio_own_client_airtime_pct": pr.get("effective_own_airtime_pct"),
            "attribution": attr, "sub_attribution": sub_attr, "note": note,
        })
    out["victims"] = victims

    # ---- datapath session 双向与噪音清洗汇总 + 全局高流量客户端 ----
    out["datapath_summary"] = _merge_datapath_sessions(meta)
    out["global_datapath_top"] = _analyze_global_datapath(meta)

    # ---- 双路 Ping 延迟/抖动/丢包实测 ----
    out["ping_summary"] = meta.get("ping_probe") or {"available": False}

    # ---- 终端侧证据与深度解码 ----
    vmac = (victim_mac or meta.get("victim_mac") or "").strip().lower()
    ac_clock = meta.get("ac_clock") or {}
    if vmac:
        out["client_evidence"] = _client_evidence(
            meta, s0["ts"], s1["ts"], ac_clock=ac_clock)
        out["target_victim"] = _target_victim(
            vmac, rows, snaps, out["per_radio"], out["radio"], dt, min_airtime_pct, meta=meta)

    out["lag_event_correlations"] = _correlate_events(
        meta.get("events") or [], snaps, out.get("target_victim"), out["radio"],
        ping_probe=out["ping_summary"])
    out["ping_round_correlation"] = _correlate_ping_with_rounds(
        out["ping_summary"], snaps, out.get("target_victim"))

    out["client_context"] = _derive_client_context(meta, out.get("target_victim"))
    out["access_forensics"] = _decode_access_forensics(
        meta, out.get("client_evidence"), out["client_context"], out["datapath_summary"])
    out["capability_audit"], out["cluster_anchor_audit"] = _build_capability_and_cluster_audit(
        meta, out.get("target_victim"), out["client_context"])
    out["client_info_fallback"] = _analyze_client_info_fallback(meta)
    out["client_profile"] = _build_client_identity_profile(
        meta, out.get("client_evidence"), out.get("target_victim"), out["capability_audit"],
        out["client_context"], client_info_fb=out["client_info_fallback"])
    out["roaming_chain"] = _build_roaming_chain(
        meta, out.get("client_evidence"), s0["ts"], s1["ts"], out["capability_audit"])
    out["command_summary"] = _build_command_summary(meta, out)
    out["env_info"] = _build_env_info(meta, out["command_summary"])

    # ---- 6 维因果实证定界与 Aruba 专家处方引擎 ----
    if offline_data:
        off_res = analyze_offline(offline_data)
        out["offline_evidence"] = off_res.get("offline_evidence")
        out["diagnosis"] = _build_diagnosis_6d(out, is_offline_baseline=True)
        _merge_offline_into_diagnosis(out["diagnosis"], off_res["diagnosis"])
    else:
        out["diagnosis"] = _build_diagnosis_6d(out, is_offline_baseline=False)
    return out


def _classify_airtime_attribution(pr, min_airtime_pct=1.0):
    """四象限频谱与空口细分归因：
    返回 (attribution, sub_attribution, note)
    attribution 保持 EXTERNAL_CONGESTION / INTERNAL_CONTENTION / MIXED_CONGESTION / NO_AIRTIME_CONGESTION 兼容契约；
    sub_attribution 精确细分 NON_WIFI_L1 / OBSS_PRI_SEC_ACI / COCHANNEL_CCI / MICROBURST / SSID_BLOAT。
    """
    cb = pr.get("channel_busy_avg_pct")
    cb_p95 = pr.get("channel_busy_p95_pct")
    own_r = pr.get("effective_own_airtime_pct")
    mb_max = pr.get("microburst_max") or 0
    n_smp = pr.get("channel_busy_samples") or 0
    nf = pr.get("noise_floor")
    phy_err_s = pr.get("phy_err_per_s")
    rx_err_ratio = pr.get("rx_err_ratio_pct")
    intf_pk = pr.get("interference_peak_pct")
    cca_our = pr.get("cca_our_bss_avg_pct")
    cca_other = pr.get("cca_other_bss_avg_pct")
    cca_intf_avg = pr.get("cca_interference_avg_pct")
    rs_tm = pr.get("rs_tm_avg")
    n_strong = pr.get("n_strong_fresh_neighbors") or 0
    n_prisec = pr.get("n_pri_sec_collisions") or 0
    non_std_24 = bool(pr.get("non_standard_24g_chan"))
    vaps_cnt = pr.get("vaps_count") or 0
    mgmt_pct = pr.get("mgmt_frame_share_pct")
    band = pr.get("band") or ""

    if cb is None or own_r is None:
        return "INSUFFICIENT_DATA", "UNKNOWN", "radio 归属或 Channel Busy 缺失，无法归因。"

    p95_s = ("%d%%" % cb_p95) if cb_p95 is not None else "n/a"
    mb_s = ("%d%%" % mb_max) if mb_max else "n/a"
    nf_s = ("，底噪 %sdBm" % nf) if nf is not None else ""
    cca_parts = []
    if cca_our is not None:
        cca_parts.append("本BSS %.1f%%" % cca_our)
    if cca_other is not None:
        cca_parts.append("他BSS %.1f%%" % cca_other)
    if cca_intf_avg is not None:
        cca_parts.append("非Wi-Fi %.1f%%" % cca_intf_avg)
    elif intf_pk is not None:
        cca_parts.append("非Wi-Fi峰值 %s%%" % intf_pk)
    cca_pk_note = ("，非Wi-Fi峰值 %s%%" % intf_pk) if (cca_intf_avg is not None and intf_pk is not None and intf_pk > cca_intf_avg + 2) else ""
    cca_s = ("，CCA均值(%s%s)" % ("/".join(cca_parts), cca_pk_note)) if cca_parts else ""
    base_txt = ("Channel Busy 均值 %.1f%%（P95 %s，100ms 微突发峰值 %s%s%s，样本 %d 轮），本 AP 数据空口 %.2f%%"
                % (cb, p95_s, mb_s, nf_s, cca_s, n_smp, own_r))

    high_nf = (nf is not None and ((band.startswith("2.4") and nf >= -78) or (not band.startswith("2.4") and nf >= -82)))
    # 硬件 CCA 非 Wi-Fi 干扰占比独立于 n_strong == 0，避免现网存在邻居 AP 时永远漏判非 Wi-Fi L1 干扰！
    high_cca_intf = (intf_pk is not None and (intf_pk >= 20 or (intf_pk >= 15 and (high_nf or (rx_err_ratio is not None and rx_err_ratio >= 20.0)))))
    # 纯接收侧 CRC/PLCP 错帧仅在无强 Wi-Fi 邻居时指向 L1 物理干扰（否则多为 CCI 碰撞），且需兼顾错帧率
    high_phy_err = (
        phy_err_s is not None and phy_err_s >= 250.0
        and (rx_err_ratio is None or rx_err_ratio >= 15.0)
    )

    if own_r >= 10.0 or (own_r >= 5.0 and cb < own_r * 2.0):
        return "INTERNAL_CONTENTION", "SAME_AP_CLIENT_HOG", base_txt + "；方向指向同 AP 内部客户端争用主导。"
    if cb >= 20.0 and own_r >= 5.0:
        return "MIXED_CONGESTION", "INTERNAL_AND_OBSS", base_txt + "；本 AP 负载与信道总占用均偏高，方向指向内外混合拥塞。"

    is_ext_busy = (
        (cb >= 30.0 and own_r < 5.0)
        or (cb >= 25.0 and own_r < 2.0)
        or (cb >= 20.0 and own_r < 2.0 and cca_other is not None and cca_other >= 18.0)
    )
    if is_ext_busy or high_nf or high_cca_intf:
        if high_nf or high_cca_intf or (high_phy_err and n_strong == 0):
            return ("EXTERNAL_CONGESTION", "NON_WIFI_L1",
                    base_txt + "；底噪抬升、硬件 CCA 非 Wi-Fi 干扰显著或伴随高频真实物理层错帧，指向非 Wi-Fi L1 物理干扰（微波/蓝牙/无线影音/雷达等）。")
        if n_prisec > 0 or non_std_24:
            detail = "2.4GHz 使用了非正交重叠信道(非1/6/11)" if non_std_24 else ("检出 %d 个强邻居主信道落在本 AP 40/80MHz 副信道上" % n_prisec)
            return ("EXTERNAL_CONGESTION", "OBSS_PRI_SEC_ACI",
                    base_txt + "；%s，导致 CCA 退化与隐藏节点碰撞(ACI/OBSS 错位)。" % detail)
        # 若硬件 CCA 本 BSS 占用高但数据空口极低，说明本 AP 管理/信标帧空口税过重
        own_mgmt_bloat = (
            vaps_cnt >= 6
            or (mgmt_pct is not None and mgmt_pct >= 45.0 and cb >= 18.0)
            or (cca_our is not None and cca_our >= 15.0 and own_r < 2.0 and (cca_other is None or cca_our >= cca_other))
            or (rs_tm is not None and rs_tm >= 15.0 and own_r < 2.0)
        )
        if own_mgmt_bloat:
            return ("EXTERNAL_CONGESTION", "SSID_BLOAT",
                    base_txt + "；单射频挂载 %d 个 VAP（管理帧占比 %s%%），低速信标与 Probe 响应空口税过重。"
                    % (vaps_cnt, mgmt_pct if mgmt_pct is not None else (rs_tm if rs_tm is not None else "?")))
        if n_strong > 0 and (cca_other is None or cca_other >= 12.0):
            return ("EXTERNAL_CONGESTION", "COCHANNEL_CCI",
                    base_txt + "；检出 %d 个强信号同频 Wi-Fi 邻居 AP，指向标准同频 OBSS 空口争用(CCI)。" % n_strong)
        return ("EXTERNAL_CONGESTION", "UNMONITORED_EXTERNAL",
                base_txt + "；本 AP 自身占比极低而信道总占用偏高，指向外部同频终端或非 Wi-Fi 占用。")

    if mb_max >= 60 and mb_max >= max(own_r * 5.0, 60.0):
        return ("EXTERNAL_CONGESTION", "MICROBURST",
                base_txt + "；1s 均值不高但 100ms 微突发尖峰显著(>=60%)，指向瞬时突发空口争用或脉冲干扰。")
    return "NO_AIRTIME_CONGESTION", "CLEAN_AIRTIME", base_txt + "；当前无明显空口拥塞。"


def chan_set_5g(chan, offset, width_mhz):
    """精确 IEEE 802.11 5GHz (UNII-1/2A/2C/2E/3/4) 信道绑定集合（修复 ch144 / ch165E / 160MHz 边界）。"""
    if chan is None:
        return set()
    w = width_mhz or 20
    if w <= 20:
        return {chan}
    if w == 40:
        for lo, hi in _5G_40_PAIRS:
            if chan in (lo, hi):
                return {lo, hi}
        return {chan - 4, chan} if offset == "-" else {chan, chan + 4}
    if w >= 160:
        for blk in _5G_160_BLOCKS:
            if chan in blk:
                return set(blk)
    for blk in _5G_80_BLOCKS:
        if chan in blk:
            return set(blk)
    return {chan}


def _bssid_group_id(bssid):
    b = (bssid or "").lower()
    if len(b) < 17:
        return b[:14], b[:14] + ":*"
    try:
        first_byte = int(b[:2], 16)
    except ValueError:
        return b[:14], b[:14] + ":*"
    if first_byte & 0x02:
        return "laa:" + b[3:], "*:" + b[3:]
    return "oui:" + b[:14], b[:14] + ":*"


def _cochannel_band(meta, radio_info, band="5GHz"):
    mon = meta.get("monitor_ap_list")
    out = {"available": False, "band": band}
    if not mon or mon.get("error") or not mon.get("rows"):
        out["error"] = ((mon or {}).get("error") or "未采集 show ap monitor ap-list")
        return out
    rows = mon["rows"]
    out.update(available=True, ts_iso=mon.get("iso"), total_bss=len(rows), radios={})
    want_prefix = "5" if band.startswith("5") else "2.4"
    self_rows = [r for r in rows if r.get("self") and r.get("band") == band]

    for rd, info in sorted(radio_info.items()):
        if not (info.get("band") or "").startswith(want_prefix):
            continue
        raw_rchan = str(info.get("chan") or "")
        p, csuf = _parse_chan_token(raw_rchan)
        mine = [r for r in self_rows if r.get("chan") == p]
        non_std_24 = False
        if band == "5GHz":
            if mine:
                off = mine[0].get("chan_offset") or csuf
                w = _infer_width_mhz(raw_rchan, mine[0].get("width"))
            else:
                # 直接从 Aruba 信道后缀 (36E=80MHz, 100S=160MHz, 149+=40MHz) 精确还原频宽，拒绝盲退 20MHz！
                off = csuf
                w = info.get("width_mhz") or _infer_width_mhz(raw_rchan)
            myset = chan_set_5g(p, off, w)
            chan_desc = "%s/%sMHz" % (raw_rchan or p, w)
        else:
            myset = {p} if p is not None else set()
            w = 20
            chan_desc = "ch%s/20MHz" % p
            if p is not None and 1 <= p <= 14 and p not in (1, 6, 11):
                non_std_24 = True

        groups = {}
        for r in rows:
            if r.get("self") or r.get("band") != band or r.get("chan") is None:
                continue
            n_pri = r["chan"]
            if band == "5GHz":
                nw = _infer_width_mhz(r.get("chan_raw"), r.get("width"))
                nset = chan_set_5g(n_pri, r.get("chan_offset") or "", nw)
                inter = myset & nset
                if not inter:
                    continue
                overlap_list = sorted(inter)
                if n_pri == p:
                    overlap_kind = "cochannel"
                elif nset == myset:
                    # 占用完全相同的 40/80/160MHz 信道块（如 149E/80MHz 与 153E/80MHz），属同信道块 OBSS/CCI 而非 ACI
                    overlap_kind = "cochannel_diff_primary"
                elif n_pri in myset:
                    overlap_kind = "pri_on_sec_collision"
                else:
                    overlap_kind = "sec_overlap"
            else:
                if p is None or abs(n_pri - p) >= 5:
                    continue
                overlap_list = [n_pri]
                overlap_kind = "cochannel" if n_pri == p else "adjacent_aci"

            gkey, gdisp = _bssid_group_id(r["bssid"])
            key = (gkey, r["chan_raw"])
            g = groups.setdefault(key, {
                "bssid_base": gdisp.rstrip(":*").lstrip("*:"),
                "bssid_display": gdisp, "bssids": [], "essids": [],
                "ap_type": r.get("ap_type"), "chan": r.get("chan_raw"),
                "primary_chan": n_pri,
                "width": r.get("width") or ("%dMHz" % _infer_width_mhz(r.get("chan_raw"))),
                "overlap_channels": overlap_list,
                "overlap_kind": overlap_kind, "same_primary": n_pri == p,
                "pri_sec_collision": overlap_kind in ("pri_on_sec_collision", "adjacent_aci"),
                "nstas": 0, "curr_rssi": None, "curr_snr": None, "rssi_age_s": None})
            g["bssids"].append(r["bssid"])
            if r.get("essid") and r["essid"] not in g["essids"]:
                g["essids"].append(r["essid"])
            g["nstas"] = max(g["nstas"], r.get("nstas") or 0)
            cr = r.get("curr_rssi")
            if cr and (g["curr_rssi"] is None or cr < g["curr_rssi"]):
                g["curr_rssi"] = cr
                g["curr_snr"] = r.get("curr_snr")
                g["rssi_age_s"] = r.get("rssi_age_s")

        neigh = sorted(groups.values(),
                       key=lambda g: (not g["pri_sec_collision"] and not g["same_primary"],
                                      -len(g["overlap_channels"]),
                                      g["curr_rssi"] if g["curr_rssi"] else 999))
        for g in neigh:
            age = g.get("rssi_age_s")
            g["stale"] = age is not None and age > 300
        out["radios"][rd] = {
            "chan": chan_desc, "width_mhz": w, "my_channels": sorted(myset),
            "non_standard_24g_chan": non_std_24,
            "n_neighbor_aps": len(neigh),
            "n_same_primary": sum(1 for g in neigh if g["same_primary"]),
            "n_strong_fresh": sum(1 for g in neigh if not g["stale"] and (g["curr_rssi"] or 999) <= 70),
            "n_pri_sec_collisions": sum(
                1 for g in neigh if not g["stale"] and g["pri_sec_collision"] and (g["curr_rssi"] or 999) <= 72),
            "n_neighbor_bss": sum(len(g["bssids"]) for g in neigh),
            "neighbors": neigh,
        }
    return out


_MONTHS = {m: i + 1 for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}


def _trail_ts(s, ref_year, ref_ts, clock_offset_s=0.0, ac_wall_offset_s=None):
    """将 Aruba 时间戳 ('Dec 8 14:22:01' 或 '2026-12-01 18:49:10') 转为精确 epoch，支持跨时区离线确定性回放。"""
    st = (s or "").strip()
    m_iso = re.match(r"^(\d{4})-(\d{2})-(\d{2})\s+(\d{2}):(\d{2}):(\d{2})$", st)
    if m_iso:
        yr, mon, day, hh, mm, ss = (int(g) for g in m_iso.groups())
        try:
            if ac_wall_offset_s is not None:
                return float(calendar.timegm((yr, mon, day, hh, mm, ss, 0, 0, 0))) - ac_wall_offset_s
            return datetime.datetime(yr, mon, day, hh, mm, ss).timestamp() - clock_offset_s
        except (ValueError, OSError):
            return None
    m = re.match(r"^([A-Za-z]{3})\s+(\d+)\s+(\d+):(\d+):(\d+)$", st)
    if not m or m.group(1) not in _MONTHS:
        return None
    mon, day = _MONTHS[m.group(1)], int(m.group(2))
    hh, mm, ss = int(m.group(3)), int(m.group(4)), int(m.group(5))
    try:
        if ac_wall_offset_s is not None:
            ts = float(calendar.timegm((ref_year, mon, day, hh, mm, ss, 0, 0, 0))) - ac_wall_offset_s
            if ts > ref_ts + 86400:
                ts = float(calendar.timegm((ref_year - 1, mon, day, hh, mm, ss, 0, 0, 0))) - ac_wall_offset_s
            return ts
        dt_obj = datetime.datetime(ref_year, mon, day, hh, mm, ss)
        ts = dt_obj.timestamp() - clock_offset_s
        if ts > ref_ts + 86400:
            dt_prev = datetime.datetime(ref_year - 1, mon, day, hh, mm, ss)
            ts = dt_prev.timestamp() - clock_offset_s
        return ts
    except (ValueError, OverflowError):
        return None


def _ev_phase(ev, ref_year, ref_ts, clock_offset_s=0.0, ac_wall_offset_s=None):
    if not ev or ev.get("error"):
        return {"error": (ev or {}).get("error", "未采集")}
    cmds = ev.get("commands") or {}
    out = {"iso": ev.get("iso")}
    u = cmds.get("user_mac") or {}
    urows = [{k: r.get(k) for k in
              ("MAC", "IP", "Name", "Host Name", "Role", "Profile", "Auth", "Age(d:h:m)", "AP name",
               "User Type", "Type", "Essid/Bssid/Phy")}
             for r in (u.get("rows") or [])]
    has_ipv4 = any(IPV4_RE.match((r.get("IP") or "").strip())
                   and (r.get("IP") or "").strip() != "0.0.0.0"
                   for r in urows)
    out["user"] = {"host": u.get("host"), "error": u.get("error"), "note": u.get("note"),
                   "rows": urows, "has_ipv4": has_ipv4 if urows else None}
    ul = cmds.get("user_log") or {}
    out["user_log"] = {"host": ul.get("host"), "available": ul.get("available"),
                       "rows": ul.get("rows") or [], "lines": ul.get("lines") or []}
    t = cmds.get("trail_info") or {}
    tabs = t.get("tables") or {}
    out["trail"] = {
        "host": t.get("host"), "error": t.get("error"),
        "deauth": [{"reason": r.get("Reason"), "ts": r.get("Timestamp"),
                    "epoch": _trail_ts(r.get("Timestamp"), ref_year, ref_ts,
                                       clock_offset_s, ac_wall_offset_s)}
                   for r in tabs.get("Deauth Reason") or []],
        "mobility": [{"ap": r.get("AP-name") or r.get("AP Name") or r.get("AP"), "bssid": r.get("BSSID"),
                      "essid": r.get("ESSID"),
                      "rssi": gi(r, ["RSSI", "Signal", "SNR"]),
                      "ts": r.get("Timestamp"),
                      "epoch": _trail_ts(r.get("Timestamp"), ref_year, ref_ts,
                                         clock_offset_s, ac_wall_offset_s)}
                     for r in tabs.get("Mobility Trail") or []],
        "alerts": tabs.get("Alerts") or [],
        "client_trail_info": tabs.get("Client Trail Info") or []}
    a = cmds.get("auth_tracebuf") or {}
    out["auth"] = {"host": a.get("host"), "error": a.get("error"), "note": a.get("note"),
                   "fallback": a.get("fallback"), "rows": a.get("rows") or [],
                   "lines": a.get("lines") or []}
    mf = cmds.get("mgmt_frames") or {}
    out["mgmt"] = {"host": mf.get("host"), "error": mf.get("error"), "note": mf.get("note"),
                   "rows": mf.get("rows") or []}
    dua = cmds.get("datapath_user_arp") or {}
    if dua:
        out["datapath_user_arp"] = dua
    return out


def _client_evidence(meta, t0, t1, ac_clock=None, clock_offset_s=0.0):
    clk = ac_clock or meta.get("ac_clock") or {}
    off_s = clk.get("clock_offset_s", clock_offset_s) or 0.0
    wall_off = clk.get("ac_wall_offset_s") if clk.get("parsed") else None
    ce = {"mac": meta.get("victim_mac"), "clock_offset_s": off_s}
    ref_year = int((meta.get("started") or time.strftime("%Y"))[:4])
    for phase in ("start", "end"):
        ce[phase] = _ev_phase(meta.get("client_evidence_%s" % phase),
                              ref_year, t1, clock_offset_s=off_s,
                              ac_wall_offset_s=wall_off)
    tr = ((ce.get("end") or {}).get("trail") or (ce.get("start") or {}).get("trail") or {})
    _norm_deauth_re = re.compile(
        r"dormant|inactivity|idle|sta\s+(?:has\s+)?left|client\s+(?:has\s+)?left|sapcp\s+ageout", re.I)
    ce["window_deauths"] = [d for d in tr.get("deauth") or []
                            if d.get("epoch") and (t0 - 5) <= d["epoch"] <= (t1 + 5)]
    ce["window_roams"] = [r for r in tr.get("mobility") or []
                          if r.get("epoch") and (t0 - 5) <= r["epoch"] <= (t1 + 5)]
    ce["abnormal_window_deauths"] = [
        d for d in ce["window_deauths"]
        if not _norm_deauth_re.search(d.get("reason") or "")]
    # 采样前 15 分钟回溯窗口：精准捕获用户投诉"刚掉线/刚卡顿"后立即启动取证时的根因 Deauth！
    recent_pre = []
    for d in tr.get("deauth") or []:
        ep = d.get("epoch")
        if ep and (t0 - 900) <= ep < (t0 - 5):
             item = dict(d)
             item["ago_s"] = round(t0 - ep, 1)
             recent_pre.append(item)
    ce["recent_pre_window_deauths"] = recent_pre
    ce["abnormal_recent_deauths"] = [
        d for d in recent_pre if not _norm_deauth_re.search(d.get("reason") or "")
    ]
    ce["alerts"] = tr.get("alerts") or []
    reasons = {}
    for d in tr.get("deauth") or []:
        reasons[d["reason"]] = reasons.get(d["reason"], 0) + 1
    ce["deauth_reason_hist"] = reasons
    ce["n_deauth_total"] = len(tr.get("deauth") or [])
    ce["n_roam_total"] = len(tr.get("mobility") or [])

    # 为漫游记录解码 BSSID -> (频段/信道)，并检测近期 30 分钟内同 AP 跨频段/相邻 AP 乒乓漫游
    bss_tbl = meta.get("bss_table") or {}
    mob_all = tr.get("mobility") or []
    for r in mob_all:
        b = (r.get("bssid") or "").strip().lower()
        bi = bss_tbl.get(b)
        if bi:
            r["band"] = bi.get("band")
            r["chan"] = bi.get("chan")
    recent_roams = [r for r in mob_all if r.get("epoch") and (t0 - 1800) <= r["epoch"] <= (t1 + 5)]
    ce["recent_roams_30m"] = recent_roams

    def _detect_ping_pong(seq):
        # 按 BSSID 序列去重相邻重复项后检测 A -> B -> A（同时覆盖跨 AP 乒乓与同 AP 2.4G<->5G 频段乒乓）
        dedup = []
        for r in seq:
            tok = (r.get("bssid") or r.get("ap") or "").strip().lower()
            if tok and (not dedup or dedup[-1][0] != tok):
                dedup.append((tok, r))
        for idx in range(len(dedup) - 2):
            if dedup[idx][0] == dedup[idx + 2][0] and dedup[idx][0] != dedup[idx + 1][0]:
                same_ap = (dedup[idx][1].get("ap") and dedup[idx][1].get("ap") == dedup[idx + 1][1].get("ap"))
                return True, bool(same_ap), [dedup[idx][1], dedup[idx + 1][1]]
        return False, False, []

    pp_all, _, _ = _detect_ping_pong(mob_all[:12])
    pp_rec, pp_same_ap, pp_pair = _detect_ping_pong(recent_roams)
    ce["ping_pong_roam"] = pp_all
    ce["recent_ping_pong_roam"] = pp_rec
    ce["recent_ping_pong_same_ap"] = pp_same_ap
    ce["recent_ping_pong_pair"] = pp_pair

    u_end = (ce.get("end") or {}).get("user") or {}
    u_start = (ce.get("start") or {}).get("user") or {}
    ce["has_ipv4"] = (u_end.get("has_ipv4")
                      if u_end.get("has_ipv4") is not None else u_start.get("has_ipv4"))
    return ce


def _decode_access_forensics(meta, ce, ctx, dp):
    """Aruba TAC 级认证/握手/门户/Trail-Alert 日志内容语义解码器（告别只数行数不看内容！）。"""
    out = {
        "captive_portal_walled_garden": False,
        "bridge_mode": (ctx.get("forwarding_mode") == "Bridge") or bool(meta.get("bridge_mode_l2_only")),
        "wpa_key_or_psk_fail": [],
        "dot1x_supplicant_timeout": [],
        "dot1x_radius_reject": [],
        "dot1x_radius_timeout": [],
        "pmf_cipher_mismatch": [],
        "trail_dhcp_arp_dns_alerts": [],
        "clientmatch_steers": [],
    }
    role = (ctx.get("role") or "").strip()
    rr = meta.get("role_rights") or {}
    if (role and CAPTIVE_ROLE_RE.match(role)) or rr.get("has_captive_portal") or (dp.get("redirect_count") or 0) > 0:
        out["captive_portal_walled_garden"] = True

    # 汇总 auth-tracebuf + user_log + trail deauth/alerts + assoc_failures + client_match 文本逐条解码
    blobs = []
    for phase in ("end", "start"):
        ph = (ce or {}).get(phase) or {}
        for r in ((ph.get("auth") or {}).get("rows") or [])[:50]:
            blobs.append(("auth-tracebuf", json.dumps(r, ensure_ascii=False)))
        for l in ((ph.get("auth") or {}).get("lines") or [])[:50]:
            blobs.append(("auth-tracebuf", str(l)))
        for r in ((ph.get("user_log") or {}).get("rows") or [])[:50]:
            blobs.append(("user-log", json.dumps(r, ensure_ascii=False)))
        for l in ((ph.get("user_log") or {}).get("lines") or [])[:50]:
            blobs.append(("user-log", str(l)))
        break  # end 已包含累积缓冲；若 end 为空再看 start

    if not blobs and ce:
        ph = ce.get("start") or {}
        for r in ((ph.get("auth") or {}).get("rows") or [])[:50]:
            blobs.append(("auth-tracebuf", json.dumps(r, ensure_ascii=False)))
        for r in ((ph.get("user_log") or {}).get("rows") or [])[:50]:
            blobs.append(("user-log", json.dumps(r, ensure_ascii=False)))

    for d in (((ce or {}).get("end") or {}).get("trail") or {}).get("deauth") or []:
        if d.get("reason"):
            blobs.append(("trail-deauth", "%s (%s)" % (d.get("reason"), d.get("ts") or "")))
    for al in (ce or {}).get("alerts") or []:
        blobs.append(("trail-alert", json.dumps(al, ensure_ascii=False)))
    for afr in (meta.get("ap_assoc_failures") or {}).get("victim_rows") or []:
        blobs.append(("assoc-failure", json.dumps(afr, ensure_ascii=False)))

    seen = set()
    for src, txt in blobs:
        tl = txt.lower()
        sig = (src, tl[:120])
        if sig in seen:
            continue
        seen.add(sig)
        if re.search(r"mic\s+fail|wrong\s+key|psk|4-?way|wpa2?\s+key\s+msg|ptk\s+challenge|sae.*fail|reason[:= ]+(?:14|15)\b|handshake\s+timeout", tl):
            out["wpa_key_or_psk_fail"].append("[%s] %s" % (src, txt[:160]))
        elif re.search(r"access-reject|auth[- ]?reject|radius.*reject|eap-failure", tl):
            out["dot1x_radius_reject"].append("[%s] %s" % (src, txt[:160]))
        elif re.search(r"radius.*timeout|server\s+timeout|aaa.*unreachable", tl):
            out["dot1x_radius_timeout"].append("[%s] %s" % (src, txt[:160]))
        elif re.search(r"eap[- ]?id[- ]?req.*timeout|supplicant\s+timeout|eap\s+timeout|tx-reqid.*station-term", tl):
            out["dot1x_supplicant_timeout"].append("[%s] %s" % (src, txt[:160]))
        elif re.search(r"\bmfp\b|\bpmf\b|management\s+frame\s+protection|invalid\s+rsn|cipher\s+suite\s+rejected|reason[:= ]+(?:30|31|46)\b", tl):
            out["pmf_cipher_mismatch"].append("[%s] %s" % (src, txt[:160]))
        if re.search(r"dhcp\s+(?:timeout|nak|fail|offer|exhaust)|arp\s+fail|dns\s+(?:timeout|fail)|ip\s+conflict", tl):
            out["trail_dhcp_arp_dns_alerts"].append("[%s] %s" % (src, txt[:160]))

    cm = meta.get("client_match_history") or {}
    for r in (cm.get("rows") or [])[:15]:
        out["clientmatch_steers"].append(json.dumps(r, ensure_ascii=False)[:160])
    for l in (cm.get("lines") or [])[:15]:
        out["clientmatch_steers"].append(str(l)[:160])
    return out


def _target_victim(vmac, rows, snaps, per_radio, radio_info, dt, min_airtime_pct, meta=None):
    tv = {"mac": vmac, "specified_by_user": True}
    rec = next((r for r in rows if r["mac"] == vmac), None)
    if rec is None:
        tv["status"] = "NOT_PRESENT"
        tv["attribution"] = "INSUFFICIENT_DATA"
        tv["note"] = "指定 MAC 在采样窗口的 AP L2 client-table 中未出现（已脱离 L2 关联仅残留 UAC L3 老化表项、漫游至其它 AP 或已离线）。"
        # 从 client_context / bss_table 还原终端掉线前所属的真实 Radio（避免误回退到无关的 2.4G 最忙射频！）
        m = meta or {}
        cctx = m.get("client_context") or {}
        b_hint = (cctx.get("bssid") or "").strip().lower()
        band_hint = (cctx.get("band") or "").strip()
        bss_tbl = m.get("bss_table") or {}
        ap_rads = (m.get("ap_info") or {}).get("radios") or []
        inferred_rd = None
        if b_hint and b_hint in bss_tbl and ap_rads:
            from collect import _match_bss_to_radio
            inferred_rd = _match_bss_to_radio(bss_tbl[b_hint], ap_rads)
        if inferred_rd is None and band_hint:
            for rk, rinfo in (per_radio or {}).items():
                if (rinfo.get("band") or "").startswith(band_hint[:3]):
                    inferred_rd = rk
                    break
        if inferred_rd is not None:
            tv["radio"] = str(inferred_rd)
            tv["radio_band"] = (per_radio.get(str(inferred_rd)) or {}).get("band")
        return tv
    tv["status"] = "PRESENT" if rec["present_both"] else "PARTIAL"
    tv["record"] = rec
    rd = str(rec.get("radio"))
    pr = per_radio.get(rd) or {}
    rv = radio_info.get(rd) or {}
    tv["radio"] = rd
    tv["radio_band"] = pr.get("band")
    tv["radio_eirp"] = pr.get("eirp")
    tv["radio_channel_busy_avg"] = pr.get("channel_busy_avg_pct")
    tv["radio_microburst_max"] = pr.get("microburst_max")
    tv["radio_external_busy_pct"] = pr.get("external_busy_pct")
    tv["radio_own_client_airtime_pct"] = pr.get("effective_own_airtime_pct")
    peers = sorted((r for r in rows if str(r.get("radio")) == rd and r["mac"] != vmac),
                   key=lambda r: -(r["airtime_us"] or 0))
    tv["same_radio_peers"] = [
        {k: p.get(k) for k in ("mac", "airtime_pct_of_window", "peak_round_airtime_pct",
                               "airtime_share_pct", "tx_throughput_mbps",
                               "tx_bytes_share_pct", "retry_rate_pct",
                               "tx_rate_end", "ack_snr_end", "rx_snr_end")}
        for p in peers]

    top3 = [p["mac"] for p in peers[:3]]
    series = []
    for i in range(1, len(snaps)):
        s0, s1 = snaps[i - 1], snaps[i]
        dtr = max(0.001, snaps[i]["ts"] - s0["ts"])
        rk1 = (s1["radios"].get(rd) or {}).get("kv", {})
        mb_pts = _parse_int_list(rk1.get("Ch Busy perct @ beacon intvl"))
        e = {
            "round": s1.get("round", i), "step_idx": i,
            "ts": s1["ts"], "iso": s1.get("iso"), "dt_s": round(dtr, 1),
            "radio_busy_1s": gi(rk1, ["Channel Busy 1s"]),
            "radio_microburst_max": max(mb_pts) if mb_pts else None,
        }
        ct0 = {r["mac"]: r for r in s0["client_table"]["rows"]}
        ct1 = {r["mac"]: r for r in s1["client_table"]["rows"]}
        for mac, tag in [(vmac, "victim")] + [(m, "peer") for m in top3]:
            k0 = ((s0.get("stations") or {}).get(mac) or {}).get("kv", {})
            k1 = ((s1.get("stations") or {}).get(mac) or {}).get("kv", {})
            t0, t1 = gi(k0, TX_TIME_KEYS), gi(k1, TX_TIME_KEYS)
            r0, r1 = gi(k0, RX_TIME_KEYS), gi(k1, RX_TIME_KEYS)
            b0, b1 = gi(k0, TX_BYTES_KEYS), gi(k1, TX_BYTES_KEYS)
            air = ((t1 - t0) + (r1 - r0)) if (
                None not in (t0, t1, r0, r1) and t1 >= t0 and r1 >= r0) else None
            d = {"air_us": air,
                 "air_pct": pct((air or 0) / 1e6, dtr) if air is not None else None,
                 "tx_bytes": (b1 - b0) if (None not in (b0, b1) and b1 >= b0) else None}
            if tag == "victim":
                c0, c1 = ct0.get(mac), ct1.get(mac)
                if c1:
                    dtx = (c1["tx_pkts"] - c0["tx_pkts"]) if (c0 and c1["tx_pkts"] >= c0["tx_pkts"]) else None
                    dret = (c1["tx_retries"] - c0["tx_retries"]) if (c0 and c1["tx_retries"] >= c0["tx_retries"]) else None
                    d.update({
                        "health_c": c1["health_c"], "ack_snr": c1["ack_snr"],
                        "rx_snr": c1.get("rx_snr"),
                        "tx_rate": c1["tx_rate"], "rx_rate": c1["rx_rate"],
                        "ps_state": c1.get("ps_state"), "tx_pkts": dtx,
                        "tx_retry_pct": round(min(100.0, pct(dret, dtx)), 1) if (dtx and dret is not None) else 0.0,
                    })
                rdf0, rdf1 = gi(k0, ["Rx Data Frames"]), gi(k1, ["Rx Data Frames"])
                rret0, rret1 = gi(k0, ["Rx Data Frames Retried"]), gi(k1, ["Rx Data Frames Retried"])
                if None not in (rdf0, rdf1, rret0, rret1) and rdf1 > rdf0 and rret1 >= rret0:
                    d["rx_retry_pct"] = round(min(100.0, pct(rret1 - rret0, rdf1 - rdf0)), 1)
                vo0, vo1 = gi(k0, ["Tx WMM [VO] Dropped"]), gi(k1, ["Tx WMM [VO] Dropped"])
                vi0, vi1 = gi(k0, ["Tx WMM [VI] Dropped"]), gi(k1, ["Tx WMM [VI] Dropped"])
                be0, be1 = gi(k0, ["Tx WMM [BE] Dropped"]), gi(k1, ["Tx WMM [BE] Dropped"])
                ps0, ps1 = gi(k0, ["Tx Powersave Queue Timeouts"]), gi(k1, ["Tx Powersave Queue Timeouts"])
                dr0, dr1 = gi(k0, ["Tx Dropped After Retry"]), gi(k1, ["Tx Dropped After Retry"])
                d["wmm_drops"] = (max(0, (vo1 or 0) - (vo0 or 0))
                                  + max(0, (vi1 or 0) - (vi0 or 0))
                                  + max(0, (be1 or 0) - (be0 or 0)))
                d["ps_timeouts"] = max(0, (ps1 or 0) - (ps0 or 0))
                d["retry_drops"] = max(0, (dr1 or 0) - (dr0 or 0))
                e["victim"] = d
            else:
                e.setdefault("peers", {})[mac] = d
        series.append(e)
    tv["series"] = series

    # ---- 终端射频与双向链路预算物理证据（精准剔除 1x1/20MHz 假阳性，强化双向 MCS/SNR/真实丢包）----
    self_sig = []
    mcs = rec.get("mcs") or {}
    rx_mcs = rec.get("rx_mcs") or {}
    phy_d = rec.get("phy_details") or {}
    eirp_v = pr.get("eirp")
    r_width = pr.get("width_mhz") or 20

    # 1) 真实二层重传耗尽丢包 & 解密错误（最强硬件证据）
    if (rec.get("tx_dropped_after_retry") or 0) > 0:
        self_sig.append("下行硬件重传耗尽真实丢包 %d 帧 (Tx Dropped After Retry)" % rec["tx_dropped_after_retry"])
    if (rec.get("rx_decrypt_errors") or 0) > 0:
        self_sig.append("上行无线解密/MIC 校验错误 %d 帧 (疑似密钥不同步或强碰撞)" % rec["rx_decrypt_errors"])

    # 2) 上下行功率与双 SNR 链路预算不对称
    uplink_weak = (
        (rec.get("rx_snr_min") is not None and rec["rx_snr_min"] <= 14)
        or (rec.get("rx_retry_rate_pct") is not None and rec["rx_retry_rate_pct"] >= 20 and rec.get("rx_retry_sample_sufficient"))
        or (rx_mcs.get("source") == "window_delta" and (rx_mcs.get("total") or 0) >= MIN_RETRY_PKTS and (rx_mcs.get("low_pct") or 0) >= 30.0)
        or (rec.get("rx_rate_end") is not None and rec["rx_rate_end"] <= 24 and (rec.get("rx_pkts") or 0) >= 30)
    )
    if (rec.get("ack_snr_min") is not None and rec["ack_snr_min"] >= 24 and uplink_weak):
        gap_txt = ("，ACK/数据 SNR 落差 %.1fdB" % rec["snr_gap_db"]) if rec.get("snr_gap_db") else ""
        self_sig.append("上下行链路预算不对称：20MHz ACK SNR>=%sdB 良好，但上行数据劣化（Rx_SNR=%s / 上行重传=%s%% / 速率=%sMbps%s，AP EIRP=%s dBm）"
                        % (rec["ack_snr_min"], rec.get("rx_snr_min") if rec.get("rx_snr_min") is not None else "n/a",
                           round(rec["rx_retry_rate_pct"], 1) if rec.get("rx_retry_rate_pct") is not None else "n/a",
                           rec.get("rx_rate_end"), gap_txt, eirp_v))

    # 3) 覆盖边缘 / 弱信号粘滞 (Sticky Client)
    if rec.get("ack_snr_min") is not None and rec["ack_snr_min"] <= 18:
        tag_s = "严重弱信号粘滞(Sticky Client)" if rec["ack_snr_min"] <= 14 else "弱信号边缘"
        self_sig.append("ACK SNR 最低 %s dB（%s）" % (rec["ack_snr_min"], tag_s))
    elif rec.get("rx_snr_min") is not None and rec["rx_snr_min"] <= 15:
        self_sig.append("上行数据帧 Rx SNR 最低仅 %s dB（宽频解调信噪比不足）" % rec["rx_snr_min"])

    # 4) 双向窗口增量 MCS 降速与 80MHz->20MHz 动态频宽坍塌
    if (mcs.get("source") == "window_delta" and (mcs.get("total") or 0) >= MIN_RETRY_PKTS
            and (mcs.get("low_pct") or 0) >= 20.0):
        self_sig.append("下行窗口 MCS 降速：低阶 MCS 0–3 占比 %.1f%%（主落点 MCS%s，样本 %d 帧）"
                        % (mcs["low_pct"], mcs.get("dominant"), mcs["total"]))
    if (rx_mcs.get("source") == "window_delta" and (rx_mcs.get("total") or 0) >= MIN_RETRY_PKTS
            and (rx_mcs.get("low_pct") or 0) >= 25.0):
        self_sig.append("上行窗口 MCS 降速：低阶 MCS 0–3 占比 %.1f%%（主落点 MCS%s，样本 %d 帧）"
                        % (rx_mcs["low_pct"], rx_mcs.get("dominant"), rx_mcs["total"]))
    if r_width >= 80 and (phy_d.get("tx_20mhz_pct") or 0) >= 60.0:
        self_sig.append("宽频动态退避坍塌：射频配置 %dMHz，但 %.0f%% 数据帧被迫回退至 20MHz 发送（副信道存在 OBSS 干扰）"
                        % (r_width, phy_d["tx_20mhz_pct"]))

    # 5) 协商能力感知的 PHY 速率评估（绝不误伤 1x1 / 20MHz 终端）
    eff = rec.get("tx_rate_efficiency_pct")
    if rec.get("tx_rate_min") is not None and (rec.get("tx_pkts") or 0) >= MIN_RETRY_PKTS:
        if rec["tx_rate_min"] <= 24:
            self_sig.append("下行 PHY 跌至基础速率 %s Mbps（样本 %d 包）" % (rec["tx_rate_min"], rec["tx_pkts"]))
        elif eff is not None and eff <= 20.0 and rec["tx_rate_end"] is not None and rec["tx_rate_end"] <= 72:
            self_sig.append("下行 PHY 仅达协商上限 %.0f%%（当前 %s Mbps / 上限 %.0f Mbps）"
                            % (eff, rec["tx_rate_end"], (rec["max_tx_rate_kbps"] or 0) / 1000.0))
    if rec.get("rx_rate_end") is not None and rec["rx_rate_end"] <= 18 and (rec.get("rx_pkts") or 0) >= MIN_RETRY_PKTS:
        self_sig.append("上行 PHY 跌至 %s Mbps（样本 %d 包）" % (rec["rx_rate_end"], rec["rx_pkts"]))

    # 6) 校准后的 802.11 A-MPDU 重传门限（10-17% 在 Wi-Fi 6 A-MPDU 下属正常空口自适应，>=18% 才预警）
    if rec.get("retry_rate_pct") is not None and rec["retry_rate_pct"] >= 18.0 and rec.get("retry_sample_sufficient"):
        self_sig.append("下行重传率 %.1f%%（样本 %d 包）" % (rec["retry_rate_pct"], rec["tx_pkts"]))
    if rec.get("rx_retry_rate_pct") is not None and rec["rx_retry_rate_pct"] >= 20.0 and rec.get("rx_retry_sample_sufficient"):
        self_sig.append("上行重传率 %.1f%%（样本 %d 帧）" % (rec["rx_retry_rate_pct"], rec["rx_data_frames"]))

    # 7) WMM 语音/视频队列丢包、缓冲耗尽、U-APSD 溢出与多天线极化失衡（引入增量丢包率与反证消歧）
    obs_sig = []
    if (rec.get("ps_timeouts") or 0) > 0:
        self_sig.append("AP 省电缓冲队列超时丢包 %d 次 (Powersave Queue Timeouts)" % rec["ps_timeouts"])
    if (rec.get("tx_dropped_no_buffer") or 0) > 0:
        self_sig.append("AP 发送缓冲区耗尽丢包 %d 帧 (Tx Dropped No Buffer)" % rec["tx_dropped_no_buffer"])
    if (rec.get("tx_uapsd_overflow") or 0) > 0:
        self_sig.append("WMM U-APSD 省电队列溢出丢包 %d 帧 (Tx UAPSD OverflowDrop)" % rec["tx_uapsd_overflow"])
    vo_d = int(rec.get("wmm_vo_drops") or 0)
    vi_d = int(rec.get("wmm_vi_drops") or 0)
    be_d = int(rec.get("wmm_be_drops") or 0)
    tot_wmm_d = vo_d + vi_d + be_d
    tx_p = int(rec.get("tx_pkts") or 0)
    if tot_wmm_d > 0:
        wmm_pct = (tot_wmm_d / tx_p * 100.0) if tx_p > 0 else None
        wmm_strong = (
            (vo_d >= 10 or vi_d >= 10 or be_d >= 50)
            and (wmm_pct is None or wmm_pct >= 1.0 or tot_wmm_d >= 100)
        )
        if wmm_strong:
            pct_txt = ("（占总发包 %.2f%%）" % wmm_pct) if wmm_pct is not None else ""
            self_sig.append("WMM 队列丢包 VO=%d / VI=%d / BE=%d%s" % (vo_d, vi_d, be_d, pct_txt))
        elif vo_d > 0 or vi_d > 0 or be_d >= 10:
            pct_txt = ("（占总发包 %.3f%%）" % wmm_pct) if wmm_pct is not None else ""
            obs_sig.append("观察项：WMM 队列存在少量丢包计数 VO=%d / VI=%d / BE=%d%s，未达强证据阈值，建议结合业务时间确认是否为窗口新增。"
                           % (vo_d, vi_d, be_d, pct_txt))
    if (rec.get("ctl_chain_imbalance_db") or 0) >= 12 and (rec.get("rx_pkts") or 0) >= MIN_RETRY_PKTS:
        chain_desc = "/".join("%s=%sdB" % (k, v) for k, v in sorted((rec.get("ctl_chain_snrs") or {}).items()))
        link_degraded = (
            (rec.get("ack_snr_end") is not None and rec["ack_snr_end"] <= 20)
            or (rec.get("rx_snr_end") is not None and rec["rx_snr_end"] <= 18)
            or (rec.get("retry_rate_pct") is not None and rec["retry_rate_pct"] >= 15.0)
            or (rec.get("rx_retry_rate_pct") is not None and rec["rx_retry_rate_pct"] >= 15.0)
            or (rec.get("tx_rate_end") is not None and rec["tx_rate_end"] <= 100)
            or (rec.get("rx_rate_end") is not None and rec["rx_rate_end"] <= 100)
        )
        if link_degraded:
            self_sig.append("AP 多天线链上行接收信噪比极化严重不均 (差值 %ddB: %s)"
                            % (rec["ctl_chain_imbalance_db"], chain_desc))
        else:
            obs_sig.append("观察项：AP 天线链间上行 SNR 差值 %ddB（%s），但整体 SNR/PHY/重传表现良好，暂不作为 CLIENT_RF 强证据，建议核实天线极化/空间位置及统计口径。"
                           % (rec["ctl_chain_imbalance_db"], chain_desc))
    tv["self_signal_flags"] = self_sig
    tv["observation_flags"] = obs_sig

    attr, sub_attr, note = _classify_airtime_attribution(pr, min_airtime_pct)
    tv["attribution"] = attr
    tv["sub_attribution"] = sub_attr
    suspects = [p["mac"] for p in tv["same_radio_peers"]
                if (p.get("airtime_pct_of_window") or 0) >= min_airtime_pct
                or (p.get("peak_round_airtime_pct") or 0) >= 10.0]
    if attr in ("INTERNAL_CONTENTION", "MIXED_CONGESTION"):
        tv["suspects"] = suspects
        if suspects:
            note += " 同 radio 重点空口霸占终端: %s。" % ", ".join(suspects[:5])
    if (rv.get("channel_changes") or 0) > 0:
        note += " 采样期间发生 %d 次信道切换！" % rv["channel_changes"]
    if self_sig:
        note += " 终端链路实证: " + "；".join(self_sig) + "。"
    tv["note"] = note
    return tv


def _correlate_ping_with_rounds(ping_probe, snaps, tv):
    """时间轴交叉验证：将带时间戳的 Ping 样本对齐到每轮快照的 Power-save 状态与 100ms 微突发峰值。
    用实测分轮对照直接证实/证伪“省电阶跃延迟”与“微突发致延迟”，消除无时间对齐的猜测。"""
    out = {
        "available": False, "ps_correlated": False, "mb_anti_correlated": False,
        "ps_rtt_avg": None, "ps_rtt_n": 0, "awake_rtt_avg": None, "awake_rtt_n": 0,
        "mb_high_rtt_avg": None, "mb_high_n": 0, "mb_low_rtt_avg": None, "mb_low_n": 0,
    }
    psamples = (ping_probe or {}).get("samples") or []
    vmac = (tv or {}).get("mac")
    rd = str((tv or {}).get("radio")) if (tv and tv.get("radio") is not None) else None
    if not psamples or not snaps or not vmac:
        return out

    # 构建每轮 (ts, is_ps, mb_max)
    round_pts = []
    for s in snaps:
        sts = s.get("ts")
        if sts is None:
            continue
        c_row = next((r for r in ((s.get("client_table") or {}).get("rows") or [])
                      if (r.get("mac") or "").lower() == vmac), None)
        ps_st = str((c_row or {}).get("ps_state") or "").strip().lower()
        is_ps = None
        if ps_st:
            is_ps = ("awake" not in ps_st and "active" not in ps_st)
        mb_max = None
        if rd is not None:
            rk = ((s.get("radios") or {}).get(rd) or {}).get("kv") or {}
            mb_pts = _parse_int_list(rk.get("Ch Busy perct @ beacon intvl"))
            if mb_pts:
                mb_max = max(mb_pts)
        round_pts.append((sts, is_ps, mb_max))

    if len(round_pts) < 2:
        return out
    dts = [round_pts[i][0] - round_pts[i - 1][0] for i in range(1, len(round_pts)) if round_pts[i][0] > round_pts[i - 1][0]]
    half_win = max(3.5, (sum(dts) / len(dts)) * 0.6) if dts else 4.0

    ps_vals, awake_vals, mb_hi_vals, mb_lo_vals = [], [], [], []
    for smp in psamples:
        pts = smp.get("ts")
        cms = smp.get("client_ms")
        if pts is None or cms is None:
            continue
        nearest = min(round_pts, key=lambda x: abs(x[0] - pts))
        if abs(nearest[0] - pts) > half_win:
            continue
        _, is_ps, mb_max = nearest
        if is_ps is True:
            ps_vals.append(float(cms))
        elif is_ps is False:
            awake_vals.append(float(cms))
        if mb_max is not None:
            if mb_max >= 35:
                mb_hi_vals.append(float(cms))
            elif mb_max <= 20:
                mb_lo_vals.append(float(cms))

    out["available"] = bool(ps_vals or awake_vals or mb_hi_vals or mb_lo_vals)
    if ps_vals:
        out["ps_rtt_avg"] = round(sum(ps_vals) / len(ps_vals), 1)
        out["ps_rtt_n"] = len(ps_vals)
    if awake_vals:
        out["awake_rtt_avg"] = round(sum(awake_vals) / len(awake_vals), 1)
        out["awake_rtt_n"] = len(awake_vals)
    if mb_hi_vals:
        out["mb_high_rtt_avg"] = round(sum(mb_hi_vals) / len(mb_hi_vals), 1)
        out["mb_high_n"] = len(mb_hi_vals)
    if mb_lo_vals:
        out["mb_low_rtt_avg"] = round(sum(mb_lo_vals) / len(mb_lo_vals), 1)
        out["mb_low_n"] = len(mb_lo_vals)

    # Power-save 轮显著高于 Awake 轮且 Awake 轮基本恢复正常 -> 省电休眠阶跃延迟实证
    if (out["ps_rtt_n"] >= 3 and out["awake_rtt_n"] >= 3
            and out["ps_rtt_avg"] >= 30.0
            and out["awake_rtt_avg"] <= 22.0
            and out["ps_rtt_avg"] >= out["awake_rtt_avg"] * 1.8):
        out["ps_correlated"] = True

    # 高微突发轮次 Ping 反而很低(<=20ms)且低于低微突发轮 -> 反证微突发非本次延迟诱因
    if (out["mb_high_n"] >= 2 and out["mb_low_n"] >= 3
            and out["mb_high_rtt_avg"] <= 20.0
            and out["mb_high_rtt_avg"] <= out["mb_low_rtt_avg"] * 0.85):
        out["mb_anti_correlated"] = True
    return out


def _correlate_events(events, snaps, tv, radio_info, ping_probe=None):
    """将用户现场点击的『★ 标记此刻游戏卡顿』对齐到空口微突发、重传与双路 RTT，并给出闭环归因标签。"""
    if not events or not snaps:
        return []
    series = (tv or {}).get("series") or []
    psamples = (ping_probe or {}).get("samples") or []
    # 若无指定受害者(纯 AP 体检或受害者未在线)，回退使用最忙 Radio 的快照序列对齐打点！
    fallback_rd = (tv or {}).get("radio")
    if fallback_rd is None and radio_info:
        fallback_rd = max(radio_info.keys(), key=lambda k: radio_info[k].get("channel_busy_1s_avg") or -1)

    out = []
    for ev in events:
        ets = ev.get("ts")
        if ets is None:
            continue
        nearest, best_diff = None, 1e9
        if series:
            for e in series:
                diff = abs((e.get("ts") or 0) - ets)
                if diff < best_diff:
                    best_diff, nearest = diff, e
        else:
            for s in snaps:
                diff = abs((s.get("ts") or 0) - ets)
                if diff < best_diff:
                    rk = (s.get("radios", {}).get(str(fallback_rd)) or {}).get("kv", {}) if fallback_rd is not None else {}
                    mb_pts = _parse_int_list(rk.get("Ch Busy perct @ beacon intvl"))
                    best_diff = diff
                    nearest = {
                        "round": s.get("round", 0), "ts": s.get("ts"),
                        "radio_busy_1s": gi(rk, ["Channel Busy 1s"]),
                        "radio_microburst_max": max(mb_pts) if mb_pts else None,
                    }

        p_near, p_diff = None, 1e9
        for ps in psamples:
            d = abs((ps.get("ts") or 0) - ets)
            if d < p_diff and d <= 5.0:
                p_diff, p_near = d, ps
        rec = {"ts": ets, "iso": ev.get("iso"), "label": ev.get("label") or "游戏卡顿",
               "nearest_round": nearest["round"] if nearest else None,
               "offset_s": round(best_diff, 1) if nearest else None}
        snap_d = {}
        spike_causes = []
        if nearest:
            vd = nearest.get("victim") or {}
            rb = nearest.get("radio_busy_1s")
            mb = nearest.get("radio_microburst_max")
            snap_d.update({
                "radio_busy_1s": rb,
                "radio_microburst_max": mb,
                "victim_health": vd.get("health_c"), "victim_snr": vd.get("ack_snr"),
                "victim_rx_snr": vd.get("rx_snr"),
                "victim_tx_retry_pct": vd.get("tx_retry_pct"),
                "victim_rx_retry_pct": vd.get("rx_retry_pct"),
                "victim_wmm_drops": vd.get("wmm_drops"),
                "victim_ps_timeouts": vd.get("ps_timeouts"),
                "victim_retry_drops": vd.get("retry_drops"),
            })
            if mb is not None and mb >= 50:
                spike_causes.append("100ms空口微突发(%d%%)" % mb)
            elif rb is not None and rb >= 30:
                spike_causes.append("信道繁忙(%d%%)" % rb)
            if (vd.get("retry_drops") or 0) > 0:
                spike_causes.append("重传耗尽丢包(%d)" % vd["retry_drops"])
            if (vd.get("wmm_drops") or 0) > 0 or (vd.get("ps_timeouts") or 0) > 0:
                spike_causes.append("WMM/省电队列丢包")
            if (vd.get("tx_retry_pct") or 0) >= 22.0 or (vd.get("rx_retry_pct") or 0) >= 25.0:
                spike_causes.append("瞬时重传激增")
            if vd.get("ack_snr") is not None and vd["ack_snr"] <= 16:
                spike_causes.append("弱信号(%ddB)" % vd["ack_snr"])
        if p_near:
            ac_ms, cli_ms = p_near.get("ac_ms"), p_near.get("client_ms")
            snap_d["ping_ac_ms"] = ac_ms
            snap_d["ping_client_ms"] = cli_ms
            if cli_ms is not None and ac_ms is not None:
                wdelta = round(max(0.0, cli_ms - ac_ms), 2)
                snap_d["ping_wifi_delta_ms"] = wdelta
                if wdelta >= 35.0:
                    spike_causes.append("无线RTT尖峰(+%.1fms)" % wdelta)
            elif p_near.get("client_ms") is None and (ping_probe or {}).get("victim_ip") and not (ping_probe or {}).get("icmp_blocked"):
                spike_causes.append("终端Ping瞬时丢包")
        rec["wifi_correlated"] = bool(spike_causes)
        rec["correlation_verdict"] = ("命中无线侧瞬态异常: " + "+".join(spike_causes)) if spike_causes else "打点时刻无线空口/重传/RTT平稳（指向外网/游戏服或本机抖动）"
        if snap_d:
            rec["snapshot"] = snap_d
        out.append(rec)
    return out


def _mm_manual_guide(missing_items):
    guide = []
    if "mgmt_frames" in missing_items:
        guide.append({
            "item": "802.11 管理帧跟踪 (mgmt-frames)",
            "scope": "MM -> AP-Group 层级 (影响该组所有 AP)",
            "risk": "中：高密 AP 开启管理帧调试可能增加 AP CPU 与内存占用，排障后务必关闭。",
            "enable_hint": "在 MM 对应 AP-Group 按需开启 mgmt-frame 跟踪并 write memory",
            "rollback_hint": "排障完成后立即关闭调试开关并 write memory",
        })
    if "auth_tracebuf" in missing_items:
        guide.append({
            "item": "单终端深度日志 (logging user-debug)",
            "scope": "MM -> Cluster/MD 节点层级 (仅单 MAC)",
            "risk": "低-中：仅针对单 MAC 影响可控，排障后需清理。",
            "enable_hint": "logging user-debug <MAC> level debugging -> write memory",
            "rollback_hint": "no logging user-debug <MAC> -> write memory",
        })
    if "airmatch" in missing_items:
        guide.append({
            "item": "AirMatch 全局射频调频历史",
            "scope": "MM 只读查看（无配置变更；本工具已自动采集本地 show ap arm history）",
            "risk": "无（纯只读命令，仅跨 AP 全局求解历史需在 MM 查看）",
            "enable_hint": "登录 MM 执行: show airmatch debug optimization / show airmatch diag feasibility",
            "rollback_hint": "无需回滚",
        })
    return guide


def _status_badge(st):
    return {"ISSUE": "强证据", "WARN": "疑似异常", "OK": "未见异常", "UNKNOWN": "证据缺失"}.get(st, st)


def _build_env_info(meta, cmd_summary):
    """汇总 AC 型号/AOS 版本与命令执行成功率，用于报告首页兼容性溯源。"""
    ver = meta.get("ac_version") or {}
    total, ok_c, skip_c, err_c = 0, 0, 0, 0
    for r in cmd_summary or []:
        cnt = int(r.get("count") or 1)
        st = r.get("status") or "ok"
        total += cnt
        if st == "ok":
            ok_c += cnt
        elif st == "skipped":
            skip_c += cnt
        else:
            err_c += cnt
    exec_total = ok_c + err_c
    rate = round(ok_c / exec_total * 100.0, 1) if exec_total else None
    return {
        "ac_model": ver.get("ac_model"),
        "aos_version": ver.get("aos_version"),
        "uac_host": meta.get("user_host") or meta.get("host"),
        "aac_host": meta.get("host"),
        "command_total": total, "command_ok": ok_c,
        "command_skipped": skip_c, "command_error": err_c,
        "command_success_rate_pct": rate,
    }


def _derive_client_context(meta, tv=None):
    if meta.get("client_context"):
        ctx = dict(meta["client_context"])
    else:
        cmds = ((meta.get("client_evidence_start") or {}).get("commands")
                or (meta.get("client_evidence_end") or {}).get("commands") or {})
        ctx = {"mac": meta.get("victim_mac"), "ip": None, "essid": None, "bssid": None,
               "phy": None, "band": None, "forwarding_mode": meta.get("forwarding_mode"),
               "role": None, "aaa_profile": None, "auth_type": None, "vlan": None}
        for r in (cmds.get("user_mac") or {}).get("rows") or []:
            ip = (r.get("IP") or "").strip()
            if IPV4_RE.match(ip) and ip != "0.0.0.0" and not ctx["ip"]:
                ctx["ip"] = ip
            if r.get("Role") and not ctx["role"]:
                ctx["role"] = r.get("Role")
            if r.get("Profile") and not ctx["aaa_profile"]:
                ctx["aaa_profile"] = r.get("Profile")
            if r.get("Auth") and not ctx["auth_type"]:
                ctx["auth_type"] = r.get("Auth")
            ebp = (r.get("Essid/Bssid/Phy") or "").split("/")
            if ebp and ebp[0].strip() and not ctx["essid"]:
                ctx["essid"] = ebp[0].strip()
            if len(ebp) > 2 and ebp[2].strip() and not ctx["phy"]:
                ctx["phy"] = ebp[2].strip()
                ctx["band"] = "6GHz" if "6G" in ctx["phy"] else ("5GHz" if "5G" in ctx["phy"] else ("2.4GHz" if "2.4" in ctx["phy"] else None))
        tr = (cmds.get("trail_info") or {}).get("tables") or {}
        for cti in (tr.get("Client Trail Info") or []) + (tr.get("Mobility Trail") or []):
            if cti.get("VLAN") and not ctx["vlan"]:
                ctx["vlan"] = str(cti.get("VLAN")).strip()
        if not ctx["auth_type"]:
            arows = (cmds.get("auth_tracebuf") or {}).get("rows") or []
            if any("open system" in json.dumps(x, ensure_ascii=False).lower() for x in arows):
                ctx["auth_type"] = "Open"
    if tv and tv.get("record"):
        if not ctx.get("forwarding_mode") and tv["record"].get("forwarding_mode"):
            ctx["forwarding_mode"] = tv["record"]["forwarding_mode"]
    if tv and tv.get("radio_band") and not ctx.get("band"):
        ctx["band"] = tv.get("radio_band")
    return ctx


def _build_command_summary(meta, o):
    if meta.get("command_summary"):
        return meta["command_summary"]
    host = meta.get("host") or "AC"
    ap = meta.get("ap") or "<AP>"
    vmac = meta.get("victim_mac")
    rounds = o.get("rounds") or meta.get("rounds") or 0
    radios = meta.get("radios") or list((o.get("radio") or {}).keys())
    rows = [{"stage": "采集(AAC)", "host": host, "cmd": "show ap active / bss-table ap-name %s" % ap, "status": "ok", "count": 1, "avg_ms": 0.0, "note": "历史数据回溯"}]
    if rounds:
        rows.append({"stage": "采集(AAC)", "host": host, "cmd": "show ap debug client-table ap-name %s" % ap, "status": "ok", "count": rounds, "avg_ms": 0.0, "note": "多轮采样"})
        rows.append({"stage": "采集(AAC)", "host": host, "cmd": "show ap debug radio-stats ap-name %s radio <N> advanced" % ap, "status": "ok", "count": rounds * max(1, len(radios)), "avg_ms": 0.0, "note": "多轮采样"})
        rows.append({"stage": "采集(AAC)", "host": host, "cmd": "show ap debug client-stats client-mac <MAC> advanced", "status": "ok", "count": rounds, "avg_ms": 0.0, "note": "多轮采样"})
    if (meta.get("monitor_ap_list") or {}).get("rows"):
        rows.append({"stage": "采集(AAC)", "host": host, "cmd": "show ap monitor ap-list ap-name %s" % ap, "status": "ok", "count": 1, "avg_ms": 0.0, "note": "同频邻居"})
    if vmac:
        ce = meta.get("client_evidence_end") or meta.get("client_evidence_start") or {}
        cmds = ce.get("commands") or {}
        uhost = (cmds.get("user_mac") or {}).get("host") or host
        rows.append({"stage": "终端证据", "host": uhost, "cmd": "show user mac %s" % vmac, "status": "ok", "count": 2, "avg_ms": 0.0, "note": ""})
        if (cmds.get("datapath_sessions") or {}).get("available"):
            rows.append({"stage": "终端证据", "host": (cmds["datapath_sessions"].get("host") or uhost), "cmd": cmds["datapath_sessions"].get("cmd") or "show datapath session table", "status": "ok", "count": 2, "avg_ms": 0.0, "note": "双向会话与噪音清洗定界"})
        rows.append({"stage": "终端证据", "host": host, "cmd": "show ap client trail-info %s" % vmac, "status": "ok", "count": 2, "avg_ms": 0.0, "note": ""})
        rows.append({"stage": "终端证据", "host": host, "cmd": "show auth-tracebuf mac %s" % vmac, "status": "ok", "count": 2, "avg_ms": 0.0, "note": ""})
    return rows


_OUI_VENDORS = {
    "00:03:93": "Apple", "00:1b:63": "Apple", "00:25:00": "Apple", "28:cf:e9": "Apple",
    "3c:15:c2": "Apple", "40:cb:c0": "Apple", "5c:f9:38": "Apple", "60:f8:1d": "Apple",
    "70:56:81": "Apple", "78:31:c1": "Apple", "84:38:35": "Apple", "88:66:5a": "Apple",
    "a4:83:e7": "Apple", "ac:bc:32": "Apple", "bc:d0:74": "Apple", "d0:81:7a": "Apple",
    "dc:a9:04": "Apple", "f0:18:98": "Apple", "f4:5c:89": "Apple", "00:17:f2": "Apple",
    "00:15:00": "Intel", "00:1b:77": "Intel", "00:21:6a": "Intel", "00:24:d7": "Intel",
    "18:5e:0f": "Intel", "34:02:86": "Intel", "3c:a9:f4": "Intel", "48:51:b7": "Intel",
    "5c:e0:c5": "Intel", "68:05:ca": "Intel", "7c:7a:91": "Intel", "80:86:f2": "Intel",
    "84:a9:3e": "Intel", "94:65:9c": "Intel", "a0:88:b4": "Intel", "b4:b6:76": "Intel",
    "c8:21:58": "Intel", "d4:3d:7e": "Intel", "dc:53:60": "Intel", "e0:94:67": "Intel",
    "f4:8c:50": "Intel", "f8:16:54": "Intel", "fc:f8:ae": "Intel",
    "00:1e:10": "Huawei", "00:25:9e": "Huawei", "24:09:95": "Huawei", "28:6e:d4": "Huawei",
    "48:46:fb": "Huawei", "54:25:ea": "Huawei", "70:8c:b6": "Huawei", "88:ce:fa": "Huawei",
    "ac:cf:85": "Huawei", "c8:d1:5e": "Huawei", "e0:24:7f": "Huawei", "f4:cb:52": "Huawei",
    "00:9e:c8": "Xiaomi", "0c:1d:af": "Xiaomi", "14:f6:5a": "Xiaomi", "28:6c:07": "Xiaomi",
    "34:80:b3": "Xiaomi", "50:64:2b": "Xiaomi", "64:09:80": "Xiaomi", "78:11:dc": "Xiaomi",
    "8c:be:be": "Xiaomi", "98:fa:e3": "Xiaomi", "b0:e2:35": "Xiaomi", "d4:97:0b": "Xiaomi",
    "f0:b4:29": "Xiaomi", "f8:a4:5f": "Xiaomi",
    "00:12:fb": "Samsung", "00:21:19": "Samsung", "14:f4:2a": "Samsung", "30:07:4d": "Samsung",
    "50:01:bb": "Samsung", "78:47:1d": "Samsung", "84:25:db": "Samsung", "a0:cc:2b": "Samsung",
    "bc:72:b1": "Samsung", "c4:42:02": "Samsung", "e4:58:b8": "Samsung", "f0:25:b7": "Samsung",
    "1c:77:f6": "OPPO", "2c:5b:b8": "OPPO", "68:3e:34": "OPPO", "a4:3b:fa": "OPPO",
    "04:d1:3a": "vivo", "38:78:62": "vivo", "74:51:ba": "vivo", "c0:e4:34": "vivo",
    "94:65:2d": "OnePlus", "c0:ee:fb": "OnePlus",
    "00:0c:29": "VMware", "00:50:56": "VMware",
    "00:1b:8b": "Aruba/HPE", "24:de:c6": "Aruba/HPE", "6c:f3:7f": "Aruba/HPE",
    "94:b4:0f": "Aruba/HPE", "9c:1c:12": "Aruba/HPE", "d8:c7:c8": "Aruba/HPE",
    "00:1a:11": "Google", "3c:5a:b4": "Google", "54:60:09": "Google", "f4:f5:d8": "Google",
    "18:fe:34": "Espressif (IoT)", "24:0a:c4": "Espressif (IoT)", "30:ae:a4": "Espressif (IoT)",
    "a4:cf:12": "Espressif (IoT)", "cc:50:e3": "Espressif (IoT)",
    "00:0e:c6": "ASIX", "00:e0:4c": "Realtek", "08:00:27": "VirtualBox",
    "00:15:5d": "Microsoft", "28:18:78": "Microsoft", "7c:1e:52": "Microsoft",
    "00:14:22": "Dell", "18:03:73": "Dell", "f8:bc:12": "Dell",
    "00:21:cc": "Lenovo", "28:d2:44": "Lenovo", "54:ee:75": "Lenovo", "98:fa:9b": "Lenovo",
    "00:1c:c4": "HP", "3c:d9:2b": "HP", "94:57:a5": "HP",
}


def _lookup_oui_vendor(mac):
    m = (mac or "").strip().lower()
    if not re.match(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$", m):
        return "Unknown"
    prefix = m[:8]
    if prefix in _OUI_VENDORS:
        return _OUI_VENDORS[prefix]
    # IEEE 802 本地管理位 (第 1 字节次低位为 1，即第二位十六进制为 2/6/a/e) -> 现代手机/PC 随机隐私 MAC
    if m[1] in ("2", "6", "a", "e"):
        return "随机 MAC (Locally Administered)"
    return "Unknown"


_CHIPSET_GENERIC_OUIS = {"00:50:f2", "00:90:4c", "00:10:18", "50:6f:9a"}


def _analyze_client_info_fallback(meta):
    """汇总按需采集的 `show ap debug client-info client-mac <MAC>`（start/end 双快照计算精确窗口增量）。"""
    ci_s = meta.get("client_info_start") or {}
    ci_e = meta.get("client_info_end") or {}
    has_s = bool(ci_s.get("available"))
    has_e = bool(ci_e.get("available"))
    if not has_s and not has_e:
        return {"available": False}
    latest = ci_e if has_e else ci_s
    out = {
        "available": True,
        "mode": "window_delta" if (has_s and has_e) else "snapshot_only",
        "smoothed_rssi": latest.get("smoothed_rssi"),
        "per_ant_avg_rssi": latest.get("per_ant_avg_rssi") or [],
        "per_ant_noise_floor": latest.get("per_ant_noise_floor") or [],
        "link_bandwidth_mhz": latest.get("link_bandwidth_mhz"),
        "omi": latest.get("omi") or {},
        "tx_nrate": latest.get("tx_nrate") or {},
        "rx_nrate": latest.get("rx_nrate") or {},
        "flags": latest.get("flags") or [],
        "ps_active": latest.get("ps_active"),
        "wnm_bss_transition": latest.get("wnm_bss_transition"),
        "rrm_supported": latest.get("rrm_supported"),
        "vendor_ouis": latest.get("vendor_ouis") or [],
        "idle_s": latest.get("idle_s"),
        "in_network_s": latest.get("in_network_s"),
        "deltas": {},
    }
    if has_s and has_e:
        cs = ci_s.get("counters") or {}
        ce = ci_e.get("counters") or {}
        deltas = {}
        for k in ("tx_total_pkts_sent", "tx_pkts_retries", "tx_pkts_retry_exhausted",
                  "tx_failures", "rx_data_pkts", "rx_total_pkts_retried", "rx_decrypt_failures"):
            v0, v1 = cs.get(k), ce.get(k)
            if v0 is not None and v1 is not None and v1 >= v0:
                deltas[k] = v1 - v0
        tx_sent = deltas.get("tx_total_pkts_sent") or 0
        tx_ret = deltas.get("tx_pkts_retries") or 0
        rx_pkts = deltas.get("rx_data_pkts") or 0
        rx_ret = deltas.get("rx_total_pkts_retried") or 0
        out["deltas"] = deltas
        out["tx_retry_pct"] = round(tx_ret * 100.0 / tx_sent, 1) if tx_sent >= 10 else None
        out["rx_retry_pct"] = round(rx_ret * 100.0 / rx_pkts, 1) if rx_pkts >= 10 else None
        out["sample_sufficient"] = (tx_sent >= 10 or rx_pkts >= 10)
    return out


def _build_client_identity_profile(meta, ce=None, tv=None, cap_audit=None, ctx=None, client_info_fb=None):
    """构建报告顶部 Client Identity Profile（严格区分 Supported / Unsupported / Unknown 三态，绝不将缺失数据误标为不支持）。"""
    vmac = ((tv or {}).get("mac") or meta.get("victim_mac") or "").strip().lower()
    if not vmac:
        return {"available": False}

    ci = client_info_fb if (client_info_fb and client_info_fb.get("available")) else {}

    # 提取 user-table mac 行（优先 end，回退 start）
    u_row = {}
    for ph_k in ("end", "start"):
        rows = ((((ce or {}).get(ph_k) or {}).get("user") or {}).get("rows") or [])
        for r in rows:
            if isinstance(r, dict) and (str(r.get("MAC") or r.get("mac") or "").strip().lower() in ("", vmac)):
                u_row = r
                break
        if u_row:
            break

    # 严格校验 MAC 匹配的 ap_association
    raw_assoc = meta.get("ap_association") or {}
    a_row = raw_assoc.get("assoc_row") or {}
    a_mac = str(a_row.get("mac") or "").strip().lower()
    assoc_verified = bool(raw_assoc.get("available") and a_row and (not a_mac or a_mac == vmac))
    op_phy = (raw_assoc.get("operational_phy") or {}) if assoc_verified else {}
    cap_phy = (raw_assoc.get("max_capable_phy") or {}) if assoc_verified else {}
    flags_raw = str(raw_assoc.get("flags") or "").strip() if assoc_verified else ""
    cli_caps = (raw_assoc.get("capabilities") or []) if assoc_verified else []

    bcfg = ((meta.get("ap_bss_detail") or {}).get("bss_config") or {})
    vap_feats = bcfg.get("target_features") or []

    def _cap_state(flag_ch, feat_label):
        if assoc_verified and flags_raw:
            if flag_ch in flags_raw or feat_label in cli_caps:
                return "Supported"
            if feat_label in vap_feats:
                return "Unsupported"
            return "Unknown"
        # 驱动层 client-info 兜底（严格仅在明确字段存在时给 Supported/Unsupported）
        if ci:
            if flag_ch == "K" and ci.get("rrm_supported") is not None:
                return "Supported" if ci["rrm_supported"] else "Unsupported"
            if flag_ch == "V" and ci.get("wnm_bss_transition") is not None:
                return "Supported" if ci["wnm_bss_transition"] else "Unsupported"
        return "Unknown"

    status = "Unknown"
    if tv:
        if tv.get("status") == "PRESENT":
            status = "Connected"
        elif tv.get("status") == "NOT_PRESENT":
            status = "Disconnected"

    vendor = _lookup_oui_vendor(vmac)
    if ci and (vendor == "Unknown" or "随机 MAC" in vendor):
        for o_hex in ci.get("vendor_ouis") or []:
            ol = o_hex.lower()
            if ol in _CHIPSET_GENERIC_OUIS:
                continue
            v_hit = _OUI_VENDORS.get(ol)
            if v_hit:
                vendor = ("%s (随机 MAC 穿透 · IE %s)" % (v_hit, o_hex)) if "随机 MAC" in vendor else ("%s (IE %s)" % (v_hit, o_hex))
                break

    device_type = str(u_row.get("Type") or "").strip() or "Unknown"
    hostname = str(u_row.get("Host Name") or "").strip() or "Unknown"
    username = str(u_row.get("Name") or "").strip() or "Unknown"
    age = str(u_row.get("Age(d:h:m)") or a_row.get("assoc. time") or "").strip() or "Unknown"
    phy_str = (op_phy.get("raw") or (ctx or {}).get("phy") or "Unknown")

    omi = ci.get("omi") or {}
    tx_nr = ci.get("tx_nrate") or {}
    rx_nr = ci.get("rx_nrate") or {}
    adv_nss = ("%dss" % cap_phy["nss"]) if cap_phy.get("nss") else "Unknown"
    neg_nss = ("%dss" % op_phy["nss"]) if op_phy.get("nss") else (
        ("Tx%d/Rx%dss" % (omi["tx_nss"], omi["rx_nss"])) if (omi.get("tx_nss") and omi.get("rx_nss")) else "Unknown"
    )
    rec = (tv or {}).get("record") or {}
    ht_st = str(rec.get("ht_state") or "")
    if "Q" in ht_st:
        cur_nss = "1ss (Static SM-PS)"
    elif tx_nr.get("nss") and rx_nr.get("nss"):
        cur_nss = "Tx%d/Rx%dss" % (tx_nr["nss"], rx_nr["nss"])
    elif op_phy.get("nss"):
        cur_nss = "%dss" % op_phy["nss"]
    else:
        cur_nss = "Unknown"

    adv_w = ("%d MHz" % cap_phy["width_mhz"]) if cap_phy.get("width_mhz") else "Unknown"
    neg_w = ("%d MHz" % op_phy["width_mhz"]) if op_phy.get("width_mhz") else (
        ("%d MHz" % ci["link_bandwidth_mhz"]) if ci.get("link_bandwidth_mhz") else "Unknown"
    )
    phy_d = rec.get("phy_dist") or {}
    if op_phy.get("width_mhz") and op_phy["width_mhz"] >= 80 and (phy_d.get("tx_20mhz_pct") or 0) >= 60.0:
        cur_w = "20 MHz (动态退避 %.0f%%)" % phy_d["tx_20mhz_pct"]
    elif tx_nr.get("bw_mhz"):
        cur_w = "%d MHz" % tx_nr["bw_mhz"]
    else:
        cur_w = neg_w

    return {
        "available": True,
        "mac": vmac,
        "ip": (ctx or {}).get("ip") or str(u_row.get("IP") or "").strip() or "Unknown",
        "status": status,
        "vendor": vendor,
        "device_type": device_type,
        "hostname": hostname,
        "username": username,
        "age": age,
        "essid": (ctx or {}).get("essid") or "Unknown",
        "band": (ctx or {}).get("band") or "Unknown",
        "phy": phy_str,
        "advertised_phy": cap_phy.get("raw") or "Unknown",
        "advertised_nss": adv_nss,
        "negotiated_nss": neg_nss,
        "current_nss": cur_nss,
        "advertised_width": adv_w,
        "negotiated_width": neg_w,
        "current_width": cur_w,
        "dot11k": _cap_state("K", "802.11k"),
        "dot11v": _cap_state("V", "802.11v(BTM)"),
        "dot11r": _cap_state("R", "802.11r(FT)"),
        "dot11w": _cap_state("w", "802.11w(PMF)"),
        "assoc_verified": assoc_verified,
        "assoc_mac_mismatch": bool(raw_assoc.get("available") and a_mac and a_mac != vmac),
        "driver_fallback_used": bool(ci),
    }


def _build_roaming_chain(meta, ce, t0, t1, cap_audit=None):
    """基于已采集的 trail-info Mobility Trail + user-table mac log 构建结构化漫游事件链（零新增 CLI）：
    严格区分已观察事实与 Unknown，仅在存在可信成对时间戳时计算漫游间隔，绝不把不相关日志时间差硬算为中断耗时。"""
    if not ce:
        return {"available": False, "events": [], "total_roams": 0, "recent_30m_roams": 0,
                "ping_pong_30m": False, "note": "未指定目标终端"}

    tr = ((ce.get("end") or {}).get("trail") or (ce.get("start") or {}).get("trail") or {})
    mob = list(tr.get("mobility") or [])
    if not mob:
        return {"available": True, "events": [], "total_roams": 0, "recent_30m_roams": 0,
                "ping_pong_30m": False, "note": "trail-info 历史中无漫游切换记录"}

    # 按时间正序排列（若含 epoch 则按 epoch 排序，否则保持原序反转以从旧到新）
    if all(r.get("epoch") is not None for r in mob):
        mob_sorted = sorted(mob, key=lambda r: r["epoch"])
    else:
        mob_sorted = list(reversed(mob))

    # 收集 user_log 文本用于核对是否出现 11r FT 或完整认证回退（仅作弱关联佐证）
    ulog_lines = []
    for ph_k in ("end", "start"):
        ul = ((ce.get(ph_k) or {}).get("user_log") or {})
        ulog_lines.extend(str(x) for x in (ul.get("lines") or []))
        if ulog_lines:
            break
    ulog_blob = "\n".join(ulog_lines)
    has_ft_log = bool(re.search(r"\b802\.11r\b|\bft[- ]roam|\bfast\s+bss\s+transition", ulog_blob, re.I))
    has_full_reauth_log = bool(re.search(r"802\.1x|eap-?success|4-way|dot1x", ulog_blob, re.I))
    cli_caps = (cap_audit or {}).get("client_capabilities") or []
    vap_feats = (cap_audit or {}).get("vap_features") or []

    def _infer_roam_method():
        if has_ft_log or ("802.11r(FT)" in cli_caps):
            return "802.11r FT"
        if "802.11r(FT)" in vap_feats and cli_caps and "802.11r(FT)" not in cli_caps:
            return "完整认证回退 (未协商 11r)"
        if has_full_reauth_log:
            return "完整认证 (无 FT 证据)"
        return "Unknown"

    default_method = _infer_roam_method()

    # 构建相邻跳转链: prev -> cur（按 (ts, source_bssid, target_bssid) 去重，防止 trail 重复行虚增漫游次数）
    events = []
    seen_roam_keys = set()
    prev = None
    for r in mob_sorted:
        cur_ap = r.get("ap") or "Unknown"
        cur_bssid = r.get("bssid") or "Unknown"
        cur_band = r.get("band") or "Unknown"
        cur_chan = r.get("chan") or "Unknown"
        cur_rssi = r.get("rssi") if r.get("rssi") is not None else (r.get("snr") if r.get("snr") is not None else None)
        if prev is not None:
            same_bssid = (
                (prev.get("bssid") or "").lower() == (r.get("bssid") or "").lower()
                and (prev.get("bssid") or "") != ""
            )
            # 以 (ts, 无向 BSSID 对) 去重，合并 Mobility Trail 同一秒的正反向镜像记录
            b_pair = tuple(sorted([(prev.get("bssid") or "").lower(), cur_bssid.lower()]))
            rkey = (str(r.get("ts") or ""), b_pair)
            if not same_bssid and rkey not in seen_roam_keys:
                seen_roam_keys.add(rkey)
                gap_s = None
                if prev.get("epoch") is not None and r.get("epoch") is not None:
                    diff = round(r["epoch"] - prev["epoch"], 1)
                    if diff >= 0:
                        gap_s = diff
                same_ap_band = bool(
                    prev.get("ap") and r.get("ap") and prev["ap"] == r["ap"]
                    and prev.get("bssid") != r.get("bssid")
                )
                in_30m = bool(r.get("epoch") and (t0 - 1800) <= r["epoch"] <= (t1 + 5))
                events.append({
                    "ts": r.get("ts") or "Unknown",
                    "epoch": r.get("epoch"),
                    "source_ap": prev.get("ap") or "Unknown",
                    "source_bssid": prev.get("bssid") or "Unknown",
                    "source_band": prev.get("band") or "Unknown",
                    "source_chan": prev.get("chan") or "Unknown",
                    "source_rssi": prev.get("rssi") if prev.get("rssi") is not None else None,
                    "target_ap": cur_ap,
                    "target_bssid": cur_bssid,
                    "target_band": cur_band,
                    "target_chan": cur_chan,
                    "target_rssi": cur_rssi,
                    "interval_since_prev_s": gap_s,
                    "roam_duration_ms": None,  # trail-info 仅含单点事件时间，绝不伪造中断耗时
                    "roam_method": default_method,
                    "same_ap_band_switch": same_ap_band,
                    "in_recent_30m": in_30m,
                })
        prev = r

    return {
        "available": True,
        "events": events[-15:],
        "total_roams": len(events),
        "recent_30m_roams": len(ce.get("recent_roams_30m") or []),
        "ping_pong_30m": bool(ce.get("recent_ping_pong_roam")),
        "ping_pong_same_ap": bool(ce.get("recent_ping_pong_same_ap")),
        "note": ("共提取 %d 次漫游切换（近 30 分钟 %d 条记录%s）"
                 % (len(events), len(ce.get("recent_roams_30m") or []),
                    "，检测到乒乓漫游" if ce.get("recent_ping_pong_roam") else ""))
                if events else "trail-info 仅有单点关联记录，未发生跨 BSSID 漫游切换",
    }


def _build_capability_and_cluster_audit(meta, tv=None, ctx=None):
    """对账终端硬件能力 vs AP VAP 协商能力 (`show ap association` + `show ap debug bss-config` + `bss-stats`)，
    以及 AOS8 Cluster 主备锚点 / 集群数据面心跳 / S-UAC 热备同步状态 (`aaa cluster essid` + `datapath cluster` + `user-table standby`)。"""
    raw_assoc = meta.get("ap_association") or {}
    vmac = ((tv or {}).get("mac") or meta.get("victim_mac") or "").strip().lower()
    a_mac = str((raw_assoc.get("assoc_row") or {}).get("mac") or "").strip().lower()
    # 防止旧版采集或回退场景中同 AP 其他终端的 assoc_row 串台污染目标终端能力审计！
    if vmac and a_mac and a_mac != vmac:
        assoc = {"available": False, "mac_mismatch": True}
    else:
        assoc = raw_assoc
    bss_det = meta.get("ap_bss_detail") or {}
    bss_det_end = meta.get("ap_bss_detail_end") or {}
    bcfg = bss_det.get("bss_config") or {}
    op_phy = assoc.get("operational_phy") or {}
    cap_phy = assoc.get("max_capable_phy") or {}
    cli_caps = assoc.get("capabilities") or []
    vap_feats = bcfg.get("target_features") or []
    tvap = bcfg.get("target_vap") or {}
    rec = (tv or {}).get("record") or {}

    bss_drop_delta = {}
    bs0 = (bss_det.get("bss_stats") or {}).get("kv") or {}
    bs1 = (bss_det_end.get("bss_stats") or {}).get("kv") or {}
    if bs0 and bs1:
        for k in ("Tx Frames Dropped", "Tx Time Data dropped", "Tx DMO Dropped"):
            v0, v1 = gi(bs0, [k]), gi(bs1, [k])
            if v0 is not None and v1 is not None and v1 > v0:
                bss_drop_delta[k] = v1 - v0

    notes = []
    nss_deg = bool(assoc.get("nss_degraded"))
    if nss_deg:
        notes.append("空间流协商降级：终端硬件支持 %sss (%s)，但当前仅协商为 %sss (%s)"
                     % (cap_phy.get("nss"), cap_phy.get("raw"), op_phy.get("nss"), op_phy.get("raw")))
    elif op_phy.get("gen") and cap_phy.get("gen") and op_phy["gen"] != cap_phy["gen"]:
        notes.append("代际能力对账：终端网卡最高支持 %s (%s)，当前 AP 射频运行于 %s (%s)"
                     % (cap_phy.get("gen"), cap_phy.get("raw"), op_phy.get("gen"), op_phy.get("raw")))
    ht_st = str(rec.get("ht_state") or "")
    if "Q" in ht_st:
        notes.append("终端处于 Static SM Power Save (静态单流省电态，强制关闭第二根天线)")
    if "N" in ht_st:
        notes.append("终端禁用了 A-MPDU 帧聚合 (HT_State 含 N)，吞吐效率受限")
    if "802.11r(FT)" in vap_feats and cli_caps and "802.11r(FT)" not in cli_caps:
        notes.append("VAP 已启用 802.11r(FT)，但终端当前未携带 11r 关联标志（漫游时回退完整握手）")

    cap_audit = {
        "available": bool(assoc.get("available") or bcfg.get("available")),
        "operational_phy": op_phy.get("raw"),
        "max_capable_phy": cap_phy.get("raw"),
        "nss_degraded": nss_deg,
        "client_capabilities": cli_caps,
        "vap_features": vap_feats,
        "vap_wmm": tvap.get("wmm"),
        "vap_vlan": tvap.get("vlan") or assoc.get("vlan_id"),
        "vap_max_clients": gi(tvap, ["max-cl"]),
        "listen_interval": assoc.get("listen_interval"),
        "tunnel_id": assoc.get("tunnel_id"),
        "ampdu_aggr_pct": rec.get("ampdu_aggr_pct"),
        "airtime_inflation_ratio": rec.get("airtime_inflation_ratio"),
        "ctl_chain_snrs": rec.get("ctl_chain_snrs") or {},
        "bss_window_drops": bss_drop_delta,
        "notes": notes,
    }

    cua = meta.get("cluster_user_anchor") or {}
    clu = meta.get("cluster_health") or {}
    su_chk = cua.get("s_uac_check") or {}
    hb_list = clu.get("dp_cluster_heartbeat") or []
    hb_dead = [x for x in hb_list if (x.get("peer_dead_count") or 0) > 0 or (x.get("current_misses") or 0) > 0]
    tn_issues = clu.get("dp_tunnel_issues") or []
    hist_drops = clu.get("history_drops") or []

    # 检查 UAC datapath user 表中的 K 标志 (PTK not set)
    dp_ptk_missing = False
    for phase in ("client_evidence_end", "client_evidence_start"):
        dua = (((meta.get(phase) or {}).get("commands") or {}).get("datapath_user_arp") or {}).get("dp_user") or {}
        for r in dua.get("rows") or []:
            if isinstance(r, dict) and r.get("ptk_missing"):
                dp_ptk_missing = True

    clu_audit = {
        "available": bool(cua.get("available") or clu.get("available")),
        "aac_host": meta.get("host"),
        "uac_host": cua.get("active_uac") or meta.get("user_host") or meta.get("host"),
        "standby_uac": cua.get("standby_uac"),
        "bucket": cua.get("bucket"),
        "uac_aac_split": bool((meta.get("user_host") or meta.get("host")) != meta.get("host")),
        "s_uac_checked": bool(su_chk.get("checked")),
        "s_uac_synced": su_chk.get("synced"),
        "s_uac_user_ptk": su_chk.get("counts_user_ptk"),
        "dp_ptk_missing": dp_ptk_missing,
        "heartbeat_peers": hb_list,
        "heartbeat_issues": hb_dead,
        "tunnel_issues": tn_issues,
        "history_drops": hist_drops[:10],
    }
    return cap_audit, clu_audit


def _gre_window_delta(gs_start, gs_end):
    """对首末两次 GRE 隧道统计求增量；单次快照仅作历史参考不误报。"""
    g0 = (gs_start or {}).get("gre") or {}
    g1 = (gs_end or {}).get("gre") or {}
    if not g0.get("available"):
        return {"available": False, "mode": "none", "deltas": {}, "historical": {}}
    if g1.get("available"):
        d0 = g0.get("nonzero_drops") or {}
        d1 = g1.get("nonzero_drops") or {}
        deltas = {}
        for k, v1 in d1.items():
            try:
                i1 = int(str(v1).replace(",", ""))
                i0 = int(str(d0.get(k, 0)).replace(",", ""))
                if i1 > i0:
                    deltas[k] = i1 - i0
            except ValueError:
                if k not in d0 or str(v1) != str(d0.get(k)):
                    deltas[k] = v1
        return {"available": True, "mode": "window_delta", "deltas": deltas, "historical": d1}
    return {"available": True, "mode": "cumulative_ref", "deltas": {},
            "historical": g0.get("nonzero_drops") or {}}


def _build_diagnosis_6d(o, is_offline_baseline=False):
    """6 维全栈因果实证定界与 ArubaOS 8 专家处方引擎（v4.0.1）。"""
    meta = o.get("meta") or {}
    tv = o.get("target_victim")
    ce = o.get("client_evidence") or {}
    af_dec = o.get("access_forensics") or {}
    dp = o.get("datapath_summary") or {}
    pp = o.get("ping_summary") or {}
    prc = o.get("ping_round_correlation") or {}
    le = o.get("lag_event_correlations") or []
    bl = meta.get("blacklist") or {}
    rr = meta.get("role_rights") or {}
    aaa = meta.get("aaa_servers") or {}
    clu = meta.get("cluster_health") or {}
    ko = meta.get("ap_kickout_logs") or {}
    af = meta.get("ap_assoc_failures") or {}
    rad = meta.get("ap_radar_logs") or {}
    arm_h = meta.get("ap_arm_history") or {}
    gs = meta.get("ap_gre_system") or {}
    gs_end = meta.get("ap_gre_system_end") or {}
    apc = meta.get("ap_counters") or {}
    arm_rf = meta.get("ap_arm_rf_summary") or {}
    cap_aud = o.get("capability_audit") or {}
    clu_aud = o.get("cluster_anchor_audit") or {}
    ctx = o.get("client_context") or {}
    is_bridge = bool(af_dec.get("bridge_mode") or ctx.get("forwarding_mode") == "Bridge")
    missing_deep = []
    recommendations = []

    def add_rec(priority, layer, title, action):
        if not any(r["title"] == title for r in recommendations):
            recommendations.append({
                "priority": priority, "layer": layer,
                "title": title, "action": action,
            })

    def _real_aaa_oos(aaa_d):
        rows = aaa_d.get("out_of_service") or []
        real = []
        for r in rows:
            if not isinstance(r, dict):
                continue
            hit = False
            for k, v in r.items():
                if v is None:
                    continue
                vs = str(v).strip()
                if not vs or vs.lower() in ("null", "none", "-", "0", "no", "false", "n/a"):
                    continue
                kl = str(k).lower()
                if re.search(r"out[- ]?of[- ]?service", kl) or (
                        re.search(r"state|status", kl) and re.search(r"out[- ]?of[- ]?service|dead|down|unreach|fail", vs, re.I)):
                    hit = True
                    break
            if hit:
                real.append(r)
        return real

    def _real_radar_count(rad_d):
        rows = rad_d.get("rows") or []
        lines = []
        for l in (rad_d.get("lines") or []):
            sl = str(l).strip()
            if not sl:
                continue
            if re.match(r"^(the\s+latest\s+\d+\s+radar|no\s+radar|radar\s+(?:event\s+)?logs?:?|pruned\s+intv:?|[-=\s]+$)", sl, re.I):
                continue
            # 过滤纯修剪间隔数字行（如 '6166-0'、'120-0'），仅认含真实事件关键词或时间戳的记录
            if re.match(r"^\d+[-/]\d+$", sl):
                continue
            if re.search(r"radar|dfs|ch(?:an)?\s*\d+|detect|20\d{2}-|\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\b", sl, re.I):
                lines.append(sl)
        return len(rows) + len(lines)

    def _real_bw_contract(rr_d):
        if not rr_d.get("has_bw_contract"):
            return False
        hints = rr_d.get("bw_hints") or []
        if not hints:
            return True
        for h in hints:
            s = str(h).strip()
            if re.search(r"up\s*bw\s*:\s*no\s+limit.*down\s*bw\s*:\s*no\s+limit", s, re.I):
                continue
            if '"Contract": null' in s or '"Contract": ""' in s:
                continue
            return True
        return False

    # =========================================================================
    # 1. 接入与认证维 (ACCESS)
    # =========================================================================
    d1_f, d1_m, d1_s = [], [], "OK"
    has_victim = bool(tv or (meta.get("victim_mac") or "").strip())
    if bl.get("blacklisted"):
        d1_s = "ISSUE"
        d1_f.append("强证据黑名单拦截：终端命中 show ap blacklist-clients，将被拒绝接入或踢下线。")
        add_rec("P0", "ACCESS", "解除终端 STM 黑名单并排查触发源",
                "核查黑名单原因(认证高频失败/IDS DoS策略)，按需由管理员清理 stm remove-blacklist-client <MAC>。")
    elif has_victim and (bl.get("unknown") or bl.get("available") is False):
        d1_m.append("黑名单探针未返回有效表项（黑名单状态未核验，不作为排除依据）")
    if af_dec.get("captive_portal_walled_garden"):
        d1_s = "ISSUE"
        d1_f.append("强证据 Captive Portal 门户待认证拦截：终端当前处于门户/初始角色(%s)%s，业务流量被重定向或围栏拦截！"
                    % (ctx.get("role") or "logon",
                       ("，检出 %d 条 R 重定向会话" % dp["redirect_count"]) if dp.get("redirect_count") else ""))
        add_rec("P0", "ACCESS", "终端卡在 Captive Portal 门户围栏",
                "引导终端完成 WebAuth 页面登录，或核查 ClearPass/MAC-Auth 角色下发是否因超时跌落至初始 logon 角色。")

    is_open_non_radius = (
        aaa.get("applicable") is False
        or (ctx.get("auth_type") or "").lower() in ("open", "none", "open system", "wpa2-psk", "wpa3-sae")
    )
    real_oos = [] if is_open_non_radius else _real_aaa_oos(aaa)
    if real_oos:
        d1_s = "ISSUE"
        d1_f.append("强证据认证服务器异常：终端绑定的 RADIUS/AAA 组检出 %d 个 Out-of-Service 服务器！" % len(real_oos))
        add_rec("P0", "ACCESS", "恢复 Out-of-Service RADIUS/ClearPass 节点",
                "核查 UAC 到 ClearPass/RADIUS 的 UDP 1812/1813 可达性、Shared Secret 与 dead-time 参数。")

    # 认证/密钥/PMF/Trail 深度解码命中
    if af_dec.get("wpa_key_or_psk_fail"):
        d1_s = "ISSUE"
        d1_f.append("认证流水检出 WPA2/WPA3 4-Way 握手或密钥(PSK/SAE/MIC)失败（%d 条）：%s"
                    % (len(af_dec["wpa_key_or_psk_fail"]), af_dec["wpa_key_or_psk_fail"][0][:110]))
        add_rec("P0", "ACCESS", "修复 WPA2/WPA3 预共享密钥或 4-Way EAPOL 超时",
                "核对终端 Wi-Fi 密码；若密码正确但 EAPOL M2/M4 超时，排查弱信号丢帧或关闭 WPA3 Transition/PMF 兼容性测试。")
    if af_dec.get("dot1x_radius_reject"):
        d1_s = "ISSUE"
        d1_f.append("认证流水检出 802.1X RADIUS Access-Reject 明确拒绝（%d 条）：账号/证书/策略不通过。"
                    % len(af_dec["dot1x_radius_reject"]))
        add_rec("P0", "ACCESS", "核查 ClearPass / RADIUS Access-Reject 拒绝原因",
                "至 ClearPass Access Tracker 按终端 MAC 查看拒绝详情（AD 密码过期、EAP-TLS 证书链失效或服务规则不匹配）。")
    if af_dec.get("dot1x_radius_timeout"):
        d1_s = "ISSUE"
        d1_f.append("认证流水检出 RADIUS 服务器响应超时（%d 条）！" % len(af_dec["dot1x_radius_timeout"]))
        add_rec("P0", "ACCESS", "排查 AC 与 RADIUS 服务器间超时或 MTU 分片",
                "检查 EAP-TLS 大尺寸证书报文是否在 AC->RADIUS 路径因 MTU 丢弃（建议调整 radius Framed-MTU 为 1300-1400）。")
    if af_dec.get("dot1x_supplicant_timeout"):
        d1_s = "ISSUE" if d1_s == "ISSUE" else "WARN"
        d1_f.append("认证流水检出 802.1X 终端 Supplicant 未响应 EAP 请求超时（%d 条）。"
                    % len(af_dec["dot1x_supplicant_timeout"]))
        add_rec("P1", "ACCESS", "排查终端 802.1X 客户端未回 EAP 帧",
                "常见于终端弹出服务器证书信任提示未点击确认，或边缘弱信号导致 EAP-Request/Identity 丢失。")
    if af_dec.get("pmf_cipher_mismatch"):
        d1_s = "ISSUE"
        d1_f.append("检出 802.11w PMF(管理帧保护) 或 RSN 加密套件协商拒绝（%d 条）。"
                    % len(af_dec["pmf_cipher_mismatch"]))
        add_rec("P1", "ACCESS", "调整 SSID 802.11w (MFP/PMF) 兼容性",
                "部分老旧网卡驱动在 WPA3-Transition 或 mfp-required 下关联异常，建议在 ssid-profile 评估 mfp-capable 状态。")
    if af_dec.get("trail_dhcp_arp_dns_alerts"):
        d1_s = "ISSUE" if meta.get("l2_only_dhcp_fault") else ("ISSUE" if d1_s == "ISSUE" else "WARN")
        d1_f.append("控制器 Client Trail Alerts 检出 L3 告警（%d 条）：%s"
                    % (len(af_dec["trail_dhcp_arp_dns_alerts"]), af_dec["trail_dhcp_arp_dns_alerts"][0][:110]))
        add_rec("P0", "ACCESS", "核查终端 VLAN 的 DHCP 地址池与上联 Trunk",
                "检查对应用户 VLAN 的 DHCP Helper/Relay、地址池余量及交换机 Trunk 放行。")

    if meta.get("l2_only_dhcp_fault") and not is_bridge:
        d1_s = "ISSUE" if d1_s == "ISSUE" else "WARN"
        d1_f.append("疑似 L2/L3 分离：Tunnel 模式下终端在 L2 station-table 已关联，但跨集群 UAC 均无 L3 IP，需复核 DHCP 租约/认证进度/IPv6-only。")
    elif is_bridge and not ctx.get("ip"):
        d1_f.append("SSID 为 Bridge 本地转发模式：终端流量由 AP 本地桥接直出接入交换机，控制器无 L3 IP 表项属正常架构。")

    if ce.get("has_ipv4") is False and not is_bridge and not is_offline_baseline:
        d1_s = "ISSUE" if d1_s == "ISSUE" else "WARN"
        d1_f.append("疑似未获取 IPv4：用户表仅见 fe80:: 或 0.0.0.0，需复核 DHCPv4 租约或是否为纯 IPv6 终端。")

    abn_d = ce.get("abnormal_window_deauths") or []
    rec_abn_d = ce.get("abnormal_recent_deauths") or []
    if len(abn_d) >= 2:
        d1_s = "ISSUE"
        d1_f.append("窗口内发生 %d 次非休眠 Deauth（%s）。" % (len(abn_d), ", ".join(sorted({x["reason"] for x in abn_d}))))
    elif len(abn_d) == 1:
        d1_s = "ISSUE" if d1_s == "ISSUE" else "WARN"
        d1_f.append("窗口内发生 1 次非休眠 Deauth（%s @ %s），需结合卡顿时间轴复核。"
                    % (abn_d[0].get("reason"), abn_d[0].get("ts")))
    elif rec_abn_d:
        rd0 = rec_abn_d[0]
        mins_ago = round((rd0.get("ago_s") or 0) / 60.0, 1)
        if tv and tv.get("status") == "NOT_PRESENT":
            d1_s = "ISSUE"
            l3_tail = "当前已完全离线" if is_offline_baseline else "当前 L2 已断开（仅 UAC 保留 L3 user-table 老化表项）"
            d1_f.append("强证据近期掉线：终端在采样启动前 %.1f 分钟刚发生非休眠 Deauth（%s @ %s），%s！"
                        % (mins_ago, rd0.get("reason"), rd0.get("ts"), l3_tail))
        else:
            d1_s = "ISSUE" if d1_s == "ISSUE" else "WARN"
            d1_f.append("采样前 %.1f 分钟内曾发生非休眠 Deauth 闪断重连（%s @ %s）。"
                        % (mins_ago, rd0.get("reason"), rd0.get("ts")))
    if (ko.get("victim_rows") or ko.get("victim_lines")):
        d1_s = "ISSUE"
        d1_f.append("AP kickout 日志命中该终端 %d 条主动踢出记录（ClientMatch/弱信号踢出等）。"
                    % (len(ko.get("victim_rows") or []) + len(ko.get("victim_lines") or [])))
    if af.get("victim_rows"):
        d1_s = "ISSUE"
        d1_f.append("AP 关联失败日志命中该终端 %d 条拒绝记录。" % len(af["victim_rows"]))

    wro = ce.get("window_roams") or []
    rro30 = ce.get("recent_roams_30m") or []
    if len(wro) >= 3 or (len(wro) >= 2 and ce.get("ping_pong_roam")):
        d1_s = "ISSUE"
        pp_txt = "（呈 A->B->A 乒乓漫游）" if ce.get("ping_pong_roam") else ""
        d1_f.append("窗口内高频漫游 %d 次%s，易导致实时语音/游戏瞬断。" % (len(wro), pp_txt))
        add_rec("P1", "ACCESS", "治理乒乓漫游与重叠覆盖区功率",
                "相邻同频/邻区 AP 信号难分伯仲引发终端反复横跳，建议下调密集区 EIRP (12-15 dBm) 并启用 802.11k/v/r 快速漫游。")
    elif len(wro) >= 1 and d1_s == "OK":
        d1_s = "WARN"
        d1_f.append("窗口内发生 %d 次漫游切换（最近 -> %s），需结合卡顿打点复核。"
                    % (len(wro), wro[-1].get("ap") or wro[-1].get("bssid")))
    elif ce.get("recent_ping_pong_roam") and len(rro30) >= 3:
        d1_s = "ISSUE" if d1_s == "ISSUE" else "WARN"
        pair = ce.get("recent_ping_pong_pair") or []
        pair_desc = " <-> ".join(
            "%s%s" % (x.get("bssid") or x.get("ap") or "?",
                      ("(%s ch%s)" % (x["band"], x.get("chan") or "?")) if x.get("band") else "")
            for x in pair[:2]
        )
        kind_txt = "同 AP 跨频段/多 BSSID 乒乓漫游" if ce.get("recent_ping_pong_same_ap") else "相邻 AP 乒乓漫游"
        d1_f.append("采样前 30 分钟内检出 %s（共 %d 条漫游记录，%s），ClientMatch/BTM 来回引导可能导致间歇性延迟尖峰。"
                    % (kind_txt, len(rro30), pair_desc or "A<->B"))
        add_rec("P1", "ACCESS", "排查同 AP 跨频段/相邻 AP 乒乓漫游 (ClientMatch / BTM)",
                "近期在 %s 间反复重关联：核查 ARM Band Steering / ClientMatch 引导阈值与 2.4G/5G 发射功率差（建议 2.4G 比 5G 低 6 dB），必要时临时关闭 Band Steering 复测抖动是否消失。"
                % (pair_desc or "两个 BSSID"))

    if ce:
        a_end = (ce.get("end") or {}).get("auth") or {}
        if not ((a_end.get("rows") or []) or (a_end.get("lines") or [])):
            d1_m.append("auth-tracebuf 无匹配记录")
            missing_deep.append("auth_tracebuf")
        mf_end = (ce.get("end") or {}).get("mgmt") or {}
        if not (mf_end.get("rows") or []):
            d1_m.append("mgmt-frames 未使能")
            missing_deep.append("mgmt_frames")
    if has_victim and not (meta.get("ap_kickout_logs") or {}).get("available"):
        d1_m.append("kickout-logs 未返回有效数据（空响应/不支持），不能直接排除历史异常踢出事件")
    if not d1_f:
        if not has_victim:
            d1_s = "UNKNOWN"
            d1_m.append("未指定目标终端 MAC，未核验单终端 L2/L3 关联、黑名单与认证状态。")
        elif is_open_non_radius:
            d1_f.append("L2/L3 关联正常、无黑名单、无异常 Deauth/踢出（非外部RADIUS接入，已自动清洗跳过无关 RADIUS 组）。")
        elif d1_m:
            d1_f.append("当前 L2/L3 关联正常、无黑名单、AAA 服务在线（部分历史认证/踢出日志缺失，见缺失项说明）。")
        else:
            d1_f.append("L2/L3 关联正常、无黑名单、无异常 Deauth/踢出，AAA 认证服务正常。")

    # =========================================================================
    # 2. 终端射频与端到端延迟维 (CLIENT_RF)
    # =========================================================================
    d2_f, d2_m, d2_s = [], [], "OK"
    sticky_rf_root = False
    if tv and tv.get("record"):
        rec = tv["record"]
        flags = tv.get("self_signal_flags") or []
        obs_flags = tv.get("observation_flags") or []
        mcs = rec.get("mcs") or {}
        rx_mcs = rec.get("rx_mcs") or {}
        if flags:
            vo_d_chk = int(rec.get("wmm_vo_drops") or 0)
            tx_p_chk = int(rec.get("tx_pkts") or 0)
            vo_drop_severe = vo_d_chk >= 10 and (tx_p_chk <= 0 or (vo_d_chk / tx_p_chk) >= 0.01 or vo_d_chk >= 100)
            severe = (
                (rec.get("tx_dropped_after_retry") or 0) >= 3
                or (rec.get("rx_decrypt_errors") or 0) >= 5
                or (rec.get("ack_snr_min") is not None and rec["ack_snr_min"] <= 15)
                or (rec.get("rx_snr_min") is not None and rec["rx_snr_min"] <= 12)
                or (rec.get("retry_rate_pct") is not None and rec["retry_rate_pct"] >= 28.0 and rec.get("retry_sample_sufficient"))
                or (rec.get("rx_retry_rate_pct") is not None and rec["rx_retry_rate_pct"] >= 30.0 and rec.get("rx_retry_sample_sufficient"))
                or (rec.get("ps_timeouts") or 0) > 0
                or vo_drop_severe
                or (mcs.get("source") == "window_delta" and (mcs.get("total") or 0) >= MIN_RETRY_PKTS and (mcs.get("low_pct") or 0) >= 35.0)
                or (rx_mcs.get("source") == "window_delta" and (rx_mcs.get("total") or 0) >= MIN_RETRY_PKTS and (rx_mcs.get("low_pct") or 0) >= 40.0)
            )
            d2_s = "ISSUE" if severe else "WARN"
            d2_f.extend(flags)
            if (rec.get("ack_snr_min") is not None and rec["ack_snr_min"] <= 16) or (rec.get("rx_snr_min") is not None and rec["rx_snr_min"] <= 14):
                sticky_rf_root = True
                add_rec("P0", "CLIENT_RF", "消除弱信号粘滞 (Sticky Client) 与覆盖盲区",
                        "终端信噪比跌破漫游门限仍粘滞原 AP：建议开启 802.11k/v (rrm-ie-profile / bss-transition)、核查 ClientMatch，并在高密区裁剪 6/9Mbps 以下低速基础速率缩小微蜂窝粘滞半径。")
            if any("不对称" in fl for fl in flags):
                add_rec("P1", "CLIENT_RF", "收敛 AP 发射功率 EIRP 恢复上下行对称性",
                        "AP EIRP 过高导致移动终端‘听得见 AP 但上行回不去’，建议将 AirMatch/ARM 最大 EIRP 控制在 15–18 dBm（2.4G 比 5G 低 6 dB）。")
            if (rec.get("ps_timeouts") or 0) > 0:
                add_rec("P1", "CLIENT_RF", "排查终端省电休眠队列溢出 (PS Queue Timeouts)",
                        "终端处于省电态未及时醒来收取 AP 缓存帧：建议在电脑网卡属性将无线电源管理设为『最高性能』，或核查 SSID DTIM Period / U-APSD 设置。")
        if obs_flags:
            # 仅存在低于强证据阈值的观察项（如少量 WMM 丢包计数或健康链路下的链间差值）时，
            # 仅作信息性提示留痕，不单独将健康维度升级为 WARN/疑似异常！
            d2_f.extend(obs_flags)
        if not flags:
            mcs_txt = ("，下行主 MCS%s（高阶 %.0f%%，%d 帧）"
                       % (mcs["dominant"], mcs["high_pct"], mcs["total"])) if (
                           mcs.get("source") == "window_delta" and mcs.get("total")) else ""
            rx_snr_txt = ("/%s" % rec["rx_snr_end"]) if rec.get("rx_snr_end") is not None else ""
            aggr_txt = ("，A-MPDU 聚合率 %.0f%%" % rec["ampdu_aggr_pct"]) if rec.get("ampdu_aggr_pct") is not None else ""
            victim_stats_missing = (
                rec.get("airtime_us") is None
                and (mcs.get("total") or 0) == 0
                and (rx_mcs.get("total") or 0) == 0
                and rec.get("rx_retry_rate_pct") is None
            )
            if victim_stats_missing:
                ci_fb = o.get("client_info_fallback") or {}
                if ci_fb.get("available"):
                    tx_nr = ci_fb.get("tx_nrate") or {}
                    rx_nr = ci_fb.get("rx_nrate") or {}
                    nrate_desc = "Tx %s MCS%s/%sss/%sMHz | Rx %s MCS%s/%sss/%sMHz" % (
                        tx_nr.get("phy_mode") or "?", tx_nr.get("mcs") if tx_nr.get("mcs") is not None else "?",
                        tx_nr.get("nss") or "?", tx_nr.get("bw_mhz") or ci_fb.get("link_bandwidth_mhz") or "?",
                        rx_nr.get("phy_mode") or "?", rx_nr.get("mcs") if rx_nr.get("mcs") is not None else "?",
                        rx_nr.get("nss") or "?", rx_nr.get("bw_mhz") or ci_fb.get("link_bandwidth_mhz") or "?",
                    )
                    rssi_desc = "RSSI=%s dBm" % (ci_fb.get("smoothed_rssi") if ci_fb.get("smoothed_rssi") is not None else "—")
                    if ci_fb.get("per_ant_avg_rssi"):
                        rssi_desc += "(逐天线 %s)" % "/".join(str(x) for x in ci_fb["per_ant_avg_rssi"])
                    if ci_fb.get("mode") == "window_delta" and ci_fb.get("sample_sufficient"):
                        dl = ci_fb.get("deltas") or {}
                        tx_ex = dl.get("tx_pkts_retry_exhausted") or 0
                        rx_df = dl.get("rx_decrypt_failures") or 0
                        tx_rp = ci_fb.get("tx_retry_pct")
                        rx_rp = ci_fb.get("rx_retry_pct")
                        if (tx_ex >= 3 or rx_df >= 5
                                or (tx_rp is not None and tx_rp >= 28.0)
                                or (rx_rp is not None and rx_rp >= 30.0)):
                            d2_s = "ISSUE"
                            d2_f.append("驱动层兜底实锤射频劣化（client-info 窗口增量）：下行重传 %s%% / 重传耗尽丢包 +%d、上行重传 %s%% / 解密错 +%d；%s；%s。"
                                        % (tx_rp if tx_rp is not None else "—", tx_ex,
                                           rx_rp if rx_rp is not None else "—", rx_df, rssi_desc, nrate_desc))
                            add_rec("P0", "CLIENT_RF", "排查驱动层证实的终端重传/丢包故障",
                                    "client-info 驱动窗口增量证实存在高重传或重传耗尽丢包：结合逐天线 RSSI 与邻区信道检查终端覆盖、上下行功率平衡或网卡驱动。")
                        elif (tx_ex > 0 or rx_df > 0
                              or (tx_rp is not None and tx_rp >= 18.0)
                              or (rx_rp is not None and rx_rp >= 20.0)):
                            d2_s = "WARN"
                            d2_f.append("驱动层兜底检出轻度波动（client-info 窗口增量）：下行重传 %s%% / 耗尽丢包 +%d、上行重传 %s%%；%s；%s。"
                                        % (tx_rp if tx_rp is not None else "—", tx_ex,
                                           rx_rp if rx_rp is not None else "—", rssi_desc, nrate_desc))
                        else:
                            d2_s = "OK"
                            d2_f.append("驱动层兜底验证正常（client-stats 0 字节，已由 client-info 窗口增量补齐）：下行重传 %s%%(耗尽丢包 0)、上行重传 %s%%；%s；%s。"
                                        % (tx_rp if tx_rp is not None else "—", rx_rp if rx_rp is not None else "—",
                                           rssi_desc, nrate_desc))
                    else:
                        d2_s = "UNKNOWN"
                        d2_m.append("目标终端 client-stats 返回 0 字节，已触发 client-info 驱动快照，但窗口内收发包不足或仅单次快照，无法用累计值排除射频丢包")
                        d2_f.append("驱动层快照可见：%s；%s（PS=%s）。" % (rssi_desc, nrate_desc, "省电" if ci_fb.get("ps_active") else "活跃"))
                else:
                    d2_s = "UNKNOWN"
                    d2_m.append("目标终端 client-stats 返回 0 字节（缺失 MCS/空口/上行重传/重传丢包细粒度数据），无法排除终端射频问题")
                    d2_f.append("仅粗表快照可见：末轮 SNR(ACK/数据=%s%s dB)、PHY 速率(%s/%s Mbps)、下行重传(%s%%)。" % (
                        rec.get("ack_snr_end"), rx_snr_txt, rec.get("tx_rate_end"), rec.get("rx_rate_end"),
                        ("%.1f" % rec["retry_rate_pct"]) if rec.get("retry_rate_pct") is not None else "—"))
            else:
                d2_f.append("终端末轮 SNR(ACK/数据=%s%s dB)、上下行速率(%s/%s Mbps)、重传与二层丢包均正常%s%s。" % (
                    rec.get("ack_snr_end"), rx_snr_txt, rec.get("tx_rate_end"), rec.get("rx_rate_end"), mcs_txt, aggr_txt))

            # 补充粗表关键线索（速率单轮暴跌、高省电占比、同 AP 横向偏弱 SNR）
            if (rec.get("rx_rate_min") is not None and rec.get("rx_rate_end") is not None
                    and rec["rx_rate_min"] <= 24 and rec["rx_rate_end"] >= 100):
                d2_f.append("粗表线索：上行 Rx 速率曾单轮跌至 %s Mbps（末轮 %s Mbps）。" % (rec["rx_rate_min"], rec["rx_rate_end"]))
            if rec.get("ps_awake_ratio") is not None and rec["ps_awake_ratio"] <= 0.25:
                d2_f.append("粗表线索：终端 %.0f%% 采样轮处于 Power-save 省电态（唤醒比 %.2f），易造成瞬时唤醒延迟或 client-stats 为空。"
                            % ((1.0 - rec["ps_awake_ratio"]) * 100.0, rec["ps_awake_ratio"]))
            peer_snrs = sorted(p["ack_snr_end"] for p in (tv.get("same_radio_peers") or []) if p.get("ack_snr_end") is not None)
            if peer_snrs and rec.get("ack_snr_avg") is not None:
                med_peer = peer_snrs[len(peer_snrs) // 2]
                if med_peer - rec["ack_snr_avg"] >= 8.0:
                    d2_f.append("横向对比：本终端平均 SNR(%.0f dB) 明显弱于同 AP 同频段其它终端中位数(%.0f dB，低 %.0f dB)。"
                                % (rec["ack_snr_avg"], med_peer, med_peer - rec["ack_snr_avg"]))

        # 终端硬件能力 vs VAP 协商能力对账 (phy vs phy_cap / 空间流降级 / 11k-v-r / Listen Interval)
        if cap_aud.get("nss_degraded"):
            d2_s = "ISSUE" if d2_s == "ISSUE" else "WARN"
            d2_f.append("空间流协商降级：终端硬件最高支持 %s，但当前关联仅工作在 %s（吞吐上限腰斩）。"
                        % (cap_aud.get("max_capable_phy"), cap_aud.get("operational_phy")))
            add_rec("P2", "CLIENT_RF", "核查终端单流降级原因 (SM Power Save / 天线省电)",
                    "终端具备多空间流能力但当前以低空间流关联，常见于手机低电量省电模式或近场过饱和。")
        elif cap_aud.get("notes"):
            for cn in cap_aud["notes"][:2]:
                d2_f.append(cn + "。")

        # 双路 Ping 融合（引入 802.11 PowerSave DTIM 休眠消歧与跨网段固定路由基底消歧；禁用或 0 回包时静默跳过）
        if pp.get("available") and not pp.get("disabled") and (
            ((pp.get("ac") or {}).get("recv") or 0) >= 3
            or ((pp.get("client") or {}).get("recv") or 0) >= 3
        ):
            cs = pp.get("client") or {}
            acs = pp.get("ac") or {}
            ac_loss = acs.get("loss_pct") if acs.get("loss_pct") is not None else 0.0
            if pp.get("icmp_blocked"):
                d2_m.append("终端 %s ICMP/TCP 探测均无响应（常见于 Windows 防火墙禁 Ping 且静默丢弃入向包，或跨网段隔离；无线侧以 AP 射频计数器为准，如需端到端 RTT 请在终端反向 ping 网关）" % pp.get("victim_ip"))
            elif cs.get("recv", 0) >= 3 and ac_loss < 1.0:
                wd_p95 = pp.get("wifi_delta_p95_ms") or 0.0
                wd_min = pp.get("wifi_delta_min_ms") or 0.0
                c_loss = cs.get("loss_pct") or 0.0
                c_jit = cs.get("jitter_ms") or 0.0
                ps_sleeping = (
                    (rec.get("ps_awake_ratio") is not None and rec["ps_awake_ratio"] < 0.5)
                    or (rec.get("ps_state_end") and "awake" not in str(rec["ps_state_end"]).lower())
                )
                low_traffic = ((rec.get("tx_pkts") or 0) + (rec.get("rx_pkts") or 0)) < max(80, int(o.get("window_s", 12) * 4))
                light_idle_bw = (
                    (rec.get("tx_throughput_mbps") or 0.0) < 1.0
                    and (rec.get("rx_throughput_mbps") or 0.0) < 1.0
                    and (rec.get("airtime_pct_of_window") or 0.0) < 1.0
                )
                rf_pristine = (not flags) and (c_loss == 0.0)
                # 802.11 轻载周期性省电特征：最低 RTT 正常(<15ms)、0% 丢包、射频满分、P95 落在 1–2 个 DTIM 信标周期(25–220ms)
                dtim_beacon_pattern = (
                    rf_pristine and light_idle_bw and wd_min < 15.0 and 25.0 <= wd_p95 <= 220.0
                )
                probe_label = "TCP" if pp.get("client_probe_mode") == "tcp" else "Ping"

                if prc.get("ps_correlated") and rf_pristine and wd_p95 >= 25.0:
                    # 专家级时间轴交叉验证：分轮对照直接证实 Power-save 轮延迟飙升、Awake 轮恢复正常！
                    d2_s = "ISSUE" if d2_s == "ISSUE" else "WARN"
                    d2_f.append("时间轴交叉验证（省电阶跃嫌疑）：Power-save 轮次(%d 包) %s 均值 %.1fms，Awake 轮次(%d 包) 恢复至 %.1fms（0%% 丢包且 SNR/MCS/重传全部正常），延迟阶跃高度指向终端 802.11 省电休眠（PowerSave 唤醒比=%s，Listen Interval=%s）；请在关闭网卡省电或活跃业务下对照复测。"
                                % (prc.get("ps_rtt_n", 0), probe_label, prc.get("ps_rtt_avg") or 0.0,
                                   prc.get("awake_rtt_n", 0), prc.get("awake_rtt_avg") or 0.0,
                                   rec.get("ps_awake_ratio"), cap_aud.get("listen_interval") or "—"))
                    add_rec("P1", "CLIENT_RF", "对照验证终端 802.11 省电 (Power-save) 导致的阶跃延迟",
                            "分轮对齐显示高延迟集中在 Power-save 轮、Awake 后恢复正常且射频满分：建议关闭终端无线网卡省电/接通电源复测 Ping，确认 P95 是否回落至 15ms 以内。")
                elif ((ps_sleeping and low_traffic and rf_pristine and wd_p95 >= 25.0) or dtim_beacon_pattern):
                    # 专家级消歧 1：802.11 PowerSave DTIM 休眠缓冲延迟（绝不误判为射频故障！）
                    d2_f.append("%s P95 附加延迟 %.1fms（最低 %.1fms、0%% 丢包、轻载 %.2f Mbps 且 SNR/MCS 极佳）属 802.11 省电 DTIM 信标周期休眠缓冲效应（PowerSave=%s, 唤醒比=%s），非射频劣化；请在活跃业务/亮屏流下复测。"
                                % (probe_label, wd_p95, cs.get("min_ms") or 0.0,
                                   (rec.get("tx_throughput_mbps") or 0.0) + (rec.get("rx_throughput_mbps") or 0.0),
                                   rec.get("ps_state_end"), rec.get("ps_awake_ratio")))
                elif wd_min >= 25.0 and c_jit < 5.0 and c_loss == 0.0 and rf_pristine:
                    # 专家级消歧 2：运维机 -> 用户 VLAN 跨防火墙/三层绕行固定基底 RTT（非空口抖动）
                    d2_f.append("终端最低 RTT 基底恒定高出 AC %.1fms 但抖动极低(%.1fms)、0%% 丢包且射频正常，指向探测端至用户 VLAN 跨三层路由/防火墙绕行固定时延，非空口抖动。"
                                % (wd_min, c_jit))
                elif wd_p95 >= 50.0 or c_loss >= 5.0 or (cs.get("max_consec_loss") or 0) >= 2:
                    wd_avg = pp.get("wifi_delta_avg_ms") or 0.0
                    # 若射频硬指标全绿、0% 丢包且平均附加延迟正常(<25ms)，仅偶发 P95 在 50–100ms 属于活跃流排队/微突发抖动，标 WARN 避免覆盖上游硬黑洞
                    if rf_pristine and c_loss == 0.0 and (cs.get("max_consec_loss") or 0) == 0 and wd_avg < 25.0 and wd_p95 < 100.0:
                        d2_s = "ISSUE" if d2_s == "ISSUE" else "WARN"
                        d2_f.append("偶发无线排队/微突发抖动：射频硬指标正常且 0%% 丢包、均值延迟平稳(%.1fms)，仅 %s P95 附加延迟达 %.1fms（抖动 %.1fms，样本 %d 包）。"
                                    % (cs.get("avg_ms") or 0.0, probe_label, wd_p95, c_jit, cs.get("sent", 0)))
                    else:
                        d2_s = "ISSUE"
                        d2_f.insert(0, "强证据无线端到端劣化：有线至 AC 正常(丢包%.1f%%)，但终端无线附加 P95 延迟 %.1fms、抖动 %.1fms、丢包 %.1f%%（%s 样本 %d 包）。"
                                    % (ac_loss, wd_p95, c_jit, c_loss, probe_label, cs.get("sent", 0)))
                        add_rec("P0", "CLIENT_RF", "排查终端无线端到端高延迟与丢包",
                                "有线至 AC 正常而终端无线附加延迟/丢包显著：核查终端网卡省电/驱动、漫游粘滞与重传丢包，并在活跃业务下用终端反向 Ping 网关交叉复核。")
                elif wd_p95 >= 25.0 or c_jit >= 15.0 or c_loss >= 2.0:
                    d2_s = "ISSUE" if d2_s == "ISSUE" else "WARN"
                    d2_f.append("疑似无线端到端波动：终端无线附加 P95 延迟 %.1fms、抖动 %.1fms、丢包 %.1f%%（AC 基线均值 %sms）。"
                                % (wd_p95, c_jit, c_loss, acs.get("avg_ms")))
                else:
                    d2_f.append("双路 %s 实测正常：终端最低 %sms / 均值 %sms / P95 %sms / 抖动 %sms / 丢包 %s%%（无线附加 P95=%sms）。"
                                % (probe_label, cs.get("min_ms"), cs.get("avg_ms"), cs.get("p95_ms"), cs.get("jitter_ms"),
                                   cs.get("loss_pct"), pp.get("wifi_delta_p95_ms")))
    elif tv and tv.get("status") == "NOT_PRESENT":
        rec_abn_d = ce.get("abnormal_recent_deauths") or []
        rf_drop = next((d for d in rec_abn_d
                        if re.search(r"out\s+of\s+range|low\s+rssi|max\s+retries|tx\s+fail|poor\s+signal", d.get("reason") or "", re.I)), None)
        if rf_drop:
            d2_s = "ISSUE"
            sticky_rf_root = True
            d2_f.append("终端在采样前 %.1f 分钟因脱离覆盖范围/射频链路丢失被 AP 驱动踢出（%s @ %s），采样期间尚未重连 L2 空口。"
                        % (round((rf_drop.get("ago_s") or 0) / 60.0, 1), rf_drop.get("reason"), rf_drop.get("ts")))
            add_rec("P0", "CLIENT_RF", "核查终端移动轨迹边缘覆盖盲区与漫游切换门限",
                    "trail-info 证实终端因 'out of range' 脱离 AP 覆盖：请现场复核终端掉线位置的 5GHz 信号电平(>=-67dBm)与相邻 AP 补盲。")
        else:
            d2_s = "UNKNOWN"
            d2_m.append("终端采样期间 L2 无线关联已断开（不在 AP client-table 中，仅 UAC 残留 L3 user-table 老化表项），无实时射频帧样本。")
    else:
        d2_s = "UNKNOWN"
        d2_m.append("未指定在线终端，无单终端射频与延迟画像。")

    # =========================================================================
    # 3. 空口、频谱与微突发维 (AIRTIME)
    # =========================================================================
    d3_f, d3_m, d3_s = [], [], "OK"
    dfs_active_switch = False
    rd = tv.get("radio") if (tv and tv.get("radio") not in (None, "None")) else (o.get("verdict") or {}).get("busiest_radio")
    pr = (o.get("per_radio") or {}).get(str(rd)) if rd is not None else None
    rv = (o.get("radio") or {}).get(str(rd)) if rd is not None else None
    if pr and rv:
        attr, sub_attr, attr_note = _classify_airtime_attribution(pr)
        if tv and tv.get("attribution") not in (None, "", "INSUFFICIENT_DATA"):
            attr = tv["attribution"]
            sub_attr = tv.get("sub_attribution") or sub_attr
        if attr in ("EXTERNAL_CONGESTION", "INTERNAL_CONTENTION", "MIXED_CONGESTION"):
            # 若分轮时间对齐反证：高微突发轮次 Ping 反而很低(<=20ms)，则不把单点微突发归因为当前延迟诱因
            if sub_attr == "MICROBURST" and prc.get("mb_anti_correlated"):
                d3_f.append("r%s 空口整体平稳（虽出现单点 100ms 微突发峰值 %s%%，但分轮时间对齐显示高微突发轮次 Ping 均值仅 %.1fms，低于低微突发轮 %.1fms，反证微突发非本次延迟诱因）。"
                            % (rd, pr.get("microburst_max"), prc.get("mb_high_rtt_avg") or 0.0, prc.get("mb_low_rtt_avg") or 0.0))
            else:
                # 偶发 100ms 微突发（均值 Busy < 20%）标 WARN 而非持续拥塞 ISSUE，避免无打点佐证时压过上游硬黑洞
                if sub_attr == "MICROBURST" and (pr.get("channel_busy_avg_pct") or 0.0) < 20.0:
                    d3_s = "ISSUE" if d3_s == "ISSUE" else "WARN"
                else:
                    d3_s = "ISSUE"
                d3_f.append("空口归因=%s (%s)：%s" % (attr, sub_attr, attr_note))
            if sub_attr == "NON_WIFI_L1":
                add_rec("P0", "AIRTIME", "排查非 Wi-Fi L1 物理频谱干扰源",
                        "当前信道底噪抬升或伴随大量 PHY 错误帧：现场排查微波炉/无线投屏器/蓝牙基站/故障电源，或在 AirMatch 中将该干扰频点临时排除并切换至干净信道。")
            elif sub_attr == "OBSS_PRI_SEC_ACI":
                if pr.get("non_standard_24g_chan"):
                    add_rec("P0", "AIRTIME", "纠正 2.4GHz 非标准重叠信道至 1 / 6 / 11",
                            "2.4GHz 使用非 1/6/11 信道会引发毁灭性邻频碰撞(ACI)，请立即在 AirMatch/ARM 限定 2.4GHz 仅允许信道 1、6、11。")
                else:
                    add_rec("P0", "AIRTIME", "收敛 5GHz 80MHz 频宽以消除主副信道错位碰撞",
                            "密集环境下 80MHz 频宽极易与邻居 AP 发生 Primary-on-Secondary 隐藏节点碰撞：建议在 AirMatch Profile 将高密区 5GHz 最大频宽从 80MHz 收敛至 40MHz 或 20MHz。")
            elif sub_attr == "SSID_BLOAT":
                add_rec("P1", "AIRTIME", "精简同射频 VAP(SSID) 数量以削减信标空口税",
                        "单 Radio 挂载过多 SSID 会消耗 20%–40% 低速管理帧空口时间：建议合并 SSID（通过 802.1X 动态下发 Role/VLAN）使单射频 VAP <= 3 个，并禁用 1/2/5.5/6 Mbps 低速速率。")
            elif sub_attr == "COCHANNEL_CCI":
                if (pr.get("band") or "").startswith("2.4"):
                    add_rec("P1", "AIRTIME", "治理 2.4GHz 同频拥塞与引导终端至 5GHz",
                            "2.4GHz 仅有 1/6/11 三个非重叠信道，强同频邻居过多时请确保仅用 1/6/11 且禁 40MHz、下调 2.4G EIRP（比 5G 低 6 dB），并开启 Band Steering/引导双频终端优先接入 5GHz。")
                else:
                    add_rec("P1", "AIRTIME", "优化 5GHz 同频复用距离与 AirMatch 信道重分配",
                            "5GHz 强信号同频邻居过多：启用 DFS 可用信道池扩充 5GHz 频谱容量、高密区将 80MHz 收敛至 40MHz，并下调 AP 最大 EIRP 缩小同频干扰半径。")
            elif attr == "INTERNAL_CONTENTION":
                add_rec("P1", "AIRTIME", "限制同 AP 大流量下载终端或启用 AirTime Fairness",
                        "同射频内存在高吞吐霸占空口终端：建议在 ARM Profile 检查 Airtime Fairness (`client-aware`) 或对大流量下载应用施加 Role QoS 带宽合约。")
        else:
            d3_f.append("r%s 空口正常：%s" % (rd, attr_note))

        # 独立检查 2.4G 非标信道 & 多 VAP 膨胀预警（即便当前瞬间空口负载尚低也给出专家风险提示）
        if pr.get("non_standard_24g_chan") and d3_s == "OK":
            d3_s = "WARN"
            d3_f.append("射频规范风险：2.4GHz 运行在非正交信道 ch%s（非 1/6/11 标准信道），高负载下极易产生邻频 ACI 碰撞。" % pr.get("chan"))
            add_rec("P1", "AIRTIME", "将 2.4GHz 信道规范至 1 / 6 / 11", "检查 ARM/AirMatch 信道列表或第三方邻居干扰迫使跳频。")
        if (pr.get("vaps_count") or 0) >= 6:
            busy_v = rv.get("channel_busy_1s_avg")
            if busy_v is None:
                busy_v = pr.get("channel_busy_avg_pct")
            if (busy_v is not None and busy_v >= 25.0) or (pr.get("bcn_pct_avg") is not None and pr["bcn_pct_avg"] >= 15.0):
                if d3_s == "OK":
                    d3_s = "WARN"
                d3_f.append("SSID 密度偏高：r%s 当前挂载 %d 个 BSSID(VAP)，且信道繁忙度 %.1f%%，信标与 Probe 管理帧开销需优化（建议精简至 <=4 个）。"
                            % (rd, pr["vaps_count"], busy_v or 0.0))
            elif busy_v is not None:
                d3_f.append("基线信息：r%s 当前挂载 %d 个 BSSID(VAP)，当前信道繁忙度仅 %.1f%%，暂未形成明显管理帧空口拥塞。"
                            % (rd, pr["vaps_count"], busy_v))
            else:
                d3_f.append("基线信息：r%s 当前挂载 %d 个 BSSID(VAP)（管理帧空口占用率数据不可用）。"
                            % (rd, pr["vaps_count"]))

        if (rv.get("channel_changes") or 0) > 0:
            d3_s = "ISSUE"
            dfs_active_switch = True
            d3_f.append("窗口内发生 %d 次信道切换（DFS 雷达避让或 ARM 调频会直接引发数秒业务断流）。" % rv["channel_changes"])
            add_rec("P0", "AIRTIME", "核查采样期间实时信道切换原因 (DFS / ARM)",
                    "查看 show ap arm history 与 radar-logs；若某 DFS 信道频繁误触发雷达跳频，建议在密集实时游戏/语音区优先使用非 DFS 信道(UNII-1/UNII-3)。")
        real_rad_cnt = _real_radar_count(rad)
        if real_rad_cnt > 0 and not (ctx.get("band") or "").startswith("2.4"):
            if (rv.get("channel_changes") or 0) > 0:
                d3_f.append("AP 雷达日志检出 %d 条 DFS 事件，且窗口内同步发生信道切换！" % real_rad_cnt)
            else:
                d3_s = "ISSUE" if d3_s == "ISSUE" else "WARN"
                d3_f.append("AP 雷达日志存在 %d 条历史 DFS 记录（本次采样窗口未发生信道切换，作历史跳频参考）。" % real_rad_cnt)
        # 过滤真实 ARM 信道变更（排除 Old=0 开机初始化与纯功率调整），并按近 15 分钟时间窗筛选
        raw_arm_evs = arm_h.get("channel_events") or []
        real_arm_evs = []
        recent_arm_evs = []
        ac_clk = meta.get("ac_clock") or {}
        ref_ts_arm = ac_clk.get("ac_epoch") or time.time()
        ref_yr_arm = int((meta.get("started") or time.strftime("%Y"))[:4])
        for ev in raw_arm_evs:
            if not isinstance(ev, dict):
                continue
            och = str(ev.get("Old Channel") or ev.get("Old Ch") or "").strip()
            nch = str(ev.get("New Channel") or ev.get("New Ch") or "").strip()
            if och and nch and (och == "0" or och == nch):
                continue
            real_arm_evs.append(ev)
            t_str = str(ev.get("Time of Change") or ev.get("Time") or "").strip()
            ep = _trail_ts(t_str, ref_yr_arm, ref_ts_arm,
                           clock_offset_s=ac_clk.get("clock_offset_s") or 0.0,
                           ac_wall_offset_s=ac_clk.get("ac_wall_offset_s") if ac_clk.get("parsed") else None) if t_str else None
            # 严禁将无法解析时间(ep is None)的历史事件误归为“近 15 分钟内”！
            if ep is not None and (ref_ts_arm - 900) <= ep <= (ref_ts_arm + 60):
                recent_arm_evs.append(ev)
        if recent_arm_evs:
            reasons_txt = ", ".join(sorted({str(e.get("Reason") or "?") for e in recent_arm_evs}))
            d3_f.append("控制器本地 ARM 历史在近 15 分钟内记录到 %d 条真实信道切换（原因：%s）。" % (len(recent_arm_evs), reasons_txt))
        elif real_arm_evs:
            # 历史信道切换早于 15 分钟前，仅作背景备注不触发异常
            pass

        # 无受害终端的 AP 级体检时，显式说明另一射频的健康状态，避免 2.4G 脏信道掩盖 5G 正常
        if not has_victim:
            other_notes = []
            for ork, opr in sorted((o.get("per_radio") or {}).items()):
                if str(ork) == str(rd):
                    continue
                oband = opr.get("band") or ("r%s" % ork)
                ochan = opr.get("chan") or "?"
                ocb = opr.get("channel_busy_avg_pct")
                if ocb is not None:
                    ost = "正常" if ocb < 20.0 else "偏忙"
                    other_notes.append("%s(r%s ch%s 均值 %.1f%% %s)" % (oband, ork, ochan, ocb, ost))
            if other_notes:
                d3_f.append("同 AP 其它射频对照：%s。" % "；".join(other_notes))
        if arm_rf.get("available"):
            pchan_s = str((pr.get("chan") or "")).rstrip("EeSs+-")
            ch_hit = next((x for x in (arm_rf.get("channel_summary") or [])
                           if str(x.get("channel") or "").strip() == pchan_s), None)
            if ch_hit:
                d3_f.append("ARM 射频评估 (ch%s)：干扰指数=%s，覆盖指数=%s，扫描底噪=-%sdBm，信道质量(util/Qual)=%s。"
                            % (pchan_s, ch_hit.get("intf_idx(Total)"), ch_hit.get("cov-idx(Total)"),
                               str(ch_hit.get("noise") or "").lstrip("-"), ch_hit.get("util(Qual)")))
        if (rv.get("rts_fail_pct") or 0) >= 25.0:
            d3_s = "ISSUE" if d3_s == "ISSUE" else "WARN"
            d3_f.append("窗口内 RTS 握手失败率达 %.1f%%（失败 %s 次），提示存在典型的隐藏节点碰撞 (Hidden Node)！"
                        % (rv["rts_fail_pct"], rv.get("rts_failed_delta")))
        if (rv.get("anul_rejects_delta") or 0) > 0:
            d3_s = "ISSUE" if d3_s == "ISSUE" else "WARN"
            d3_f.append("窗口内射频 ANUL 驱动层拒绝接入 %d 次（Max-STA/Auth-Throttle/DoS 限制）。" % rv["anul_rejects_delta"])
        if (rv.get("radio_resets") or 0) > 0:
            d3_s = "ISSUE"
            d3_f.append("窗口内发生 %d 次 Radio Reset 射频芯片复位！" % rv["radio_resets"])
            add_rec("P0", "AIRTIME", "排查 AP Radio Reset 射频复位",
                    "核查 AP PoE 供电功率等级(802.3af 降级会导致高负载射频复位)及 AOS 固件已知驱动问题。")
        if pr.get("missing_station_stats_clients"):
            d3_m.append("%d 台活跃终端 client-stats 为 0 字节，已由硬件级 radio-stats airtime 保底。" % len(pr["missing_station_stats_clients"]))
        cc_key = "cochannel_24g" if (pr.get("band") or "").startswith("2.4") else "cochannel_5g"
        cc_r = ((o.get(cc_key) or {}).get("radios") or {}).get(str(rd))
        if cc_r and cc_r.get("n_strong_fresh", 0) > 0:
            ps_txt = ("，其中 %d 个存在主副信道重叠碰撞风险" % cc_r["n_pri_sec_collisions"]) if cc_r.get("n_pri_sec_collisions") else ""
            d3_f.append("扫描到 %d 个强信号新鲜重叠邻居 AP（RSSI >= -70 dBm%s）。" % (cc_r["n_strong_fresh"], ps_txt))
            if attr == "EXTERNAL_CONGESTION" and not arm_h.get("available"):
                missing_deep.append("airmatch")
    else:
        d3_s = "UNKNOWN"
        d3_m.append("缺少所在 radio 空口数据。")

    # =========================================================================
    # 4. AP 硬件与隧道维 (AP_TUNNEL)
    # =========================================================================
    d4_f, d4_m, d4_s = [], [], "OK"
    gre_d = _gre_window_delta(gs, gs_end)
    syss = gs.get("system") or {}
    if gre_d.get("available"):
        if gre_d["mode"] == "window_delta":
            vmac_l = ((tv or {}).get("mac") or meta.get("victim_mac") or "").strip().lower()
            rel_deltas = {}
            for dk, dv in (gre_d["deltas"] or {}).items():
                d_int = dv if isinstance(dv, int) else 0
                is_victim_key = bool(vmac_l and vmac_l in str(dk).lower())
                is_frag_key = "frag" in str(dk).lower()
                # 真实 GRE 丢包/错包任何增量均保留；仅对 AP 级偶发 IP 分片 (+1/+2) 在指定受害者时过滤噪音（需受害者相关或 >= 10）
                if (not is_frag_key) or is_victim_key or (not vmac_l) or d_int >= 10:
                    rel_deltas[dk] = dv
            if rel_deltas:
                d4_s = "WARN"
                d4_f.append("窗口内 AP GRE 隧道丢包/分片计数新增：%s。"
                            % ", ".join("%s=+%s" % (k, v) for k, v in list(rel_deltas.items())[:5]))
                if any("frag" in k.lower() for k in rel_deltas):
                    add_rec("P2", "AP_TUNNEL", "消除 AP<->AC GRE 隧道 IP 分片开销",
                            "Tunnel 模式 GRE 封装增加额外字节引发外层 IP 分片：建议核查 AP sap-mtu / TCP MSS Clamping 或沿途交换机 MTU。")
                else:
                    add_rec("P1", "AP_TUNNEL", "排查 AP 至 AAC 有线承载网 GRE 丢包/心跳抖动",
                            "检查接入交换机 PoE 端口 CRC 错包、上联拥塞及 AP<->AAC 之间 QoS 队列优先级。")
            else:
                d4_f.append("采样窗口内目标终端相关的 AP GRE 隧道无新增丢包或分片。")
        else:
            if gre_d["historical"]:
                d4_f.append("AP GRE 隧道历史累计存在非零计数（仅单次快照参考，未证实窗口内新增）：%s。"
                            % ", ".join("%s=%s" % (k, v) for k, v in list(gre_d["historical"].items())[:4]))
            else:
                d4_f.append("AP GRE 隧道统计无丢包/错包。")
    else:
        d4_m.append("未获取到 gre-tun-stats")
    if syss.get("available"):
        mem_p = syss.get("mem_used_pct")
        load_1 = syss.get("load_1m")
        if mem_p is None or load_1 is None:
            stxt = "\n".join(syss.get("summary_lines") or [])
            mm = re.search(r"Mem:\s*(\d+)K\s+used,\s*(\d+)K\s+free", stxt, re.I)
            if mm and mem_p is None:
                u_k, f_k = int(mm.group(1)), int(mm.group(2))
                mem_p = round(u_k / (u_k + f_k) * 100.0, 1) if (u_k + f_k) else None
            lm = re.search(r"Load average:\s*([\d.]+)", stxt, re.I)
            if lm and load_1 is None:
                try:
                    load_1 = float(lm.group(1))
                except ValueError:
                    pass
        if syss.get("low_eth_speed"):
            d4_s = "ISSUE"
            eth_desc = ""
            if syss.get("eth_speed_mbps") is not None:
                eth_desc = "（%s: %sMbps/%s）" % (
                    syss.get("eth_iface") or "eth", syss.get("eth_speed_mbps"), syss.get("eth_duplex") or "?")
            d4_f.insert(0, "强证据有线口降速：AP 以太网口协商为 10/100Mbps 或半双工%s！" % eth_desc)
            add_rec("P0", "AP_TUNNEL", "修复 AP 有线网口物理链路降速 (10/100M 或半双工)",
                    "检查超五类/六类网线8芯连通性、配线架模块及接入交换机端口速率/双工强制配置。")
        else:
            if (syss.get("cpu_peak_pct") is not None and syss["cpu_peak_pct"] >= 85.0) or (
                    syss.get("cpu_util_pct") is not None and syss["cpu_util_pct"] >= 80.0) or (
                    load_1 is not None and load_1 >= 4.0):
                d4_s = "WARN" if d4_s == "OK" else d4_s
                d4_f.append("AP CPU 负载偏高（当前 %s%%，近1小时峰值 %s%%，Load 1m=%s，内存占用 %s%%）。"
                            % (syss.get("cpu_util_pct") if syss.get("cpu_util_pct") is not None else "?",
                               syss.get("cpu_peak_pct") if syss.get("cpu_peak_pct") is not None else "?",
                               ("%.2f" % load_1) if load_1 is not None else "?",
                               mem_p if mem_p is not None else "?"))
            else:
                parts = []
                if syss.get("eth_speed_mbps") is not None:
                    parts.append("网口 %sMbps/%s" % (syss["eth_speed_mbps"], syss.get("eth_duplex") or "Full"))
                if mem_p is not None:
                    parts.append("内存 %s%%" % mem_p)
                if load_1 is not None:
                    parts.append("Load %s" % load_1)
                extra = ("（%s）" % "，".join(parts)) if parts else ""
                d4_f.append("AP 系统状态与有线口协商正常%s。" % extra)
        if syss.get("poe_restricted"):
            d4_s = "WARN" if d4_s == "OK" else d4_s
            d4_f.append("潜伏风险：AP PoE 供电处于受限模式（%s，%s），高负载下存在射频降链/降 EIRP 风险（非已证实的当前卡顿主因，建议核查交换机 PoE+ 与 LLDP）。"
                        % (syss.get("poe_supply") or "POE-AF", syss.get("lldp_power") or "LLDP 0W"))
            add_rec("P2", "AP_TUNNEL", "升级接入交换机 PoE 供电至 802.3at/bt 并开启 LLDP-MED（潜伏风险预防）",
                    "核查接入交换机端口是否支持 PoE+(802.3at) 且已开启 LLDP，避免 AP 高负载时进入 802.3af 降功率/降链模式。")
        if syss.get("gre_mtu_frag_risk") and not is_bridge:
            d4_s = "WARN" if d4_s == "OK" else d4_s
            d4_f.append("潜伏风险：AP MTU Discovery 检出 1500B 探测通但 1578/1598B 全丢；若未配 sap-mtu/MSS Clamping，Tunnel 模式下全尺寸包存在 GRE 外层分片风险（非已证实的当前卡顿主因）。")
            add_rec("P2", "AP_TUNNEL", "优化 AP<->AC GRE 隧道 MTU（潜伏风险预防）",
                    "在承载网沿途交换机开启巨型帧（MTU >= 1600）或在 AP System Profile 核查 sap-mtu 1400 / TCP MSS Clamping。")
    else:
        d4_m.append("未获取到 AP system-status")
    if not d4_f and not apc.get("available"):
        d4_s = "UNKNOWN"

    # =========================================================================
    # 5. Cluster 与策略防火墙维 (POLICY_UPSTREAM)
    # =========================================================================
    d5_f, d5_m, d5_s = [], [], "OK"
    biz_d_cnt = dp.get("business_deny_count", 0)
    pers_biz_d = dp.get("persisted_business_deny", 0)
    noise_d_cnt = dp.get("noise_deny_count", 0)
    inb_d_cnt = dp.get("inbound_deny_count", 0)

    if dp.get("available"):
        if biz_d_cnt > 0 and not af_dec.get("captive_portal_walled_garden"):
            if pers_biz_d > 0 or biz_d_cnt >= 3:
                d5_s = "ISSUE"
                d5_f.append("强证据 AC 防火墙拦截业务流：datapath session 检出 %d 条真实出向业务 D(Deny) 会话（首末持续命中 %d 条，已剥离 %d 条广播噪音与 %d 条入向保护拦截），请核查 Role(%s) ACL！"
                            % (biz_d_cnt, pers_biz_d, noise_d_cnt, inb_d_cnt, ctx.get("role") or "?"))
                add_rec("P0", "POLICY_UPSTREAM", "放行 Role 防火墙被误拦的业务端口",
                        "执行 show rights %s 核查拦截该目的 IP/端口的 ACL 规则；若检出 DY 标志，排查跨三层漫游后有状态防火墙会话未同步。" % (ctx.get("role") or "<Role>"))
            else:
                d5_s = "WARN"
                d5_f.append("疑似 AC 防火墙拦截：单次快照检出 %d 条非噪音出向 D(Deny) 会话，需复核目标端口是否与业务相关。" % biz_d_cnt)
        elif (noise_d_cnt + inb_d_cnt) > 0 and biz_d_cnt == 0:
            d5_f.append("已自动清洗 %d 条广播/NetBIOS/mDNS 背景噪音 D 与 %d 条外部入向保护拦截，未见终端真实业务被 ACL 阻断。"
                        % (noise_d_cnt, inb_d_cnt))
        bw_self_f = int(dp.get("bw_policed_self_filtered") or 0)
        real_bw_cfg = bool((meta.get("role_rights") or {}).get("has_bw_contract"))
        if (dp.get("bw_policed_count") or 0) > 0:
            if real_bw_cfg:
                d5_s = "WARN" if d5_s == "OK" else d5_s
                d5_f.append("Datapath 会话表检出 %d 条命中 B/Cntr 限速标记的活动流，且 Role 配置存在 Bandwidth Contract，建议核查限速阈值。" % dp["bw_policed_count"])
            else:
                d5_f.append("观察项：Datapath 会话表检出 %d 条非零 Cntr/B 标记活动流（当前 Role 未检出 Bandwidth Contract 配置），暂不判定为限速故障。" % dp["bw_policed_count"])
        elif bw_self_f > 0:
            d5_f.append("已自动剔除 %d 条采集器自身访问控制器管理面(4343/443/22)的会话标记，未见终端业务流命中限速合约。" % bw_self_f)

    if clu.get("failed_vlans"):
        d5_s = "ISSUE"
        d5_f.append("强证据 Cluster VLAN 探针失败（%d 条），跨节点 UAC<->AAC 转发可能黑洞丢包！" % len(clu["failed_vlans"]))
        add_rec("P0", "POLICY_UPSTREAM", "修复 Cluster 控制器间缺失的用户业务 VLAN Trunk",
                "所有 Cluster 成员控制器上联口必须对等放行用户业务 VLAN，否则终端锚定至缺失该 VLAN 的 UAC 时将完全断网。")
    elif clu.get("l3_only_nodes"):
        d5_s = "WARN" if d5_s == "OK" else d5_s
        d5_f.append("Cluster 存在 L3-connected 节点（非 L2-connected），热备切换与跨节点二层漫游受限。")

    # AOS8 Cluster 控制器间数据面心跳、隧道丢包、PTK 缺失与 S-UAC 热备同步审计
    if clu_aud.get("dp_ptk_missing"):
        d5_s = "ISSUE"
        d5_f.append("强证据加密密钥未下发：UAC datapath user 表存在 K(PTK not set) 标志，终端单播数据将被硬件丢弃！")
        add_rec("P0", "POLICY_UPSTREAM", "排查 Cluster GSM / STM PTK 密钥同步失败",
                "控制器数据面未装载终端 PTK 密钥（K 标志），常见于跨节点漫游 GSM 同步延迟或 11r 密钥协商异常，建议让终端重连并核查集群心跳。")
    # 仅保留与目标 AP / UAC / S-UAC 相关的隧道，绝不拿 4000+ AP 集群里无关 AP 的 106 天累计心跳丢包报强证据！
    ap_ip_target = ((meta.get("ap_info") or {}).get("ip") or "").strip()
    rel_ips = {x for x in (ap_ip_target, clu_aud.get("uac_host"), clu_aud.get("standby_uac"), clu_aud.get("aac_host")) if x}
    rel_tunnels = [
        t for t in (clu_aud.get("tunnel_issues") or [])
        if (not rel_ips) or (t.get("dst") in rel_ips) or (t.get("src") in rel_ips) or t.get("down")
    ]
    if rel_tunnels:
        down_t = next((t for t in rel_tunnels if t.get("down")), None)
        if down_t:
            d5_s = "ISSUE"
            d5_f.append("强证据控制器数据面隧道中断：隧道 #%s (%s->%s) 命中 O(Down) 标志（Missed=%s）！"
                        % (down_t.get("id"), down_t.get("src"), down_t.get("dst"), down_t.get("missed")))
            add_rec("P0", "POLICY_UPSTREAM", "修复控制器间 / AP 数据面 GRE/VXLAN 隧道中断",
                    "检查控制器之间及至 AP 网段的 IP 连通性、UDP 4500/GRE 协议放行与沿途交换机巨型帧 MTU。")
        else:
            # 累计心跳丢失必须结合分母算丢失率：106 天累计 0.02% 属大网常态基线，仅 >= 1.0% 才报 WARN
            high_loss_t = [
                t for t in rel_tunnels
                if (t.get("missed") or 0) > 0 and (
                    (t.get("heartbeats") or 0) == 0
                    or ((t.get("missed") or 0) / float(max(1, t.get("heartbeats") or 1)) >= 0.01)
                )
            ]
            if high_loss_t:
                t0_iss = high_loss_t[0]
                d5_s = "WARN" if d5_s == "OK" else d5_s
                d5_f.append("控制器 datapath tunnel heartbeat 检出较高历史心跳丢失率（隧道 %s->%s Missed=%s/%s）。"
                            % (t0_iss.get("src"), t0_iss.get("dst"), t0_iss.get("missed"), t0_iss.get("heartbeats") or "?"))
    if clu_aud.get("heartbeat_issues"):
        # 注意：show datapath cluster heartbeat counters 的 MIS 是自开机累计值，必须除以 req_sent 判丢失率，绝不把 0.02% 百日基线判成“正在丢包”！
        high_hb = []
        dead_hb = []
        for hb in clu_aud["heartbeat_issues"]:
            if (hb.get("peer_dead_count") or 0) > 0:
                dead_hb.append(hb)
            req_c = hb.get("req_sent") or 0
            mis_c = hb.get("current_misses") or 0
            if mis_c > 0 and (req_c == 0 or (mis_c / float(req_c) >= 0.01)):
                high_hb.append(hb)
        if high_hb:
            hb0 = high_hb[0]
            d5_s = "ISSUE"
            d5_f.append("强证据 Cluster 控制器间数据面心跳丢包率异常：对端 %s 累计 MIS=%s/%s (HMPD=%s)！"
                        % (hb0.get("peer_ip"), hb0.get("current_misses"), hb0.get("req_sent") or "?", hb0.get("peer_dead_count")))
            add_rec("P0", "POLICY_UPSTREAM", "排查 Cluster 节点间 Datapath 心跳丢包与 FP CPU 水位",
                    "执行 show datapath cluster details 与 show cpu，排查集群节点间承载网拥塞或 QoS 限速。")
        elif dead_hb:
            hb0 = dead_hb[0]
            d5_s = "WARN" if d5_s == "OK" else d5_s
            d5_f.append("Cluster 数据面历史曾发生节点心跳超时断连（对端 %s HMPD=%s 次）。"
                        % (hb0.get("peer_ip"), hb0.get("peer_dead_count")))
    if clu_aud.get("bucket") is not None:
        su_txt = ""
        if clu_aud.get("s_uac_checked"):
            if clu_aud.get("s_uac_synced"):
                su_txt = "，S-UAC 热备表项已同步(User/PTK=%s)" % (clu_aud.get("s_uac_user_ptk") or "已就绪")
            else:
                d5_s = "WARN" if d5_s == "OK" else d5_s
                su_txt = "，注意：备机 S-UAC(%s) 未查到该终端热备表项(主节点故障时将发生重认证闪断)" % clu_aud.get("standby_uac")
        d5_f.append("Cluster 锚点映射正常：Bucket=%s | Active UAC=%s | Standby S-UAC=%s | Active AAC=%s%s。"
                    % (clu_aud.get("bucket"), clu_aud.get("uac_host"),
                       clu_aud.get("standby_uac") or "无(单节点)", clu_aud.get("aac_host"), su_txt))

    if _real_bw_contract(rr):
        d5_s = "WARN" if d5_s == "OK" else d5_s
        d5_f.append("终端角色 %s 配置有带宽限速合约 (%s)。" % (rr.get("role"), ", ".join((rr.get("bw_hints") or [])[:2])))
        add_rec("P2", "POLICY_UPSTREAM", "评估用户角色带宽限速合约阈值",
                "终端所属角色存在 bandwidth-contract 限速，大吞吐突发时可能产生排队丢包。")

    if not d5_f:
        if is_bridge:
            d5_f.append("Bridge 本地转发模式：数据流不经控制器防火墙封装（Cluster 状态正常）。")
        elif dp.get("available") or rr.get("available"):
            d5_f.append("无业务流 ACL D 拦截、无角色限速、Cluster 状态正常。")
        elif clu.get("available"):
            if not has_victim:
                d5_s = "UNKNOWN"
                d5_m.append("仅核验集群状态正常；未指定目标终端，未核验单终端业务 ACL 拦截与 Role 限速。")
            else:
                d5_f.append("Cluster 状态正常（单终端 datapath session 与 Role 策略未采集，未核验 ACL/限速）。")
                d5_m.append("未采集到单终端 datapath session / Role 策略，ACL 拦截与限速未核验。")
        else:
            d5_s = "UNKNOWN"
            d5_m.append("未采集到 datapath session / Cluster / Role 策略。")

    # =========================================================================
    # 6. 上游网络定界维 (UPSTREAM)
    # =========================================================================
    d6_f, d6_m, d6_s = [], [], "OK"
    if is_bridge and not dp.get("total_sessions"):
        d6_s = "OK" if (pp.get("available") and (pp.get("ac") or {}).get("loss_pct", 0) == 0) else "UNKNOWN"
        if d6_s == "OK":
            d6_f.append("Bridge 本地转发模式数据不经 AC 会话表；有线至 AC 基线探测正常。")
        else:
            d6_m.append("Bridge 本地转发模式流量在接入交换机本地转发，AC 无会话表视野。")
    elif dp.get("available"):
        # 已按运维策略取消上游零回包黑洞自动判定，避免现网后台长连接/瞬态建连产生的噪音误报
        nosyn_c = dp.get("nosyn_count", 0)
        pers_y = dp.get("persisted_nosyn", 0)

        if nosyn_c > 0:
            # 排除 pkts==0 的反向占位表项；区分 LAN/WAN 方向并结合 session_delta 验证是否实际正常传输
            ns_samples = dp.get("nosyn_samples") or []
            active_ns = [x for x in ns_samples if (x.get("pkts") or 0) > 0]
            def _is_priv_v4(ip_s):
                s = str(ip_s or "").strip()
                return (s.startswith("10.") or s.startswith("192.168.")
                        or bool(re.match(r"^172\.(?:1[6-9]|2\d|3[01])\.", s)))
            c_ip_cur = dp.get("ip") or ""
            lan_in = sum(1 for x in active_ns if c_ip_cur and x.get("dst") == c_ip_cur and _is_priv_v4(x.get("src")))
            wan_out = sum(1 for x in active_ns if c_ip_cur and x.get("src") == c_ip_cur and not _is_priv_v4(x.get("dst")))
            wan_in = sum(1 for x in active_ns if c_ip_cur and x.get("dst") == c_ip_cur and not _is_priv_v4(x.get("src")))
            zone_parts = []
            if lan_in:
                zone_parts.append("LAN→终端 %d" % lan_in)
            if wan_out:
                zone_parts.append("终端→WAN %d" % wan_out)
            if wan_in:
                zone_parts.append("WAN→终端 %d" % wan_in)
            zone_txt = ("（样本方向: %s）" % " / ".join(zone_parts)) if zone_parts else ""
            sd_check = dp.get("session_delta") or {}
            delta_flow_keys = {
                (str(x.get("src") or ""), str(x.get("dst") or ""), str(x.get("sport") or ""), str(x.get("dport") or ""))
                for x in (sd_check.get("top_delta_flows") or [])
                if (x.get("delta_bytes") or 0) > 1024
            }
            flowing_ns = sum(
                1 for x in active_ns
                if (str(x.get("src") or ""), str(x.get("dst") or ""), str(x.get("sport") or ""), str(x.get("dport") or "")) in delta_flow_keys
            )
            # Y(No-SYN) 在无线漫游/休眠唤醒/内网探测/中途建流场景均会出现；无丢包/阻断佐证时仅作观察项，不将上游维度升级为 WARN/疑似异常！
            zero_y_cnt = int(dp.get("nosyn_zero_placeholder_count") or 0)
            zero_txt = ("，已剥离 %d 条 0 包 0 字节占位记录" % zero_y_cnt) if zero_y_cnt else ""
            extra_y = ("（其中 %d 条样本在采样窗内存在持续业务字节增长，属中途建流/漫游延续正常会话）" % flowing_ns) if flowing_ns else ""
            if pers_y > 0 or nosyn_c >= 3:
                d6_f.append("观察项：datapath session 检出 %d 条非零 Y(No-SYN) TCP 会话（去重五元组，持续命中 %d 条%s）%s%s；无丢包/阻断佐证，仅凭 Y 标志不能定论路径不对称。"
                            % (nosyn_c, pers_y, zero_txt, zone_txt, extra_y))
            else:
                d6_f.append("观察项：单次快照检出 %d 条非零 Y(No-SYN) TCP 会话%s%s%s，暂不作为上游异常定论。"
                            % (nosyn_c, zero_txt, zone_txt, extra_y))
        elif dp.get("total_sessions", 0) > 0:
            d6_f.append("已核验 %d 次 datapath 快照（峰值 %d 条会话），未见持续 Y(No-SYN) 异常（已取消零回包黑洞判定以消除噪音）。"
                        % (dp.get("snapshots", 1), dp["total_sessions"]))
        else:
            d6_s = "UNKNOWN"
            d6_m.append("未捕获到活跃 datapath 会话（采样瞬间无活跃业务流），无法作会话级上游定界。")
        sd = dp.get("session_delta") or {}
        if sd.get("available"):
            dl_mb = (sd.get("delta_dl_bytes") or 0) / (1024.0 * 1024.0)
            ul_mb = (sd.get("delta_ul_bytes") or 0) / (1024.0 * 1024.0)
            top_f = (sd.get("top_delta_flows") or [None])[0]
            top_desc = ""
            if top_f:
                t_mb = (top_f.get("delta_bytes") or 0) / (1024.0 * 1024.0)
                top_desc = "；Top流 %s:%s->%s:%s (%s %.2fMB / %.2fMbps)" % (
                    top_f.get("src"), top_f.get("sport"), top_f.get("dst"), top_f.get("dport"),
                    "下行" if top_f.get("dir") == "dl" else ("上行" if top_f.get("dir") == "ul" else "其他"),
                    t_mb, top_f.get("rate_mbps") or 0.0)
            if sd.get("heavy_download") or sd.get("heavy_upload"):
                if d6_s == "OK":
                    d6_s = "WARN"
                tag = "大流量下载" if sd.get("heavy_download") else "大流量上传"
                if sd.get("heavy_download") and sd.get("heavy_upload"):
                    tag = "双向大流量"
                d6_f.append("会话增量检出%s（窗口 %.1fs）：下行 %.2fMB (%.2fMbps) / 上行 %.2fMB (%.2fMbps)，活跃增量流 %d 条（新增 %d 条）%s，可能占用同射频空口并影响其他终端。"
                            % (tag, sd.get("window_s") or 0.0, dl_mb, sd.get("delta_dl_mbps") or 0.0,
                               ul_mb, sd.get("delta_ul_mbps") or 0.0,
                               sd.get("active_delta_flows") or 0, sd.get("new_flows") or 0, top_desc))
            elif (sd.get("active_delta_flows") or 0) > 0:
                d6_f.append("会话增量（窗口 %.1fs）：下行 %.2fMB (%.2fMbps) / 上行 %.2fMB (%.2fMbps)，活跃增量流 %d 条（新增 %d 条）%s。"
                            % (sd.get("window_s") or 0.0, dl_mb, sd.get("delta_dl_mbps") or 0.0,
                               ul_mb, sd.get("delta_ul_mbps") or 0.0,
                               sd.get("active_delta_flows") or 0, sd.get("new_flows") or 0, top_desc))
    else:
        d6_s = "UNKNOWN"
        d6_m.append("未获取到终端 datapath session（无有效 IPv4 或命令受限）。")

    gd = o.get("global_datapath_top") or {}
    if gd.get("available") and gd.get("top_clients"):
        top_c = gd["top_clients"][0]
        top_mb = (top_c.get("total_bytes") or 0) / (1024.0 * 1024.0)
        tag_list = []
        if top_c.get("is_target"):
            tag_list.append("目标终端")
        elif top_c.get("same_ap"):
            tag_list.append("同AP终端")
        label = "%s%s" % (top_c.get("ip"), (" (%s)" % (top_c.get("hostname") or top_c.get("mac"))) if (top_c.get("hostname") or top_c.get("mac")) else "")
        d6_f.append("全局 datapath 会话高流量扫描（%d 次采样 / %.1fs，发现 %d 个活跃客户端）：Top1 %s%s 合计 %.2fMB (均 %.2fMbps / 峰 %.2fMbps，占比 %s%%)。"
                    % (gd.get("snapshots", 0), gd.get("window_s", 0.0), gd.get("total_clients_seen", 0),
                       label, ("[" + ",".join(tag_list) + "]") if tag_list else "",
                       top_mb, top_c.get("avg_total_mbps", 0.0), top_c.get("peak_total_mbps", 0.0), top_c.get("share_pct", 0.0)))

    if pp.get("available") and not pp.get("disabled") and pp.get("ac"):
        acs = pp["ac"]
        # 仅当 AC 侧确实收到 >=3 个回包时才评估有线基线（100% 超时 = 禁 ICMP，绝不当作有线承载网丢包或输出 P95=Nonems！）
        if (acs.get("recv") or 0) >= 3:
            if (acs.get("loss_pct") or 0) >= 2.0 or (acs.get("p95_ms") or 0) >= 50.0:
                d6_s = "ISSUE" if (acs.get("loss_pct") or 0) >= 5.0 else ("ISSUE" if d6_s == "ISSUE" else "WARN")
                p95_txt = ("%.1fms" % acs["p95_ms"]) if acs.get("p95_ms") is not None else "n/a"
                d6_f.append("有线管理路径至 AC(%s) 存在延迟/丢包：P95=%s、丢包=%s%%，提示有线承载网波动。"
                            % (pp.get("ac_host"), p95_txt, acs.get("loss_pct")))
                add_rec("P0", "UPSTREAM", "排查有线核心/汇聚交换机至 AC 链路丢包与抖动",
                        "有线基线 Ping AC 本身已出现丢包或高延迟，需优先排查有线承载网。")

    # =========================================================================
    # 7. 卡顿打点时间轴闭环反馈 (Lag Spike Closed-Loop Feedback)
    # =========================================================================
    if le:
        hit_evs = [x for x in le if x.get("wifi_correlated")]
        if hit_evs:
            summary_ev = "玩家打点的 %d/%d 次卡顿瞬间精准命中无线瞬态异常（%s @ %s）！" % (
                len(hit_evs), len(le), hit_evs[0].get("correlation_verdict"), hit_evs[0].get("iso"))
            if "空口微突发" in (hit_evs[0].get("correlation_verdict") or "") or "信道繁忙" in (hit_evs[0].get("correlation_verdict") or ""):
                d3_s = "ISSUE"
                d3_f.insert(0, summary_ev)
            else:
                d2_s = "ISSUE"
                d2_f.insert(0, summary_ev)
        elif d1_s == "OK" and d2_s == "OK" and d3_s == "OK" and d4_s == "OK":
            d6_f.append("打点闭环实证：玩家现场标记的 %d 次卡顿瞬间，无线空口、100ms 微突发、重传与无线 RTT 均平稳无波动，排除无线空口诱因！"
                        % len(le))

    dims = {
        "access_auth": {"name": "1. 接入与认证", "status": d1_s, "badge": _status_badge(d1_s), "findings": d1_f, "missing": d1_m},
        "client_rf": {"name": "2. 终端射频与延迟", "status": d2_s, "badge": _status_badge(d2_s), "findings": d2_f, "missing": d2_m},
        "airtime_rf": {"name": "3. 空口与微突发", "status": d3_s, "badge": _status_badge(d3_s), "findings": d3_f, "missing": d3_m},
        "ap_tunnel": {"name": "4. AP 硬件与隧道", "status": d4_s, "badge": _status_badge(d4_s), "findings": d4_f, "missing": d4_m},
        "cluster_policy": {"name": "5. Cluster 与策略", "status": d5_s, "badge": _status_badge(d5_s), "findings": d5_f, "missing": d5_m},
        "upstream_net": {"name": "6. 上游网络定界", "status": d6_s, "badge": _status_badge(d6_s), "findings": d6_f, "missing": d6_m},
    }

    dim_to_layer = {
        "access_auth": "ACCESS",
        "client_rf": "CLIENT_RF",
        "airtime_rf": "AIRTIME",
        "ap_tunnel": "AP_TUNNEL",
        "cluster_policy": "POLICY_UPSTREAM",
        "upstream_net": "UPSTREAM",
    }

    # =========================================================================
    # 8. 因果链根因消歧排序 (Causal Root-Cause Precedence Graph)
    # =========================================================================
    causal_chain = None
    unknown_cnt = sum(1 for x in dims.values() if x["status"] == "UNKNOWN")

    # 因果规则 A: Captive Portal 围栏 -> 导致会话 D/R 阻断 (根因在 ACCESS 门户未登录，而非防火墙配错)
    if af_dec.get("captive_portal_walled_garden"):
        primary, headline, conf = "ACCESS", d1_f[0], "HIGH"
        causal_chain = "终端滞留 Captive Portal 初始门户角色 → 触发 AC 会话重定向/围栏拦截 → 表现为连上 Wi-Fi 但无法上网/游戏断连"
    # 因果规则 B: 5GHz DFS 雷达/实时信道切换 -> 引发瞬态断流、重传与 Deauth (根因在 AIRTIME 调频跳信道)
    elif dfs_active_switch and d3_s == "ISSUE":
        primary, headline, conf = "AIRTIME", d3_f[0], "HIGH"
        causal_chain = "射频在采样窗口内发生实时信道切换(DFS雷达避让/ARM调频) → 终端被迫重新扫描/重关联 → 引发数秒级完全断流"
    # 因果规则 C: 终端严重弱信号粘滞 (SNR<=15dB) -> 导致重传爆表并触发 AP Kickout/Deauth 踢下线 (根因在 CLIENT_RF 覆盖粘滞，而非认证故障！)
    elif sticky_rf_root and d2_s == "ISSUE" and d1_s == "ISSUE" and not (
            bl.get("blacklisted") or real_oos or af_dec.get("wpa_key_or_psk_fail") or af_dec.get("dot1x_radius_reject")):
        primary, headline, conf = "CLIENT_RF", "根因定位为终端弱信号边缘粘滞(Sticky Client)，继发重传丢包与 AP 主动踢出漫游", "HIGH"
        causal_chain = "终端深入弱覆盖边缘拒不漫游(SNR<=16dB) → 双向 MCS 跌底且硬件重传耗尽 → 触发 ClientMatch/AP 弱信号踢出(Deauth/Kickout)"
    elif d1_s == "ISSUE":
        primary, headline, conf = "ACCESS", d1_f[0], "HIGH"
    elif d4_s == "ISSUE":
        # AP 网口 10/100M 半双工物理降速优先于上层表现
        primary, headline, conf = "AP_TUNNEL", d4_f[0], "HIGH"
    elif d5_s == "ISSUE":
        primary, headline, conf = "POLICY_UPSTREAM", d5_f[0], "HIGH"
    elif d6_s == "ISSUE" and d3_s != "ISSUE" and d2_s != "ISSUE":
        primary, headline, conf = "UPSTREAM", d6_f[0], "HIGH"
    elif d3_s == "ISSUE":
        tv_attr = tv.get("attribution") if (tv and tv.get("attribution") not in (None, "", "INSUFFICIENT_DATA")) else None
        tv_sub = tv.get("sub_attribution") if tv_attr else None
        attr = tv_attr or (_classify_airtime_attribution(pr)[0] if pr else "CONGESTION")
        sub_a = tv_sub or (_classify_airtime_attribution(pr)[1] if pr else "")
        lmap = {
            ("EXTERNAL_CONGESTION", "NON_WIFI_L1"): "非 Wi-Fi L1 物理频谱干扰主导",
            ("EXTERNAL_CONGESTION", "OBSS_PRI_SEC_ACI"): "宽频主副信道错位/邻频碰撞(ACI)主导",
            ("EXTERNAL_CONGESTION", "COCHANNEL_CCI"): "外部同频 Wi-Fi 邻居争用(CCI)主导",
            ("EXTERNAL_CONGESTION", "SSID_BLOAT"): "多 SSID 信标/管理帧空口税膨胀",
            ("EXTERNAL_CONGESTION", "MICROBURST"): "100ms 瞬时外部微突发主导",
        }
        fallback_lmap = {
            "EXTERNAL_CONGESTION": "外部同频/微突发方向主导",
            "INTERNAL_CONTENTION": "同 AP 内部客户端争用方向主导",
            "MIXED_CONGESTION": "空口内外混合拥塞",
        }
        desc = lmap.get((attr, sub_a)) or fallback_lmap.get(attr)
        primary = "AIRTIME"
        band_tag = ""
        if pr and (pr.get("band") or pr.get("chan")):
            band_tag = "[%s r%s ch%s] " % (pr.get("band") or "", rd, pr.get("chan") or "?")
        headline = ("%s空口与频谱层异常（%s）" % (band_tag, desc)) if desc else d3_f[0]
        conf = "HIGH" if not d3_m else "MEDIUM"
        if d2_s == "ISSUE":
            v_rec = (tv or {}).get("record") or {}
            has_rf_retry = (
                (v_rec.get("retry_rate_pct") or 0.0) >= 10.0
                or (v_rec.get("rx_retry_rate_pct") or 0.0) >= 10.0
                or (v_rec.get("tx_dropped_after_retry") or 0) > 0
            )
            desc_txt = desc or "打点命中瞬态微突发/信道繁忙"
            if has_rf_retry:
                causal_chain = "信道空口拥塞/物理干扰(%s) → 挤占 CSMA/CA 发送窗口并引发碰撞 → 继发终端重传与无线 RTT 尖峰" % desc_txt
            else:
                causal_chain = "信道空口占用/瞬态竞争(%s) → 挤占 CSMA/CA 发送窗口 → 继发无线排队延迟与 RTT 尖峰（终端重传率正常）" % desc_txt
    elif d2_s == "ISSUE":
        tv_sig_cnt = len((tv or {}).get("self_signal_flags") or [])
        conf = "HIGH" if (tv_sig_cnt >= 2 and d6_s != "ISSUE" and unknown_cnt <= 1) else "MEDIUM"
        primary, headline = "CLIENT_RF", d2_f[0]
    elif d6_s == "ISSUE":
        conf = "HIGH" if (d2_s != "ISSUE" and d3_s != "ISSUE" and unknown_cnt <= 1) else "MEDIUM"
        primary, headline = "UPSTREAM", d6_f[0]
    elif any(x["status"] == "WARN" for x in dims.values()):
        wk, wv = next((k, v) for k, v in dims.items() if v["status"] == "WARN")
        primary = dim_to_layer.get(wk, "CLIENT_RF")
        _warn_f = next(
            (f for f in (wv.get("findings") or [])
             if not re.search(r"无新增丢包或分片|协商正常|统计无丢包|关联正常|锚点映射正常|基线信息", f)),
            (wv.get("findings") or ["见下方各维度详情"])[-1],
        )
        if "观察项" in str(_warn_f) or "候选" in str(_warn_f):
            # 仅有观察项/候选异常而无强证据 ISSUE 时，不强制选定主故障域，避免误导排障方向
            primary = "NO_CONFIRMED_ROOT_CAUSE"
            headline = "未发现明确根因（%s存在待验证观察项）：%s" % (wv["name"], _warn_f)
            conf = "LOW"
        else:
            headline = "%s疑似异常：%s" % (wv["name"], _warn_f)
            conf = "MEDIUM"
    elif unknown_cnt >= 4 or (d1_s == "UNKNOWN" and d3_s == "UNKNOWN"):
        primary, headline, conf = "INSUFFICIENT_DATA", "核心维度证据缺失（%d/6 维缺失），无法给出排除结论" % unknown_cnt, "LOW"
    elif unknown_cnt >= 2:
        primary = "CLEAN"
        headline = "已采集核心无线维未见异常，但另有 %d/6 维证据缺失，请结合上游/缺失维复核" % unknown_cnt
        conf = "MEDIUM"
    else:
        primary, headline, conf = "CLEAN", "无线 6 维在当前采样窗口均未见明显异常，请结合实际业务侧与广域网出口/应用服务器复核", "HIGH"

    # 统一置信度收敛：主维度判 ISSUE 时，若仍有 >=2 个维度缺失证据，降为 MEDIUM 并在 headline 明示
    if primary not in ("CLEAN", "INSUFFICIENT_DATA") and unknown_cnt >= 2 and conf == "HIGH":
        conf = "MEDIUM"
        if "维证据缺失" not in headline:
            headline = "%s（注意：另有 %d/6 维证据缺失未核验）" % (headline, unknown_cnt)

    recommendations.sort(key=lambda r: r["priority"])
    return {
        "primary_layer": primary,
        "headline": headline,
        "confidence": conf,
        "causal_chain": causal_chain,
        "recommendations": recommendations[:8],
        "layers": dims,
        "mm_manual_guide": _mm_manual_guide(sorted(set(missing_deep))),
    }


def find_recent_ap(offline_data, max_age_s=86400):
    now = time.time()
    ref_year = int(time.strftime("%Y"))
    best_ap, best_ts, fallback_ap = None, -1.0, None
    for _host, h in (offline_data.get("per_host") or {}).items():
        if h.get("error"):
            continue
        clk = h.get("clock") or {}
        off_s = clk.get("clock_offset_s") or 0.0
        wall_off = clk.get("ac_wall_offset_s") if clk.get("parsed") else None
        tr = (h.get("trail_info") or {}).get("tables") or {}
        for cti in tr.get("Client Trail Info") or []:
            if cti.get("AP-name") and not fallback_ap:
                fallback_ap = cti.get("AP-name")
        for r in tr.get("Mobility Trail") or []:
            ap = (r.get("AP-name") or "").strip()
            if not ap:
                continue
            ep = _trail_ts(r.get("Timestamp"), ref_year, now,
                           clock_offset_s=off_s, ac_wall_offset_s=wall_off)
            if ep is not None and ep > best_ts:
                best_ts, best_ap = ep, ap
    if best_ap and best_ts > 0:
        age = max(0.0, now - best_ts)
        return best_ap, round(age, 1), (age <= max_age_s)
    return fallback_ap, None, False


def _merge_offline_into_diagnosis(diag, off_diag):
    l1 = (diag.get("layers") or {}).get("access_auth")
    o1 = (off_diag.get("layers") or {}).get("access_auth")
    if not l1 or not o1:
        return
    rank = {"UNKNOWN": 0, "OK": 1, "WARN": 2, "ISSUE": 3}
    if rank.get(o1.get("status"), 0) > rank.get(l1.get("status"), 0):
        l1["status"] = o1["status"]
        l1["badge"] = _status_badge(o1["status"])
    for f in reversed(o1.get("findings") or []):
        if f not in l1["findings"]:
            l1["findings"].insert(0, f)
    for rec in off_diag.get("recommendations") or []:
        if not any(r["title"] == rec["title"] for r in diag.setdefault("recommendations", [])):
            diag["recommendations"].insert(0, rec)
    if o1.get("status") == "ISSUE" and not (diag.get("primary_layer") == "CLIENT_RF" and diag.get("causal_chain")):
        diag["primary_layer"] = "ACCESS"
        diag["headline"] = off_diag.get("headline") or diag["headline"]
        diag["confidence"] = "HIGH"


def analyze_offline(offline_data, locate_data=None):
    mac = offline_data.get("mac")
    per_host = offline_data.get("per_host") or {}
    all_deauths, all_roams, all_auths, all_ulogs, all_alerts, bl_hits = [], [], [], [], [], []
    oos_aaa, failed_vlans = [], []
    last_ap = None
    synth_blobs = []

    for host, h in per_host.items():
        if h.get("error"):
            continue
        tr = (h.get("trail_info") or {}).get("tables") or {}
        for cti in tr.get("Client Trail Info") or []:
            if cti.get("AP-name") and not last_ap:
                last_ap = cti.get("AP-name")
        for d in tr.get("Deauth Reason") or []:
            all_deauths.append({"host": host, "ts": d.get("Timestamp"), "reason": d.get("Reason")})
            if d.get("Reason"):
                synth_blobs.append(("trail-deauth", str(d.get("Reason"))))
        for al in tr.get("Alerts") or []:
            all_alerts.append({"host": host, "row": al})
            synth_blobs.append(("trail-alert", json.dumps(al, ensure_ascii=False)))
        for r in tr.get("Mobility Trail") or []:
            all_roams.append({"host": host, "ts": r.get("Timestamp"), "ap": r.get("AP-name"), "bssid": r.get("BSSID")})
        for a in (h.get("auth_tracebuf") or {}).get("rows") or []:
            all_auths.append({"host": host, "row": a})
            synth_blobs.append(("auth-tracebuf", json.dumps(a, ensure_ascii=False)))
        for l in (h.get("auth_tracebuf") or {}).get("lines") or []:
            synth_blobs.append(("auth-tracebuf", str(l)))
        for u in (h.get("user_log") or {}).get("rows") or []:
            all_ulogs.append({"host": host, "row": u})
            synth_blobs.append(("user-log", json.dumps(u, ensure_ascii=False)))
        for l in (h.get("user_log") or {}).get("lines") or []:
            all_ulogs.append({"host": host, "row": l})
            synth_blobs.append(("user-log", str(l)))
        if (h.get("blacklist") or {}).get("blacklisted"):
            bl_hits.append({"host": host, "rows": h["blacklist"].get("rows") or []})
        oos_aaa.extend((h.get("aaa_servers") or {}).get("out_of_service") or [])
        failed_vlans.extend((h.get("cluster_health") or {}).get("failed_vlans") or [])

    abnormal_deauths = [
        d for d in all_deauths
        if not re.search(r"dormant|inactivity|idle|sta\s+(?:has\s+)?left|client\s+(?:has\s+)?left|sapcp\s+ageout", (d.get("reason") or ""), re.I)]
    reason_hist = {}
    for d in all_deauths:
        reason_hist[d["reason"]] = reason_hist.get(d["reason"], 0) + 1

    l1_f, l1_m, missing_deep, recs, l1_s = [], [], [], [], "WARN"
    if bl_hits:
        l1_s = "ISSUE"
        l1_f.append("实锤黑名单拦截：终端在 %s 命中黑名单！" % ", ".join(x["host"] for x in bl_hits))
        recs.append({"priority": "P0", "layer": "ACCESS", "title": "解除终端黑名单",
                     "action": "在控制器核查黑名单触发原因并移除 stm remove-blacklist-client <MAC>。"})
    if oos_aaa:
        l1_s = "ISSUE"
        l1_f.append("实锤 AAA 认证服务器异常：%d 个服务器处于 Out-of-Service！" % len(oos_aaa))
        recs.append({"priority": "P0", "layer": "ACCESS", "title": "恢复 Out-of-Service RADIUS 服务器",
                     "action": "检查 AC 至 ClearPass/RADIUS 网络连通性与 Shared Secret。"})

    # 离线认证流水语义解码
    joined_low = "\n".join(t.lower() for _, t in synth_blobs)
    if re.search(r"mic\s+fail|wrong\s+key|4-?way|wpa2?\s+key\s+msg|ptk\s+challenge|sae.*fail|handshake\s+timeout", joined_low):
        l1_s = "ISSUE"
        l1_f.append("离线历史实锤 WPA2/WPA3 4-Way 握手或密码(PSK/SAE/MIC)校验失败！")
        recs.append({"priority": "P0", "layer": "ACCESS", "title": "核对 Wi-Fi 预共享密钥与 WPA3/PMF 兼容性",
                     "action": "重新输入正确密码；若密码无误，检查终端网卡对 WPA3-Transition / 802.11w PMF 的支持。"})
    if re.search(r"access-reject|auth[- ]?reject|eap-failure", joined_low):
        l1_s = "ISSUE"
        l1_f.append("离线历史实锤 802.1X Access-Reject 认证被拒（账号/证书/策略未通过）！")
        recs.append({"priority": "P0", "layer": "ACCESS", "title": "至 ClearPass / RADIUS 核查拒绝原因",
                     "action": "检查用户域账号锁定状态、802.1X 证书有效期或准入授权策略。"})
    if re.search(r"dhcp\s+(?:timeout|nak|fail)|arp\s+fail", joined_low):
        l1_s = "ISSUE"
        l1_f.append("离线 Trail Alerts 检出历史 DHCP/ARP 获取失败记录！")
        recs.append({"priority": "P0", "layer": "ACCESS", "title": "核查用户 VLAN DHCP 地址池与中继",
                     "action": "检查对应业务 VLAN DHCP Scope 余量与交换机 Trunk VLAN 放行。"})

    if abnormal_deauths:
        l1_s = "ISSUE"
        l1_f.append("历史记录检出 %d 条非休眠 Deauth（最近：%s @ %s）。"
                    % (len(abnormal_deauths), abnormal_deauths[0]["reason"], abnormal_deauths[0]["ts"]))
    elif all_deauths:
        l1_f.append("历史 Deauth 共 %d 条，均为正常休眠老化/主动离开（Dormant / Idle）。" % len(all_deauths))
    else:
        l1_m.append("各 AC trail-info 均无历史记录（可能从未接入或终端启用了随机私有 MAC）。")
    if all_auths or all_ulogs:
        l1_f.append("认证流水命中 auth-tracebuf=%d 条 / user-log=%d 条。" % (len(all_auths), len(all_ulogs)))
    else:
        l1_m.append("各 AC auth-tracebuf 与 user-log 均未命中。")
        missing_deep.append("auth_tracebuf")
    missing_deep.append("mgmt_frames")

    l5_s = "ISSUE" if failed_vlans else "UNKNOWN"
    l5_f = ["Cluster 检出 %d 条失败 VLAN 探针！" % len(failed_vlans)] if failed_vlans else []
    headline = (
        l1_f[0] if l1_s == "ISSUE" else
        ("Cluster 检出失败 VLAN 探针" if failed_vlans else "终端当前离线，历史记录仅见正常休眠或未查到接入痕迹(请核对随机MAC)")
    )
    return {
        "offline_mode": True,
        "meta": {"victim_mac": mac, "hosts": offline_data.get("hosts") or [],
                 "started": offline_data.get("iso"), "ap": last_ap},
        "window_s": 0, "rounds": 0, "radio": {}, "per_radio": {}, "clients": [],
        "datapath_summary": {"available": False, "deny_count": 0, "business_deny_count": 0,
                             "nosyn_count": 0, "unanswered_count": 0,
                             "deny_samples": [], "nosyn_samples": [], "unanswered_samples": [],
                             "total_sessions": 0},
        "verdict": {"conclusion": "OFFLINE_ANALYSIS", "statement": headline,
                    "own_airtime_pct_of_window": 0, "max_channel_busy_avg_pct": 0,
                    "external_busy_pct": None, "hogs": [],
                    "hog_share_threshold_pct": 30, "min_airtime_pct_of_window": 1},
        "target_victim": {"mac": mac, "status": "OFFLINE", "attribution": "INSUFFICIENT_DATA",
                          "note": headline, "last_ap": last_ap},
        "offline_evidence": {
            "per_host": per_host, "deauths": all_deauths[:40],
            "abnormal_deauths": abnormal_deauths[:20], "deauth_reason_hist": reason_hist,
            "alerts": all_alerts[:30],
            "roams": all_roams[:40], "auth_rows": all_auths[:50], "user_logs": all_ulogs[:50],
            "blacklist_hits": bl_hits, "last_ap": last_ap,
        },
        "diagnosis": {
            "primary_layer": "ACCESS" if l1_s == "ISSUE" else ("POLICY_UPSTREAM" if failed_vlans else "INSUFFICIENT_DATA"),
            "headline": headline,
            "confidence": "HIGH" if (l1_s == "ISSUE" or failed_vlans) else "LOW",
            "causal_chain": None,
            "recommendations": recs,
            "layers": {
                "access_auth": {"name": "1. 接入与认证", "status": l1_s, "badge": _status_badge(l1_s), "findings": l1_f, "missing": l1_m},
                "client_rf": {"name": "2. 终端射频与延迟", "status": "UNKNOWN", "badge": "证据缺失", "findings": [], "missing": ["终端当前不在线"]},
                "airtime_rf": {"name": "3. 空口与微突发", "status": "UNKNOWN", "badge": "证据缺失", "findings": [], "missing": ["未执行多轮空口采样"]},
                "ap_tunnel": {"name": "4. AP 硬件与隧道", "status": "UNKNOWN", "badge": "证据缺失", "findings": [], "missing": ["终端不在线"]},
                "cluster_policy": {"name": "5. Cluster 与策略", "status": l5_s, "badge": _status_badge(l5_s), "findings": l5_f, "missing": [] if l5_f else ["未采集"]},
                "upstream_net": {"name": "6. 上游网络定界", "status": "UNKNOWN", "badge": "证据缺失", "findings": [], "missing": ["终端无在线会话"]},
            },
            "mm_manual_guide": _mm_manual_guide(sorted(set(missing_deep))),
        },
    }


def render(o, verbose=True):
    L = ["=" * 80, "Aruba AOS8 全栈 6 维专家级无线因果归因报告 (v4.1.5)", "=" * 80]
    m = o.get("meta") or {}
    L.append("AAC : %s:%s  |  UAC: %s  |  AP: %s  |  采样: %d 轮 (%.1fs)" % (
        m.get("host"), m.get("port"), m.get("user_host") or m.get("host"),
        m.get("ap"), o.get("rounds", 0), o.get("window_s", 0)))
    diag = o.get("diagnosis") or {}
    if diag:
        L.append("\n[主定界] %s (主维=%s 置信度=%s)" % (
            diag.get("headline"), diag.get("primary_layer"), diag.get("confidence")))
        if diag.get("causal_chain"):
            L.append("[因果链] %s" % diag["causal_chain"])
        for lv in (diag.get("layers") or {}).values():
            L.append("  * %-14s [%s] %s" % (
                lv["name"], lv.get("badge", lv["status"]),
                "；".join(lv["findings"] or lv["missing"])))
        if diag.get("recommendations"):
            L.append("\n[Aruba 专家排障与优化处方]")
            for r in diag["recommendations"]:
                L.append("  [%s][%s] %s -> %s" % (r["priority"], r["layer"], r["title"], r["action"]))
    L.append("=" * 80)
    return "\n".join(L)


def main():
    ap = argparse.ArgumentParser(description="Aruba AOS8 全栈 6 维因果归因分析")
    ap.add_argument("--input", required=True)
    ap.add_argument("--hog-share", type=float, default=30.0)
    ap.add_argument("--min-airtime-pct", type=float, default=1.0)
    ap.add_argument("--victim-mac", default="")
    ap.add_argument("--json", default="")
    a = ap.parse_args()
    o = analyze(a.input, a.hog_share, a.min_airtime_pct, victim_mac=a.victim_mac or None)
    print(render(o))
    if a.json:
        os.makedirs(os.path.dirname(os.path.abspath(a.json)), exist_ok=True)
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump(o, f, ensure_ascii=False, indent=1)
        print("\n-> %s" % a.json)
    return 0


if __name__ == "__main__":
    sys.exit(main())
