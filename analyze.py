#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Aruba AOS8 全栈 6 维实证无线故障归因分析引擎（v3.0.0，纯只读诊断）。

对齐 HPE ArubaOS 8 官方 CLI 排障手册 + Laketec 实战体系:
  1. 接入与认证维: L2/L3 分离 DHCP 实锤 (station-table vs user-table)、黑名单、
     AAA Out-of-Service、user-table mac log、auth-tracebuf、Kickout/Assoc-Failure/Deauth/漫游
  2. 终端射频与功率对称维: AP EIRP >21 dBm 非对称风险、MCS 0-11 降速分布、
     SNR、上下行 PHY、上下行重传率(>=50包门限)、WMM 与省电队列超时、2.4G 粘滞
  3. 空口微突发与干扰维: 100ms @ beacon intvl 微突发、DFS 雷达日志、信道切换/Radio 重置、
     内部争用 vs 外部干扰 vs 混合拥塞、2.4G+5G 同频邻居(兼容 LAA 首字节递增 BSSID)
  4. AP 硬件与隧道维: GRE 隧道丢包 (gre-tun-stats)、有线口降速/错包 (system-status)、ap counters
  5. Cluster 与策略防火墙维: datapath session D 标志 (AC ACL 拦截铁证)、
     Role bandwidth-contract 限速、Cluster L2/L3 状态与失败 VLAN 探针
  6. 上游网络定界维: datapath session Y 标志 (No-SYN 上游无回包铁证) + 无线侧排除法
"""
import argparse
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
MCS_KEY_RE = re.compile(r"^Tx Data Frames MCS (\d+)\s*:?$")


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


def _extract_mcs_profile(st_seq):
    """提取客户端 MCS 0-11 帧分布(优先窗口增量, 若无增量则回退末轮累计作参考)。"""
    mcs_keys = {}
    for kv in st_seq:
        for k in kv:
            m = MCS_KEY_RE.match(k.strip())
            if m:
                mcs_keys[int(m.group(1))] = k
    if not mcs_keys:
        return {"dist": {}, "total": 0, "low_pct": None, "high_pct": None,
                "dominant": None, "source": None}
    dist_delta = {}
    for idx, key in sorted(mcs_keys.items()):
        d, _, _ = _pos_delta_series([gi(kv, [key]) for kv in st_seq])
        if d and d > 0:
            dist_delta[str(idx)] = d
    tot_d = sum(dist_delta.values())
    if tot_d > 0:
        dist, src = dist_delta, "window_delta"
    else:
        last_kv = next((kv for kv in reversed(st_seq) if kv), {})
        dist = {}
        for idx, key in sorted(mcs_keys.items()):
            v = gi(last_kv, [key])
            if v and v > 0:
                dist[str(idx)] = v
        src = "cumulative" if dist else None
    tot = sum(dist.values())
    if not tot:
        return {"dist": {}, "total": 0, "low_pct": None, "high_pct": None,
                "dominant": None, "source": None}
    low = sum(v for k, v in dist.items() if int(k) <= 3)
    high = sum(v for k, v in dist.items() if int(k) >= 7)
    dom = int(max(dist.items(), key=lambda kv: kv[1])[0])
    return {
        "dist": dist, "total": tot,
        "low_pct": round(pct(low, tot), 1),
        "high_pct": round(pct(high, tot), 1),
        "dominant": dom, "source": src,
    }


def _merge_datapath_sessions(meta):
    """合并首末两次 datapath session 快照中的 D(ACL拒绝) 与 Y(No-SYN上游无回包)，区分单次快照 vs 持续命中。"""
    dps = []
    for phase in ("client_evidence_start", "client_evidence_end"):
        dp = ((meta.get(phase) or {}).get("commands") or {}).get("datapath_sessions")
        if dp and dp.get("available"):
            dps.append((phase, dp))
    if not dps:
        return {"available": False, "deny_count": 0, "nosyn_count": 0,
                "persisted_deny": 0, "persisted_nosyn": 0,
                "deny_samples": [], "nosyn_samples": [], "total_sessions": 0}
    d_phases, y_phases = {}, {}
    d_rows, y_rows = [], []
    for phase, dp in dps:
        for r in dp.get("deny_samples") or []:
            k = (r.get("src"), r.get("dst"), r.get("prot"), r.get("dport"), r.get("flags"))
            if k not in d_phases:
                d_phases[k] = set()
                d_rows.append(r)
            d_phases[k].add(phase)
        for r in dp.get("nosyn_samples") or []:
            k = (r.get("src"), r.get("dst"), r.get("prot"), r.get("dport"), r.get("flags"))
            if k not in y_phases:
                y_phases[k] = set()
                y_rows.append(r)
            y_phases[k].add(phase)
    persisted_d = sum(1 for ps in d_phases.values() if len(ps) >= 2)
    persisted_y = sum(1 for ps in y_phases.values() if len(ps) >= 2)
    return {
        "available": True,
        "host": dps[-1][1].get("host"), "ip": dps[-1][1].get("ip"),
        "snapshots": len(dps),
        "total_sessions": max(dp.get("total_sessions", 0) for _, dp in dps),
        "deny_count": len(d_rows), "persisted_deny": persisted_d,
        "nosyn_count": len(y_rows), "persisted_nosyn": persisted_y,
        "deny_samples": d_rows[:25], "nosyn_samples": y_rows[:25],
    }


def analyze(path, hog_share=30.0, min_airtime_pct=1.0, verbose=True,
            victim_mac=None, offline_data=None):
    with open(path, encoding="utf-8") as f:
        d = json.load(f)
    meta, snaps = d["meta"], d["snaps"]
    if len(snaps) < 2:
        raise SystemExit("需要至少 2 轮快照才能差分, 当前 %d" % len(snaps))
    s0, s1 = snaps[0], snaps[-1]
    dt = max(0.001, s1["ts"] - s0["ts"])
    out = {"meta": meta, "window_s": dt, "rounds": len(snaps),
           "radio": {}, "clients": [], "verdict": {}}

    # ---- radio 侧 ----
    for rd in s0["radios"].keys():
        kvs = [(s["radios"].get(rd) or {}).get("kv", {}) for s in snaps]
        cb = [gi(k, ["Channel Busy 1s"]) for k in kvs]
        cb = [x for x in cb if x is not None]
        cb64 = [gi(k, ["Channel Busy 64s"]) for k in kvs]
        cb64 = [x for x in cb64 if x is not None]
        nf = [gi(k, ["Current Noise Floor"]) for k in kvs]
        nf = [x for x in nf if x is not None]

        tx_t, _, _ = _pos_delta_series([gi(k, TX_TIME_KEYS) for k in kvs])
        rx_t, _, _ = _pos_delta_series([gi(k, RX_TIME_KEYS) for k in kvs])
        tx_b, _, _ = _pos_delta_series([gi(k, TX_BYTES_KEYS) for k in kvs])
        rx_b, _, _ = _pos_delta_series([gi(k, RX_BYTES_KEYS) for k in kvs])
        tx_t, rx_t, tx_b, rx_b = tx_t or 0, rx_t or 0, tx_b or 0, rx_b or 0

        mb_all, mb_per_round_max = [], []
        for k in kvs:
            pts = _parse_int_list(k.get("Ch Busy perct @ beacon intvl"))
            if pts:
                mb_all.extend(pts)
                mb_per_round_max.append(max(pts))
            else:
                mb_per_round_max.append(None)

        wmm_vo, _, _ = _pos_delta_series([gi(k, ["Tx WMM [VO] Dropped"]) for k in kvs])
        wmm_vi, _, _ = _pos_delta_series([gi(k, ["Tx WMM [VI] Dropped"]) for k in kvs])
        wmm_be, _, _ = _pos_delta_series([gi(k, ["Tx WMM [BE] Dropped"]) for k in kvs])
        ps_to, _, _ = _pos_delta_series([gi(k, ["Tx Powersave Queue Timeouts"]) for k in kvs])
        drop_ret, _, _ = _pos_delta_series([gi(k, ["Tx Dropped After Retry"]) for k in kvs])
        drop_nb, _, _ = _pos_delta_series([gi(k, ["Tx Dropped No Buffer"]) for k in kvs])
        ch_chg, _, _ = _pos_delta_series([gi(k, ["Channel Changes"]) for k in kvs])
        rad_rst, _, _ = _pos_delta_series([gi(k, ["Total Radio Resets"]) for k in kvs])

        ap_tx_pct = pct(tx_t / 1e6, dt)
        ap_rx_pct = pct(rx_t / 1e6, dt)
        out["radio"][rd] = {
            "band": None, "eirp": None, "max_eirp": None, "eirp_asymmetry_risk": False,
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
            "noise_floor": nf[-1] if nf else None,
            "noise_floor_min": min(nf) if nf else None,
            "noise_floor_max": max(nf) if nf else None,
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
            out["radio"][k]["band"] = r.get("band")
            out["radio"][k]["chan"] = r.get("chan")
            out["radio"][k]["eirp"] = eirp
            out["radio"][k]["max_eirp"] = r.get("max_eirp")
            out["radio"][k]["eirp_asymmetry_risk"] = False
            out["radio"][k]["clients_at_start"] = r.get("clients")

    # ---- client 侧（全轮逐轮正向累加 + MCS 0-11 分布）----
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
            "present_both": bool(ct_seq[0] and ct_seq[-1]),
            "rounds_present": len(present_ct),
        }

        tx_pkts, rst_txp, _ = _pos_delta_series([c["tx_pkts"] if c else None for c in ct_seq])
        rx_pkts, _, _ = _pos_delta_series([c["rx_pkts"] if c else None for c in ct_seq])
        tx_ret, _, _ = _pos_delta_series([c["tx_retries"] if c else None for c in ct_seq])
        rec["tx_pkts"] = tx_pkts
        rec["rx_pkts"] = rx_pkts
        rec["tx_retries"] = tx_ret
        rec["counter_resets"] = rst_txp
        rec["retry_rate_pct"] = pct(tx_ret, tx_pkts) if (tx_ret is not None and tx_pkts) else (0.0 if tx_pkts == 0 else None)
        rec["retry_sample_sufficient"] = bool(tx_pkts is not None and tx_pkts >= MIN_RETRY_PKTS)

        snrs = [c["ack_snr"] for c in present_ct if c.get("ack_snr") is not None]
        hcs = [c["health_c"] for c in present_ct if c.get("health_c") is not None]
        rx_rates = [c["rx_rate"] for c in present_ct if c.get("rx_rate") is not None]
        tx_rates = [c["tx_rate"] for c in present_ct if c.get("tx_rate") is not None]
        ps_states = [c.get("ps_state") for c in present_ct if c.get("ps_state")]

        rec["ack_snr_start"] = snrs[0] if snrs else None
        rec["ack_snr_end"] = snrs[-1] if snrs else None
        rec["ack_snr_min"] = min(snrs) if snrs else None
        rec["ack_snr_delta"] = (snrs[-1] - snrs[0]) if len(snrs) >= 2 else None
        rec["health_c_start"] = hcs[0] if hcs else None
        rec["health_c_end"] = hcs[-1] if hcs else None
        rec["health_c_min"] = min(hcs) if hcs else None
        rec["health_c_delta"] = (hcs[-1] - hcs[0]) if len(hcs) >= 2 else None
        rec["tx_rate_end"] = last_c.get("tx_rate")
        rec["tx_rate_min"] = min(tx_rates) if tx_rates else None
        rec["rx_rate_end"] = last_c.get("rx_rate")
        rec["rx_rate_min"] = min(rx_rates) if rx_rates else None
        rec["idle_end"] = last_c.get("idle")
        rec["ps_state_end"] = last_c.get("ps_state")
        rec["ps_awake_ratio"] = (
            round(sum(1 for p in ps_states if "awake" in p.lower()) / len(ps_states), 2)
            if ps_states else None)

        tx_b, _, _ = _pos_delta_series([gi(k, TX_BYTES_KEYS) for k in st_seq])
        rx_b, _, _ = _pos_delta_series([gi(k, RX_BYTES_KEYS) for k in st_seq])
        bytes_src = "station-stats" if tx_b is not None else None
        if tx_b is None:
            ct_tb, _, _ = _pos_delta_series([c.get("tx_bytes") if c else None for c in ct_seq])
            if ct_tb is not None:
                tx_b, bytes_src = ct_tb, "client-table"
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

        # MCS 0-11 分布画像
        rec["mcs"] = _extract_mcs_profile(st_seq)

        # 上行重传率 + 终端级 WMM/省电丢包
        rx_df, _, _ = _pos_delta_series([gi(k, ["Rx Data Frames"]) for k in st_seq])
        rx_df_ret, _, _ = _pos_delta_series([gi(k, ["Rx Data Frames Retried", "Rx Retry Frames"]) for k in st_seq])
        rec["rx_data_frames"] = rx_df
        rec["rx_data_retried"] = rx_df_ret
        rec["rx_retry_rate_pct"] = (
            pct(rx_df_ret, rx_df) if (rx_df_ret is not None and rx_df) else None)
        rec["rx_retry_sample_sufficient"] = bool(rx_df is not None and rx_df >= MIN_RETRY_PKTS)

        c_vo, _, _ = _pos_delta_series([gi(k, ["Tx WMM [VO] Dropped"]) for k in st_seq])
        c_be, _, _ = _pos_delta_series([gi(k, ["Tx WMM [BE] Dropped"]) for k in st_seq])
        c_ps, _, _ = _pos_delta_series([gi(k, ["Tx Powersave Queue Timeouts"]) for k in st_seq])
        c_dr, _, _ = _pos_delta_series([gi(k, ["Tx Dropped After Retry"]) for k in st_seq])
        c_fd, _, _ = _pos_delta_series([gi(k, ["Tx Frames Dropped"]) for k in st_seq])
        rec["wmm_vo_drops"] = c_vo or 0
        rec["wmm_be_drops"] = c_be or 0
        rec["ps_timeouts"] = c_ps or 0
        rec["tx_dropped_after_retry"] = c_dr or 0
        rec["tx_frames_dropped"] = c_fd or 0

        rec["tx_throughput_mbps"] = (tx_b * 8 / dt / 1e6) if (tx_b is not None and dt) else None
        rec["rx_throughput_mbps"] = (rx_b * 8 / dt / 1e6) if (rx_b is not None and dt) else None
        max_rates = [gi(k, ["Max Negotiated Tx Rate (Kbps)"]) for k in st_seq
                     if gi(k, ["Max Negotiated Tx Rate (Kbps)"]) is not None]
        rec["max_tx_rate_kbps"] = max_rates[-1] if max_rates else None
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

    # ---- 分 radio 归集 ----
    out["per_radio"] = {}
    for rd, rv in out["radio"].items():
        mine = [r for r in rows if str(r.get("radio")) == rd]
        air = sum(r["airtime_us"] or 0 for r in mine)
        cli_air_pct = pct(air / 1e6, dt)
        ap_air_pct = rv.get("ap_total_airtime_pct") or 0.0
        missing_st = [r["mac"] for r in mine
                      if r["airtime_us"] is None and ((r.get("tx_pkts") or 0) + (r.get("rx_pkts") or 0)) > 0]
        eff_own_pct = max(cli_air_pct, ap_air_pct) if missing_st else cli_air_pct
        cb_avg = rv["channel_busy_1s_avg"]
        out["per_radio"][rd] = {
            "band": rv.get("band"), "chan": rv.get("chan"),
            "eirp": rv.get("eirp"), "eirp_asymmetry_risk": False,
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
    own = out["total_client_airtime_pct_of_window"]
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
                          "本 AP 全部客户端合计 airtime 仅占窗口 %.3f%%"
                          % (hog_share, min_airtime_pct, own))
    if tot_txb:
        top = max(rows, key=lambda r: r["tx_bytes"] or 0)
        v["top_tx_client"] = top["mac"]
        v["top_tx_share_pct"] = top["tx_bytes_share_pct"]
        v["top_tx_throughput_mbps"] = top["tx_throughput_mbps"]
        v["hypothesis_a"] = ("OBSERVED" if top["tx_bytes_share_pct"] >= 50 else "NO_DOMINANT")
    out["verdict"] = v

    # ---- 受害者相关性检验 ----
    victims = []
    for r in rows:
        reasons = []
        rr = r.get("retry_rate_pct")
        if rr is not None and rr >= 10.0 and r.get("retry_sample_sufficient"):
            reasons.append("下行重传率 %.1f%%" % rr)
        rxr = r.get("rx_retry_rate_pct")
        if rxr is not None and rxr >= 15.0 and r.get("rx_retry_sample_sufficient"):
            reasons.append("上行重传率 %.1f%%" % rxr)
        tr = r.get("tx_rate_end")
        if tr is not None and tr <= 100 and (r.get("tx_pkts") or 0) >= 50:
            reasons.append("下行 PHY 速率仅 %s Mbps" % tr)
        if not reasons:
            continue
        rd = str(r.get("radio"))
        pr = out["per_radio"].get(rd, {})
        attr, note = _classify_airtime_attribution(pr, min_airtime_pct)
        victims.append({
            "mac": r["mac"], "radio": rd, "reasons": reasons,
            "own_airtime_pct_of_window": r["airtime_pct_of_window"],
            "radio_channel_busy_avg": pr.get("channel_busy_avg_pct"),
            "radio_channel_busy_p95": pr.get("channel_busy_p95_pct"),
            "radio_own_client_airtime_pct": pr.get("effective_own_airtime_pct"),
            "attribution": attr, "note": note,
        })
    out["victims"] = victims

    # ---- 5G + 2.4G 同频邻居 ----
    out["cochannel_5g"] = _cochannel_band(meta, out["radio"], band="5GHz")
    out["cochannel_24g"] = _cochannel_band(meta, out["radio"], band="2.4GHz")

    # ---- datapath session D/Y 证据汇总 ----
    out["datapath_summary"] = _merge_datapath_sessions(meta)

    # ---- 双路 Ping 延迟/抖动/丢包实测 ----
    out["ping_summary"] = meta.get("ping_probe") or {"available": False}

    # ---- 终端侧证据 ----
    vmac = (victim_mac or meta.get("victim_mac") or "").strip().lower()
    clock_offset = (meta.get("ac_clock") or {}).get("clock_offset_s") or 0.0
    if vmac:
        out["client_evidence"] = _client_evidence(
            meta, s0["ts"], s1["ts"], clock_offset_s=clock_offset)
        out["target_victim"] = _target_victim(
            vmac, rows, snaps, out["per_radio"], out["radio"], dt, min_airtime_pct)

    out["lag_event_correlations"] = _correlate_events(
        meta.get("events") or [], snaps, out.get("target_victim"), out["radio"],
        ping_probe=out["ping_summary"])

    out["client_context"] = _derive_client_context(meta, out.get("target_victim"))
    out["command_summary"] = _build_command_summary(meta, out)
    out["env_info"] = _build_env_info(meta, out["command_summary"])

    # ---- 6 维实证定界引擎 ----
    if offline_data:
        off_res = analyze_offline(offline_data)
        out["offline_evidence"] = off_res.get("offline_evidence")
        out["diagnosis"] = _build_diagnosis_6d(out)
        _merge_offline_into_diagnosis(out["diagnosis"], off_res["diagnosis"])
    else:
        out["diagnosis"] = _build_diagnosis_6d(out)
    return out


def _classify_airtime_attribution(pr, min_airtime_pct=1.0):
    """并列呈现 Channel Busy 均值/P95、100ms 微突发与本 AP 数据空口%，仅给方向性归因(不做异量纲减法)。"""
    cb = pr.get("channel_busy_avg_pct")
    cb_p95 = pr.get("channel_busy_p95_pct")
    own_r = pr.get("effective_own_airtime_pct")
    mb_max = pr.get("microburst_max") or 0
    n_smp = pr.get("channel_busy_samples") or 0
    if cb is None or own_r is None:
        return "INSUFFICIENT_DATA", "radio 归属或 Channel Busy 缺失，无法归因。"
    p95_s = ("%d%%" % cb_p95) if cb_p95 is not None else "n/a"
    mb_s = ("%d%%" % mb_max) if mb_max else "n/a"
    base_txt = ("Channel Busy 均值 %.1f%%（P95 %s，100ms 微突发峰值 %s，样本 %d 轮），本 AP 数据空口 %.2f%%"
                % (cb, p95_s, mb_s, n_smp, own_r))
    if own_r >= 10.0 or (own_r >= 5.0 and cb < own_r * 2.0):
        return "INTERNAL_CONTENTION", base_txt + "；方向指向同 AP 内部客户端争用主导。"
    if cb >= 20.0 and own_r >= 5.0:
        return "MIXED_CONGESTION", base_txt + "；本 AP 负载与信道总占用均偏高，方向指向内外混合拥塞。"
    if (cb >= 25.0 and own_r < 5.0) or (cb >= 15.0 and own_r < 2.0):
        return "EXTERNAL_CONGESTION", base_txt + "；本 AP 自身占比低而信道总占用偏高，方向指向外部同频/非 Wi-Fi 占用。"
    if mb_max >= 60 and own_r < 2.0:
        return "EXTERNAL_CONGESTION", base_txt + "；均值不高但 100ms 微突发尖峰显著，方向指向瞬时外部突发干扰。"
    return "NO_AIRTIME_CONGESTION", base_txt + "；当前无明显空口拥塞。"


def chan_set_5g(chan, offset, width_mhz):
    if chan is None:
        return set()
    w = width_mhz or 20
    if w <= 20:
        return {chan}
    if w == 40:
        return {chan - 4, chan} if offset == "-" else {chan, chan + 4}
    base = 149 if chan >= 149 else 36 + 16 * ((chan - 36) // 16)
    s = {base + 4 * i for i in range(4)}
    if w >= 160 and chan < 149:
        base160 = 36 + 32 * ((chan - 36) // 32)
        s = {base160 + 4 * i for i in range(8)}
    return s


def _width_mhz(w):
    m = re.match(r"^(\d+)", w or "")
    return int(m.group(1)) if m else 20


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
        m = re.match(r"^(\d+)", str(info.get("chan") or ""))
        p = int(m.group(1)) if m else None
        mine = [r for r in self_rows if r.get("chan") == p]
        if band == "5GHz":
            if mine:
                off = mine[0].get("chan_offset") or ""
                w = _width_mhz(mine[0].get("width"))
                myset = chan_set_5g(p, off, w)
                chan_desc = "%s%s/%sMHz" % (p, off, w)
            else:
                myset = chan_set_5g(p, "", 20)
                chan_desc = "%s (按20MHz保守)" % info.get("chan")
        else:
            myset = {p} if p is not None else set()
            chan_desc = "ch%s/20MHz" % p

        groups = {}
        for r in rows:
            if r.get("self") or r.get("band") != band or r.get("chan") is None:
                continue
            if band == "5GHz":
                nset = chan_set_5g(r["chan"], r.get("chan_offset") or "", _width_mhz(r.get("width")))
                inter = myset & nset
                if not inter:
                    continue
                overlap_list, overlap_kind = sorted(inter), "cochannel"
            else:
                if p is None or abs(r["chan"] - p) >= 5:
                    continue
                overlap_list = [r["chan"]]
                overlap_kind = "cochannel" if r["chan"] == p else "adjacent"

            gkey, gdisp = _bssid_group_id(r["bssid"])
            key = (gkey, r["chan_raw"])
            g = groups.setdefault(key, {
                "bssid_base": gdisp.rstrip(":*").lstrip("*:"),
                "bssid_display": gdisp, "bssids": [], "essids": [],
                "ap_type": r.get("ap_type"), "chan": r.get("chan_raw"),
                "width": r.get("width"), "overlap_channels": overlap_list,
                "overlap_kind": overlap_kind, "same_primary": r["chan"] == p,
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
                       key=lambda g: (not g["same_primary"], -len(g["overlap_channels"]),
                                      g["curr_rssi"] if g["curr_rssi"] else 999))
        for g in neigh:
            age = g.get("rssi_age_s")
            g["stale"] = age is not None and age > 300
        out["radios"][rd] = {
            "chan": chan_desc, "my_channels": sorted(myset),
            "n_neighbor_aps": len(neigh),
            "n_same_primary": sum(1 for g in neigh if g["same_primary"]),
            "n_strong_fresh": sum(1 for g in neigh if not g["stale"] and (g["curr_rssi"] or 999) <= 70),
            "n_neighbor_bss": sum(len(g["bssids"]) for g in neigh),
            "neighbors": neigh,
        }
    return out


_MONTHS = {m: i + 1 for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}


def _trail_ts(s, ref_year, ref_ts, clock_offset_s=0.0):
    m = re.match(r"^([A-Za-z]{3})\s+(\d+)\s+(\d+):(\d+):(\d+)$", (s or "").strip())
    if not m or m.group(1) not in _MONTHS:
        return None
    mon, day = _MONTHS[m.group(1)], int(m.group(2))
    hh, mm, ss = int(m.group(3)), int(m.group(4)), int(m.group(5))
    try:
        dt_obj = datetime.datetime(ref_year, mon, day, hh, mm, ss)
        ts = dt_obj.timestamp() - clock_offset_s
        if ts > ref_ts + 86400:
            dt_prev = datetime.datetime(ref_year - 1, mon, day, hh, mm, ss)
            ts = dt_prev.timestamp() - clock_offset_s
        return ts
    except (ValueError, OverflowError):
        return None


def _ev_phase(ev, ref_year, ref_ts, clock_offset_s=0.0):
    if not ev or ev.get("error"):
        return {"error": (ev or {}).get("error", "未采集")}
    cmds = ev.get("commands") or {}
    out = {"iso": ev.get("iso")}
    u = cmds.get("user_mac") or {}
    urows = [{k: r.get(k) for k in
              ("IP", "Role", "Profile", "Age(d:h:m)", "AP name",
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
                    "epoch": _trail_ts(r.get("Timestamp"), ref_year, ref_ts, clock_offset_s)}
                   for r in tabs.get("Deauth Reason") or []],
        "mobility": [{"ap": r.get("AP-name"), "bssid": r.get("BSSID"),
                      "ts": r.get("Timestamp"),
                      "epoch": _trail_ts(r.get("Timestamp"), ref_year, ref_ts, clock_offset_s)}
                     for r in tabs.get("Mobility Trail") or []],
        "alerts": tabs.get("Alerts") or [],
        "client_trail_info": tabs.get("Client Trail Info") or []}
    a = cmds.get("auth_tracebuf") or {}
    out["auth"] = {"host": a.get("host"), "error": a.get("error"), "note": a.get("note"),
                   "fallback": a.get("fallback"), "rows": a.get("rows") or []}
    mf = cmds.get("mgmt_frames") or {}
    out["mgmt"] = {"host": mf.get("host"), "error": mf.get("error"), "note": mf.get("note"),
                   "rows": mf.get("rows") or []}
    return out


def _client_evidence(meta, t0, t1, clock_offset_s=0.0):
    ce = {"mac": meta.get("victim_mac"), "clock_offset_s": clock_offset_s}
    ref_year = int((meta.get("started") or time.strftime("%Y"))[:4])
    for phase in ("start", "end"):
        ce[phase] = _ev_phase(meta.get("client_evidence_%s" % phase),
                              ref_year, t1, clock_offset_s=clock_offset_s)
    tr = ((ce.get("end") or {}).get("trail") or (ce.get("start") or {}).get("trail") or {})
    ce["window_deauths"] = [d for d in tr.get("deauth") or []
                            if d.get("epoch") and (t0 - 5) <= d["epoch"] <= (t1 + 5)]
    ce["window_roams"] = [r for r in tr.get("mobility") or []
                          if r.get("epoch") and (t0 - 5) <= r["epoch"] <= (t1 + 5)]
    ce["abnormal_window_deauths"] = [
        d for d in ce["window_deauths"] if "dormant" not in (d.get("reason") or "").lower()]
    reasons = {}
    for d in tr.get("deauth") or []:
        reasons[d["reason"]] = reasons.get(d["reason"], 0) + 1
    ce["deauth_reason_hist"] = reasons
    ce["n_deauth_total"] = len(tr.get("deauth") or [])
    ce["n_roam_total"] = len(tr.get("mobility") or [])
    u_end = (ce.get("end") or {}).get("user") or {}
    u_start = (ce.get("start") or {}).get("user") or {}
    ce["has_ipv4"] = (u_end.get("has_ipv4")
                      if u_end.get("has_ipv4") is not None else u_start.get("has_ipv4"))
    return ce


def _target_victim(vmac, rows, snaps, per_radio, radio_info, dt, min_airtime_pct):
    tv = {"mac": vmac, "specified_by_user": True}
    rec = next((r for r in rows if r["mac"] == vmac), None)
    if rec is None:
        tv["status"] = "NOT_PRESENT"
        tv["attribution"] = "INSUFFICIENT_DATA"
        tv["note"] = "指定 MAC 在采样窗口的 client-table 中未出现（已漫游/离线/MAC 不一致）。"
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
                               "tx_rate_end", "ack_snr_end")}
        for p in peers]

    top3 = [p["mac"] for p in peers[:3]]
    series = []
    for i in range(1, len(snaps)):
        s0, s1 = snaps[i - 1], snaps[i]
        dtr = max(0.001, s1["ts"] - s0["ts"])
        rk1 = (s1["radios"].get(rd) or {}).get("kv", {})
        mb_pts = _parse_int_list(rk1.get("Ch Busy perct @ beacon intvl"))
        e = {
            "round": i, "ts": s1["ts"], "iso": s1.get("iso"), "dt_s": round(dtr, 1),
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
                        "tx_rate": c1["tx_rate"], "rx_rate": c1["rx_rate"],
                        "ps_state": c1.get("ps_state"), "tx_pkts": dtx,
                        "tx_retry_pct": round(pct(dret, dtx), 1) if (dtx and dret is not None) else 0.0,
                    })
                rdf0, rdf1 = gi(k0, ["Rx Data Frames"]), gi(k1, ["Rx Data Frames"])
                rret0, rret1 = gi(k0, ["Rx Data Frames Retried"]), gi(k1, ["Rx Data Frames Retried"])
                if None not in (rdf0, rdf1, rret0, rret1) and rdf1 > rdf0 and rret1 >= rret0:
                    d["rx_retry_pct"] = round(pct(rret1 - rret0, rdf1 - rdf0), 1)
                vo0, vo1 = gi(k0, ["Tx WMM [VO] Dropped"]), gi(k1, ["Tx WMM [VO] Dropped"])
                be0, be1 = gi(k0, ["Tx WMM [BE] Dropped"]), gi(k1, ["Tx WMM [BE] Dropped"])
                ps0, ps1 = gi(k0, ["Tx Powersave Queue Timeouts"]), gi(k1, ["Tx Powersave Queue Timeouts"])
                d["wmm_drops"] = max(0, (vo1 or 0) - (vo0 or 0)) + max(0, (be1 or 0) - (be0 or 0))
                d["ps_timeouts"] = max(0, (ps1 or 0) - (ps0 or 0))
                e["victim"] = d
            else:
                e.setdefault("peers", {})[mac] = d
        series.append(e)
    tv["series"] = series

    # 终端射频与双向链路物理证据（仅基于窗口增量与交叉验证，不做单指标误判）
    self_sig = []
    if (rec.get("ack_snr_min") is not None and rec["ack_snr_min"] >= 25
            and ((rec.get("rx_retry_rate_pct") is not None and rec["rx_retry_rate_pct"] >= 15 and rec.get("rx_retry_sample_sufficient"))
                 or (rec.get("rx_rate_end") is not None and rec["rx_rate_end"] <= 24 and (rec.get("rx_pkts") or 0) >= 20))):
        self_sig.append("疑似上下行功率非对称（ACK SNR>=%sdB 良好但上行重传=%s%%/速率=%sMbps，AP EIRP=%s dBm）"
                        % (rec["ack_snr_min"], rec.get("rx_retry_rate_pct"), rec.get("rx_rate_end"), pr.get("eirp")))
    if rec.get("ack_snr_min") is not None and rec["ack_snr_min"] <= 18:
        self_sig.append("ACK SNR 最低 %s dB（弱信号）" % rec["ack_snr_min"])
    mcs = rec.get("mcs") or {}
    if (mcs.get("source") == "window_delta" and (mcs.get("total") or 0) >= MIN_RETRY_PKTS
            and (mcs.get("low_pct") or 0) >= 20.0):
        self_sig.append("窗口内 MCS 降速：低阶 MCS 0–3 占比 %.1f%%（主落点 MCS%s，样本 %d 帧，频段 %s）"
                        % (mcs["low_pct"], mcs.get("dominant"), mcs["total"], pr.get("band") or "?"))
    if rec.get("tx_rate_min") is not None and rec["tx_rate_min"] <= 100 and (rec.get("tx_pkts") or 0) >= MIN_RETRY_PKTS:
        self_sig.append("下行 PHY 最低跌至 %s Mbps（样本 %d 包）" % (rec["tx_rate_min"], rec["tx_pkts"]))
    if rec.get("rx_rate_end") is not None and rec["rx_rate_end"] <= 24 and (rec.get("rx_pkts") or 0) >= MIN_RETRY_PKTS:
        self_sig.append("上行 PHY 仅 %s Mbps（样本 %d 包）" % (rec["rx_rate_end"], rec["rx_pkts"]))
    if rec.get("retry_rate_pct") is not None and rec["retry_rate_pct"] >= 10 and rec.get("retry_sample_sufficient"):
        self_sig.append("下行重传率 %.1f%%（样本 %d 包）" % (rec["retry_rate_pct"], rec["tx_pkts"]))
    if rec.get("rx_retry_rate_pct") is not None and rec["rx_retry_rate_pct"] >= 15 and rec.get("rx_retry_sample_sufficient"):
        self_sig.append("上行重传率 %.1f%%（样本 %d 帧）" % (rec["rx_retry_rate_pct"], rec["rx_data_frames"]))
    if (rec.get("ps_timeouts") or 0) > 0:
        self_sig.append("省电队列超时 %d 次" % rec["ps_timeouts"])
    if (rec.get("wmm_vo_drops") or 0) > 0 or (rec.get("wmm_be_drops") or 0) >= 10:
        self_sig.append("WMM 队列丢包 VO=%d/BE=%d" % (rec["wmm_vo_drops"], rec["wmm_be_drops"]))
    tv["self_signal_flags"] = self_sig

    attr, note = _classify_airtime_attribution(pr, min_airtime_pct)
    tv["attribution"] = attr
    suspects = [p["mac"] for p in tv["same_radio_peers"]
                if (p.get("airtime_pct_of_window") or 0) >= min_airtime_pct
                or (p.get("peak_round_airtime_pct") or 0) >= 10.0]
    if attr in ("INTERNAL_CONTENTION", "MIXED_CONGESTION"):
        tv["suspects"] = suspects
        if suspects:
            note += " 同 radio 重点嫌疑人: %s。" % ", ".join(suspects[:5])
    if (rv.get("channel_changes") or 0) > 0:
        note += " 采样期间发生 %d 次信道切换！" % rv["channel_changes"]
    if self_sig:
        note += " 终端射频线索: " + "；".join(self_sig) + "。"
    tv["note"] = note
    return tv


def _correlate_events(events, snaps, tv, radio_info, ping_probe=None):
    if not events or not snaps:
        return []
    series = (tv or {}).get("series") or []
    psamples = (ping_probe or {}).get("samples") or []
    out = []
    for ev in events:
        ets = ev.get("ts")
        if ets is None:
            continue
        nearest, best_diff = None, 1e9
        for e in series:
            diff = abs((e.get("ts") or 0) - ets)
            if diff < best_diff:
                best_diff, nearest = diff, e
        p_near, p_diff = None, 1e9
        for ps in psamples:
            d = abs((ps.get("ts") or 0) - ets)
            if d < p_diff and d <= 5.0:
                p_diff, p_near = d, ps
        rec = {"ts": ets, "iso": ev.get("iso"), "label": ev.get("label") or "游戏卡顿",
               "nearest_round": nearest["round"] if nearest else None,
               "offset_s": round(best_diff, 1) if nearest else None}
        snap_d = {}
        if nearest:
            vd = nearest.get("victim") or {}
            snap_d.update({
                "radio_busy_1s": nearest.get("radio_busy_1s"),
                "radio_microburst_max": nearest.get("radio_microburst_max"),
                "victim_health": vd.get("health_c"), "victim_snr": vd.get("ack_snr"),
                "victim_tx_retry_pct": vd.get("tx_retry_pct"),
                "victim_rx_retry_pct": vd.get("rx_retry_pct"),
                "victim_wmm_drops": vd.get("wmm_drops"),
                "victim_ps_timeouts": vd.get("ps_timeouts"),
            })
        if p_near:
            ac_ms, cli_ms = p_near.get("ac_ms"), p_near.get("client_ms")
            snap_d["ping_ac_ms"] = ac_ms
            snap_d["ping_client_ms"] = cli_ms
            if cli_ms is not None and ac_ms is not None:
                snap_d["ping_wifi_delta_ms"] = round(max(0.0, cli_ms - ac_ms), 2)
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
            "scope": "MM 只读查看（无配置变更）",
            "risk": "无（纯只读命令，因无 MM 地址无法自动采集）",
            "enable_hint": "登录 MM 执行: show airmatch debug optimization / show airmatch diag feasibility",
            "rollback_hint": "无需回滚",
        })
    return guide


def _status_badge(st):
    return {"ISSUE": "强证据", "WARN": "疑似异常", "OK": "已排除", "UNKNOWN": "证据缺失"}.get(st, st)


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
               "phy": None, "band": None, "role": None, "aaa_profile": None,
               "auth_type": None, "vlan": None}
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
                ctx["band"] = "5GHz" if "5G" in ctx["phy"] else ("2.4GHz" if "2.4" in ctx["phy"] else None)
        tr = (cmds.get("trail_info") or {}).get("tables") or {}
        for cti in (tr.get("Client Trail Info") or []) + (tr.get("Mobility Trail") or []):
            if cti.get("VLAN") and not ctx["vlan"]:
                ctx["vlan"] = str(cti.get("VLAN")).strip()
        if not ctx["auth_type"]:
            arows = (cmds.get("auth_tracebuf") or {}).get("rows") or []
            if any("open system" in json.dumps(x, ensure_ascii=False).lower() for x in arows):
                ctx["auth_type"] = "Open"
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
            rows.append({"stage": "终端证据", "host": (cmds["datapath_sessions"].get("host") or uhost), "cmd": cmds["datapath_sessions"].get("cmd") or "show datapath session table", "status": "ok", "count": 2, "avg_ms": 0.0, "note": "D/Y 会话定界"})
        rows.append({"stage": "终端证据", "host": host, "cmd": "show ap client trail-info %s" % vmac, "status": "ok", "count": 2, "avg_ms": 0.0, "note": ""})
        rows.append({"stage": "终端证据", "host": host, "cmd": "show auth-tracebuf mac %s" % vmac, "status": "ok", "count": 2, "avg_ms": 0.0, "note": ""})
    return rows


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


def _build_diagnosis_6d(o):
    """6 维全栈实证定界引擎（v3.1.0：三级证据分级 + 双路延迟融合 + 严谨置信度）。"""
    meta = o.get("meta") or {}
    tv = o.get("target_victim")
    ce = o.get("client_evidence") or {}
    dp = o.get("datapath_summary") or {}
    pp = o.get("ping_summary") or {}
    bl = meta.get("blacklist") or {}
    rr = meta.get("role_rights") or {}
    aaa = meta.get("aaa_servers") or {}
    clu = meta.get("cluster_health") or {}
    ko = meta.get("ap_kickout_logs") or {}
    af = meta.get("ap_assoc_failures") or {}
    rad = meta.get("ap_radar_logs") or {}
    gs = meta.get("ap_gre_system") or {}
    gs_end = meta.get("ap_gre_system_end") or {}
    apc = meta.get("ap_counters") or {}
    missing_deep = []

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
        lines = [l for l in (rad_d.get("lines") or [])
                 if not re.match(r"^(the\s+latest\s+\d+\s+radar|no\s+radar|radar\s+event\s+log|[-=\s]+$)", str(l).strip(), re.I)]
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

    # ---- 1. 接入与认证维 ----
    d1_f, d1_m, d1_s = [], [], "OK"
    if meta.get("l2_only_dhcp_fault"):
        d1_s = "WARN"
        d1_f.append("疑似 L2/L3 分离：终端在 L2 station-table 已关联，但 L3 user-table 暂未查到 IP，需复核 DHCP 租约/认证进度/IPv6-only/两表采样时间差。")
    if bl.get("blacklisted"):
        d1_s = "ISSUE"
        d1_f.append("强证据黑名单拦截：终端命中 show ap blacklist-clients，将被拒绝接入或踢下线。")
    ctx = o.get("client_context") or {}
    is_open_non_radius = (
        aaa.get("applicable") is False
        or (ctx.get("auth_type") or "").lower() in ("open", "none", "open system")
    )
    real_oos = [] if is_open_non_radius else _real_aaa_oos(aaa)
    if real_oos:
        d1_s = "ISSUE"
        d1_f.append("强证据认证服务器异常：终端绑定的 RADIUS/AAA 组检出 %d 个 Out-of-Service 服务器！" % len(real_oos))
    if ce.get("has_ipv4") is False:
        d1_s = "ISSUE" if d1_s == "ISSUE" else "WARN"
        d1_f.append("疑似未获取 IPv4：用户表仅见 fe80:: 或 0.0.0.0，需复核 DHCP 租约或是否为 IPv6-only 终端。")
    abn_d = ce.get("abnormal_window_deauths") or []
    if len(abn_d) >= 2:
        d1_s = "ISSUE"
        d1_f.append("窗口内发生 %d 次非休眠 Deauth（%s）。" % (len(abn_d), ", ".join(sorted({x["reason"] for x in abn_d}))))
    elif len(abn_d) == 1:
        d1_s = "ISSUE" if d1_s == "ISSUE" else "WARN"
        d1_f.append("窗口内发生 1 次非休眠 Deauth（%s @ %s），需结合卡顿时间轴复核。"
                    % (abn_d[0].get("reason"), abn_d[0].get("ts")))
    if (ko.get("victim_rows") or ko.get("victim_lines")):
        d1_s = "ISSUE"
        d1_f.append("AP kickout 日志命中该终端 %d 条踢出记录（ClientMatch/弱信号等）。"
                    % (len(ko.get("victim_rows") or []) + len(ko.get("victim_lines") or [])))
    if af.get("victim_rows"):
        d1_s = "ISSUE"
        d1_f.append("AP 关联失败日志命中该终端 %d 条拒绝记录。" % len(af["victim_rows"]))
    wro = ce.get("window_roams") or []
    if len(wro) >= 3:
        d1_s = "ISSUE"
        d1_f.append("窗口内高频漫游 %d 次，易导致实时业务瞬断。" % len(wro))
    elif len(wro) >= 1 and d1_s == "OK":
        d1_s = "WARN"
        d1_f.append("窗口内发生 %d 次漫游切换（最近 -> %s），需结合卡顿打点复核。"
                    % (len(wro), wro[-1].get("ap") or wro[-1].get("bssid")))
    if ce:
        a_end = (ce.get("end") or {}).get("auth") or {}
        if not (a_end.get("rows") or []):
            d1_m.append("auth-tracebuf 无匹配记录")
            missing_deep.append("auth_tracebuf")
        mf_end = (ce.get("end") or {}).get("mgmt") or {}
        if not (mf_end.get("rows") or []):
            d1_m.append("mgmt-frames 未使能")
            missing_deep.append("mgmt_frames")
    if not d1_f:
        if is_open_non_radius:
            d1_f.append("L2/L3 关联正常、无黑名单、无异常 Deauth/踢出（Open/非外部RADIUS接入，已清洗跳过无关 RADIUS 组）。")
        else:
            d1_f.append("L2/L3 关联正常、无黑名单、无异常 Deauth/踢出，AAA 认证服务正常。")

    # ---- 2. 终端射频与端到端延迟维 ----
    d2_f, d2_m, d2_s = [], [], "OK"
    if tv and tv.get("record"):
        rec = tv["record"]
        flags = tv.get("self_signal_flags") or []
        mcs = rec.get("mcs") or {}
        if flags:
            severe = (
                (rec.get("ack_snr_min") is not None and rec["ack_snr_min"] <= 15)
                or (rec.get("retry_rate_pct") is not None and rec["retry_rate_pct"] >= 15 and rec.get("retry_sample_sufficient"))
                or (rec.get("rx_retry_rate_pct") is not None and rec["rx_retry_rate_pct"] >= 20 and rec.get("rx_retry_sample_sufficient"))
                or (rec.get("ps_timeouts") or 0) > 0
                or (rec.get("wmm_vo_drops") or 0) > 0
                or (mcs.get("source") == "window_delta" and (mcs.get("total") or 0) >= MIN_RETRY_PKTS and (mcs.get("low_pct") or 0) >= 35.0)
            )
            d2_s = "ISSUE" if severe else "WARN"
            d2_f.extend(flags)
        else:
            mcs_txt = ("，窗口主落点 MCS%s（高阶占比 %.0f%%，样本 %d 帧）"
                       % (mcs["dominant"], mcs["high_pct"], mcs["total"])) if (
                           mcs.get("source") == "window_delta" and mcs.get("total")) else ""
            d2_f.append("终端 SNR(%s dB)、上下行速率(%s/%s Mbps)与重传均正常%s。" % (
                rec.get("ack_snr_end"), rec.get("tx_rate_end"), rec.get("rx_rate_end"), mcs_txt))
        if pp.get("available"):
            cs = pp.get("client") or {}
            acs = pp.get("ac") or {}
            ac_loss = acs.get("loss_pct") if acs.get("loss_pct") is not None else 0.0
            if pp.get("icmp_blocked"):
                d2_m.append("终端 %s 禁 Ping(ICMP 无响应)，未测得无线端到端 RTT" % pp.get("victim_ip"))
            elif cs.get("recv", 0) >= 3 and ac_loss < 1.0:
                wd_p95 = pp.get("wifi_delta_p95_ms") or 0.0
                c_loss = cs.get("loss_pct") or 0.0
                c_jit = cs.get("jitter_ms") or 0.0
                if wd_p95 >= 50.0 or c_loss >= 5.0:
                    d2_s = "ISSUE"
                    d2_f.insert(0, "强证据无线端到端劣化：有线至 AC 正常(丢包%.1f%%)，但终端无线附加 P95 延迟 %.1fms、抖动 %.1fms、丢包 %.1f%%（样本 %d 包）。"
                                % (ac_loss, wd_p95, c_jit, c_loss, cs.get("sent", 0)))
                elif wd_p95 >= 25.0 or c_jit >= 15.0 or c_loss >= 2.0:
                    d2_s = "ISSUE" if d2_s == "ISSUE" else "WARN"
                    d2_f.append("疑似无线端到端波动：终端无线附加 P95 延迟 %.1fms、抖动 %.1fms、丢包 %.1f%%（AC 基线均值 %sms）。"
                                % (wd_p95, c_jit, c_loss, acs.get("avg_ms")))
                else:
                    d2_f.append("双路 Ping 实测正常：终端均值 %sms / P95 %sms / 抖动 %sms / 丢包 %s%%（无线附加 P95=%sms）。"
                                % (cs.get("avg_ms"), cs.get("p95_ms"), cs.get("jitter_ms"),
                                   cs.get("loss_pct"), pp.get("wifi_delta_p95_ms")))
    else:
        d2_s = "UNKNOWN"
        d2_m.append("未指定在线终端，无单终端射频与延迟画像。")

    # ---- 3. 空口微突发与干扰维 ----
    d3_f, d3_m, d3_s = [], [], "OK"
    rd = tv.get("radio") if (tv and tv.get("radio") not in (None, "None")) else (o.get("verdict") or {}).get("busiest_radio")
    pr = (o.get("per_radio") or {}).get(str(rd)) if rd is not None else None
    rv = (o.get("radio") or {}).get(str(rd)) if rd is not None else None
    if pr and rv:
        attr, attr_note = _classify_airtime_attribution(pr)
        if tv and tv.get("attribution"):
            attr = tv["attribution"]
        if attr in ("EXTERNAL_CONGESTION", "INTERNAL_CONTENTION", "MIXED_CONGESTION"):
            d3_s = "ISSUE"
            d3_f.append("空口归因=%s：%s" % (attr, attr_note))
        else:
            d3_f.append("r%s 空口正常：%s" % (rd, attr_note))
        if (rv.get("channel_changes") or 0) > 0:
            d3_s = "ISSUE"
            d3_f.append("窗口内发生 %d 次信道切换（DFS/ARM 调频会引发数秒断流）。" % rv["channel_changes"])
        real_rad_cnt = _real_radar_count(rad)
        if real_rad_cnt > 0 and not (ctx.get("band") or "").startswith("2.4"):
            if (rv.get("channel_changes") or 0) > 0:
                d3_f.append("AP 雷达日志检出 %d 条 DFS 事件，且窗口内同步发生信道切换。" % real_rad_cnt)
            else:
                d3_s = "ISSUE" if d3_s == "ISSUE" else "WARN"
                d3_f.append("AP 雷达日志存在 %d 条历史 DFS 记录（本次采样窗口未发生信道切换，仅作历史参考）。" % real_rad_cnt)
        if (rv.get("radio_resets") or 0) > 0:
            d3_s = "ISSUE"
            d3_f.append("窗口内发生 %d 次 Radio Reset！" % rv["radio_resets"])
        if pr.get("missing_station_stats_clients"):
            d3_m.append("%d 台活跃终端 client-stats 为 0 字节，已用 AP 级 airtime 兜底。" % len(pr["missing_station_stats_clients"]))
        cc_key = "cochannel_24g" if (pr.get("band") or "").startswith("2.4") else "cochannel_5g"
        cc_r = ((o.get(cc_key) or {}).get("radios") or {}).get(str(rd))
        if cc_r and cc_r.get("n_strong_fresh", 0) > 0:
            d3_f.append("扫描到 %d 个强信号新鲜同频邻居 AP（RSSI >= -70 dBm）。" % cc_r["n_strong_fresh"])
            if attr == "EXTERNAL_CONGESTION":
                missing_deep.append("airmatch")
    else:
        d3_s = "UNKNOWN"
        d3_m.append("缺少所在 radio 空口数据。")

    # ---- 4. AP 硬件与隧道维 ----
    d4_f, d4_m, d4_s = [], [], "OK"
    gre_d = _gre_window_delta(gs, gs_end)
    syss = gs.get("system") or {}
    if gre_d.get("available"):
        if gre_d["mode"] == "window_delta":
            if gre_d["deltas"]:
                d4_s = "WARN"
                d4_f.append("窗口内 AP GRE 隧道丢包/分片计数新增：%s。"
                            % ", ".join("%s=+%s" % (k, v) for k, v in list(gre_d["deltas"].items())[:5]))
            else:
                d4_f.append("采样窗口内 AP GRE 隧道无新增丢包或分片。")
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
            d4_f.insert(0, "强证据有线口降速：AP 以太网口协商为 10/100Mbps 或半双工！")
        elif load_1 is not None and load_1 >= 4.0:
            d4_s = "WARN" if d4_s == "OK" else d4_s
            d4_f.append("AP CPU 负载偏高（Load 1m=%.2f，内存占用 %s%%）。" % (load_1, mem_p if mem_p is not None else "?"))
        else:
            extra = ("（内存 %s%%，Load %s）" % (mem_p, load_1)) if (mem_p is not None and load_1 is not None) else ""
            d4_f.append("AP 系统状态与有线口协商正常%s。" % extra)
    else:
        d4_m.append("未获取到 AP system-status")
    if not d4_f and not apc.get("available"):
        d4_s = "UNKNOWN"

    # ---- 5. Cluster 与策略防火墙维 ----
    d5_f, d5_m, d5_s = [], [], "OK"
    if dp.get("available") and dp.get("deny_count", 0) > 0:
        if dp.get("persisted_deny", 0) > 0 or dp.get("deny_count", 0) >= 3:
            d5_s = "ISSUE"
            d5_f.append("强证据 AC 防火墙拦截：datapath session 检出 %d 条 D(Deny) 丢弃会话（首末持续命中 %d 条），请核查 Role ACL！"
                        % (dp["deny_count"], dp.get("persisted_deny", 0)))
        else:
            d5_s = "WARN"
            d5_f.append("疑似 AC 防火墙拦截：单次快照检出 %d 条 D(Deny) 会话，需复核目标端口是否与卡顿业务相关。" % dp["deny_count"])
    if clu.get("failed_vlans"):
        d5_s = "ISSUE"
        d5_f.append("强证据 Cluster VLAN 探针失败（%d 条），跨节点漫游/转发可能黑洞丢包！" % len(clu["failed_vlans"]))
    elif clu.get("l3_only_nodes"):
        d5_s = "WARN" if d5_s == "OK" else d5_s
        d5_f.append("Cluster 存在 L3-connected 节点（非 L2-connected），热备与跨节点 VLAN 连通性受限。")
    if _real_bw_contract(rr):
        d5_s = "WARN" if d5_s == "OK" else d5_s
        d5_f.append("终端角色 %s 命中带宽限速/合约规则。" % rr.get("role"))
    if not d5_f:
        if dp.get("available") or clu.get("available") or rr.get("available"):
            d5_f.append("无 AC 防火墙 D 拦截、无角色限速、Cluster 状态正常。")
        else:
            d5_s = "UNKNOWN"
            d5_m.append("未采集到 datapath session / Cluster / Role 策略。")

    # ---- 6. 上游网络定界维 ----
    d6_f, d6_m, d6_s = [], [], "OK"
    if dp.get("available"):
        if dp.get("nosyn_count", 0) > 0:
            if dp.get("persisted_nosyn", 0) > 0 or dp.get("nosyn_count", 0) >= 3:
                d6_s = "ISSUE"
                d6_f.append("强证据上游无回包：datapath session 检出 %d 条 Y(No-SYN) 会话（首末持续命中 %d 条，上游/防火墙/对端未回 SYN）！"
                            % (dp["nosyn_count"], dp.get("persisted_nosyn", 0)))
            else:
                d6_s = "WARN"
                d6_f.append("疑似上游无回包：单次快照检出 %d 条 Y(No-SYN) 半开会话，需复核是否为正常短连/探测或上游丢包。" % dp["nosyn_count"])
        elif dp.get("total_sessions", 0) > 0:
            d6_f.append("已检查 %d 条活跃会话，未见 Y(No-SYN) 上游黑洞。" % dp["total_sessions"])
        else:
            d6_s = "UNKNOWN"
            d6_m.append("未捕获到活跃 datapath 会话（采样瞬间无活跃流或设备返回为空），无法对上游作 Y 标志定界。")
    else:
        d6_s = "UNKNOWN"
        d6_m.append("未获取到终端 datapath session（无有效 IPv4 或命令受限）。")
    if pp.get("available") and pp.get("ac"):
        acs = pp["ac"]
        if (acs.get("loss_pct") or 0) >= 2.0 or (acs.get("p95_ms") or 0) >= 50.0:
            d6_s = "ISSUE" if (acs.get("loss_pct") or 0) >= 5.0 else ("ISSUE" if d6_s == "ISSUE" else "WARN")
            d6_f.append("有线管理路径至 AC(%s) 存在延迟/丢包：P95=%sms、丢包=%s%%，提示有线/核心网波动。"
                        % (pp.get("ac_host"), acs.get("p95_ms"), acs.get("loss_pct")))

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

    unknown_cnt = sum(1 for x in dims.values() if x["status"] == "UNKNOWN")
    if d1_s == "ISSUE":
        primary, headline, conf = "ACCESS", d1_f[0], "HIGH"
    elif d5_s == "ISSUE":
        primary, headline, conf = "POLICY_UPSTREAM", d5_f[0], "HIGH"
    elif d6_s == "ISSUE" and d3_s != "ISSUE" and d2_s != "ISSUE":
        primary, headline, conf = "UPSTREAM", d6_f[0], "HIGH"
    elif d4_s == "ISSUE":
        primary, headline, conf = "AP_TUNNEL", d4_f[0], "HIGH"
    elif d3_s == "ISSUE":
        attr = (tv.get("attribution") if tv else None) or (_classify_airtime_attribution(pr)[0] if pr else "CONGESTION")
        lmap = {"EXTERNAL_CONGESTION": "外部同频/微突发方向主导",
                "INTERNAL_CONTENTION": "同 AP 内部客户端争用方向主导",
                "MIXED_CONGESTION": "空口内外混合拥塞"}
        primary = "AIRTIME"
        headline = "空口与信道层异常（%s）" % lmap.get(attr, attr)
        conf = "HIGH" if not d3_m else "MEDIUM"
    elif d2_s == "ISSUE":
        primary, headline, conf = "CLIENT_RF", d2_f[0], "HIGH"
    elif d6_s == "ISSUE":
        primary, headline, conf = "UPSTREAM", d6_f[0], "HIGH"
    elif any(x["status"] == "WARN" for x in dims.values()):
        wk, wv = next((k, v) for k, v in dims.items() if v["status"] == "WARN")
        primary = dim_to_layer.get(wk, "CLIENT_RF")
        headline = "%s疑似异常：%s" % (wv["name"], wv["findings"][0])
        conf = "MEDIUM"
    elif unknown_cnt >= 4 or (d1_s == "UNKNOWN" and d3_s == "UNKNOWN"):
        primary, headline, conf = "INSUFFICIENT_DATA", "核心维度证据缺失（%d/6 维缺失），无法给出排除结论" % unknown_cnt, "LOW"
    elif unknown_cnt >= 2:
        primary = "CLEAN"
        headline = "已采集核心无线维未见异常，但另有 %d/6 维证据缺失，请结合上游/缺失维复核" % unknown_cnt
        conf = "MEDIUM"
    else:
        primary, headline, conf = "CLEAN", "无线 6 维实证均未见异常，无线侧基本排除，请向出口/游戏服务器方向定界", "HIGH"

    return {
        "primary_layer": primary, "headline": headline, "confidence": conf,
        "layers": dims,
        "mm_manual_guide": _mm_manual_guide(sorted(set(missing_deep))),
    }


def find_recent_ap(offline_data, max_age_s=86400):
    now = time.time()
    ref_year = int(time.strftime("%Y"))
    best_ap, best_ts, fallback_ap = None, -1.0, None
    for host, h in (offline_data.get("per_host") or {}).items():
        if h.get("error"):
            continue
        off_s = (h.get("clock") or {}).get("clock_offset_s") or 0.0
        tr = (h.get("trail_info") or {}).get("tables") or {}
        for cti in tr.get("Client Trail Info") or []:
            if cti.get("AP-name") and not fallback_ap:
                fallback_ap = cti.get("AP-name")
        for r in tr.get("Mobility Trail") or []:
            ap = (r.get("AP-name") or "").strip()
            if not ap:
                continue
            ep = _trail_ts(r.get("Timestamp"), ref_year, now, clock_offset_s=off_s)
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
    for f in o1.get("findings") or []:
        if f not in l1["findings"]:
            l1["findings"].insert(0, f)
    if o1.get("status") == "ISSUE":
        diag["primary_layer"] = "ACCESS"
        diag["headline"] = off_diag.get("headline") or diag["headline"]
        diag["confidence"] = "HIGH"


def analyze_offline(offline_data, locate_data=None):
    mac = offline_data.get("mac")
    per_host = offline_data.get("per_host") or {}
    all_deauths, all_roams, all_auths, all_ulogs, bl_hits = [], [], [], [], []
    oos_aaa, failed_vlans = [], []
    last_ap = None
    for host, h in per_host.items():
        if h.get("error"):
            continue
        tr = (h.get("trail_info") or {}).get("tables") or {}
        for cti in tr.get("Client Trail Info") or []:
            if cti.get("AP-name") and not last_ap:
                last_ap = cti.get("AP-name")
        for d in tr.get("Deauth Reason") or []:
            all_deauths.append({"host": host, "ts": d.get("Timestamp"), "reason": d.get("Reason")})
        for r in tr.get("Mobility Trail") or []:
            all_roams.append({"host": host, "ts": r.get("Timestamp"), "ap": r.get("AP-name"), "bssid": r.get("BSSID")})
        for a in (h.get("auth_tracebuf") or {}).get("rows") or []:
            all_auths.append({"host": host, "row": a})
        for u in (h.get("user_log") or {}).get("rows") or []:
            all_ulogs.append({"host": host, "row": u})
        if (h.get("blacklist") or {}).get("blacklisted"):
            bl_hits.append({"host": host, "rows": h["blacklist"].get("rows") or []})
        oos_aaa.extend((h.get("aaa_servers") or {}).get("out_of_service") or [])
        failed_vlans.extend((h.get("cluster_health") or {}).get("failed_vlans") or [])

    abnormal_deauths = [d for d in all_deauths if "dormant" not in (d.get("reason") or "").lower()]
    reason_hist = {}
    for d in all_deauths:
        reason_hist[d["reason"]] = reason_hist.get(d["reason"], 0) + 1

    l1_f, l1_m, missing_deep, l1_s = [], [], [], "WARN"
    if bl_hits:
        l1_s = "ISSUE"
        l1_f.append("实锤黑名单拦截：终端在 %s 命中黑名单！" % ", ".join(x["host"] for x in bl_hits))
    if oos_aaa:
        l1_s = "ISSUE"
        l1_f.append("实锤 AAA 认证服务器异常：%d 个服务器处于 Out-of-Service！" % len(oos_aaa))
    if abnormal_deauths:
        l1_s = "ISSUE"
        l1_f.append("历史记录检出 %d 条非休眠 Deauth（最近：%s @ %s）。"
                    % (len(abnormal_deauths), abnormal_deauths[0]["reason"], abnormal_deauths[0]["ts"]))
    elif all_deauths:
        l1_f.append("历史 Deauth 共 %d 条，均为 Dormant STA Del（正常休眠老化）。" % len(all_deauths))
    else:
        l1_m.append("各 AC trail-info 均无历史记录（可能从未接入或随机 MAC）。")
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
        ("Cluster 检出失败 VLAN 探针" if failed_vlans else "终端当前离线，历史记录仅见正常休眠或认证日志为空")
    )
    return {
        "offline_mode": True,
        "meta": {"victim_mac": mac, "hosts": offline_data.get("hosts") or [],
                 "started": offline_data.get("iso"), "ap": last_ap},
        "window_s": 0, "rounds": 0, "radio": {}, "per_radio": {}, "clients": [],
        "datapath_summary": {"available": False, "deny_count": 0, "nosyn_count": 0,
                             "deny_samples": [], "nosyn_samples": [], "total_sessions": 0},
        "verdict": {"conclusion": "OFFLINE_ANALYSIS", "statement": headline,
                    "own_airtime_pct_of_window": 0, "max_channel_busy_avg_pct": 0,
                    "external_busy_pct": None, "hogs": [],
                    "hog_share_threshold_pct": 30, "min_airtime_pct_of_window": 1},
        "target_victim": {"mac": mac, "status": "OFFLINE", "attribution": "INSUFFICIENT_DATA",
                          "note": headline, "last_ap": last_ap},
        "offline_evidence": {
            "per_host": per_host, "deauths": all_deauths[:40],
            "abnormal_deauths": abnormal_deauths[:20], "deauth_reason_hist": reason_hist,
            "roams": all_roams[:40], "auth_rows": all_auths[:50], "user_logs": all_ulogs[:50],
            "blacklist_hits": bl_hits, "last_ap": last_ap,
        },
        "diagnosis": {
            "primary_layer": "ACCESS" if l1_s == "ISSUE" else ("POLICY_UPSTREAM" if failed_vlans else "INSUFFICIENT_DATA"),
            "headline": headline,
            "confidence": "HIGH" if (l1_s == "ISSUE" or failed_vlans) else "LOW",
            "layers": {
                "access_auth": {"name": "1. 接入与认证", "status": l1_s, "badge": _status_badge(l1_s), "findings": l1_f, "missing": l1_m},
                "client_rf": {"name": "2. 终端射频与功率", "status": "UNKNOWN", "badge": "证据缺失", "findings": [], "missing": ["终端当前不在线"]},
                "airtime_rf": {"name": "3. 空口与微突发", "status": "UNKNOWN", "badge": "证据缺失", "findings": [], "missing": ["未执行多轮空口采样"]},
                "ap_tunnel": {"name": "4. AP 硬件与隧道", "status": "UNKNOWN", "badge": "证据缺失", "findings": [], "missing": ["终端不在线"]},
                "cluster_policy": {"name": "5. Cluster 与策略", "status": l5_s, "badge": _status_badge(l5_s), "findings": l5_f, "missing": [] if l5_f else ["未采集"]},
                "upstream_net": {"name": "6. 上游网络定界", "status": "UNKNOWN", "badge": "证据缺失", "findings": [], "missing": ["终端无在线会话"]},
            },
            "mm_manual_guide": _mm_manual_guide(sorted(set(missing_deep))),
        },
    }


def render(o, verbose=True):
    L = ["=" * 78, "Aruba AOS8 全栈 6 维实证无线取证报告 (v3.1.0)", "=" * 78]
    m = o.get("meta") or {}
    L.append("控制器 : %s:%s  |  AP: %s  |  采样: %d 轮 (%.1fs)" % (
        m.get("host"), m.get("port"), m.get("ap"), o.get("rounds", 0), o.get("window_s", 0)))
    diag = o.get("diagnosis") or {}
    if diag:
        L.append("\n[主定界] %s (主维=%s 置信度=%s)" % (
            diag.get("headline"), diag.get("primary_layer"), diag.get("confidence")))
        for lv in (diag.get("layers") or {}).values():
            L.append("  * %-14s [%s] %s" % (
                lv["name"], lv.get("badge", lv["status"]),
                "；".join(lv["findings"] or lv["missing"])))
    L.append("=" * 78)
    return "\n".join(L)


def main():
    ap = argparse.ArgumentParser(description="Aruba AOS8 全栈 6 维归因分析")
    ap.add_argument("--input", required=True)
    ap.add_argument("--hog-share", type=float, default=30.0)
    ap.add_argument("--min-airtime-pct", type=float, default=1.0)
    ap.add_argument("--victim-mac", default="")
    ap.add_argument("--json", default="")
    a = ap.parse_args()
    o = analyze(a.input, a.hog_share, a.min_airtime_pct, victim_mac=a.victim_mac or None)
    print(render(o))
    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump(o, f, ensure_ascii=False, indent=1)
        print("\n-> %s" % a.json)
    return 0


if __name__ == "__main__":
    sys.exit(main())
