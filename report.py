#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把 analyze.py (v3.1.0 全栈 6 维) 的结果渲染成交付物：Excel(多 sheet) + 单文件自包含 HTML。

支持在线多轮采样分析、双路 Ping 端到端延迟/抖动/丢包实测、离线连接故障分析(offline_mode)。
HTML 铁律：inline CSS/JS，零外部依赖，Aruba Central 浅色视觉，SVG 严格不出轴。
"""
import argparse
import html
import json
import sys


def _status_sym(st):
    return {"ISSUE": "◆ 强证据", "WARN": "▲ 疑似异常", "OK": "● 已排除", "UNKNOWN": "○ 证据缺失"}.get(st, st)


# ---------------------------------------------------------------------------
# Excel
# ---------------------------------------------------------------------------
def write_excel(o, path):
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment
    from openpyxl.utils import get_column_letter

    wb = Workbook()
    hfill = PatternFill("solid", fgColor="1F3864")
    hfont = Font(bold=True, color="FFFFFF", size=10)
    warn = PatternFill("solid", fgColor="FCE4D6")

    def sheet(name, headers, rows, widths=None, hl=None):
        ws = wb.create_sheet(name)
        ws.append(headers)
        for c in range(1, len(headers) + 1):
            cell = ws.cell(row=1, column=c)
            cell.fill = hfill
            cell.font = hfont
            cell.alignment = Alignment(horizontal="center", vertical="center",
                                       wrap_text=True)
        for r in rows:
            ws.append(r)
        for i, w in enumerate(widths or [16] * len(headers), start=1):
            ws.column_dimensions[get_column_letter(i)].width = w
        ws.freeze_panes = "A2"
        if hl:
            for ri in hl:
                for c in range(1, len(headers) + 1):
                    ws.cell(row=ri + 2, column=c).fill = warn
        return ws

    wb.remove(wb.active)

    # ---- summary & 6 维全栈定界 ----
    m = o.get("meta") or {}
    v = o.get("verdict") or {}
    diag = o.get("diagnosis") or {}
    dp = o.get("datapath_summary") or {}
    pp = o.get("ping_summary") or {}
    env = o.get("env_info") or {}
    ping_txt = "未采集"
    if pp.get("available"):
        acs = pp.get("ac") or {}
        cs = pp.get("client") or {}
        if pp.get("icmp_blocked"):
            ping_txt = "AC均值=%sms(丢包%s%%) | 终端 %s 禁Ping(ICMP无响应)" % (
                acs.get("avg_ms"), acs.get("loss_pct"), pp.get("victim_ip"))
        elif cs.get("sent"):
            ping_txt = "AC均值=%sms(丢包%s%%) | 终端均值=%sms P95=%sms 抖动=%sms 丢包=%s%% (无线附加P95=%sms)" % (
                acs.get("avg_ms"), acs.get("loss_pct"), cs.get("avg_ms"), cs.get("p95_ms"),
                cs.get("jitter_ms"), cs.get("loss_pct"), pp.get("wifi_delta_p95_ms"))
        elif acs.get("sent"):
            ping_txt = "AC有线基线均值=%sms P95=%sms 丢包=%s%%" % (
                acs.get("avg_ms"), acs.get("p95_ms"), acs.get("loss_pct"))
    srows = [
        ["6 维全栈主定界结论", diag.get("headline", "n/a")],
        ["主故障维 / 置信度", "%s / %s" % (diag.get("primary_layer", "n/a"),
                                           diag.get("confidence", "n/a"))],
        ["", ""],
        ["控制器", "%s:%s" % (m.get("host"), m.get("port")) if m.get("host")
         else ", ".join(m.get("hosts") or [])],
        ["AC 型号 / AOS 版本 / 命令成功率", "%s / %s / %s%%" % (
            env.get("ac_model") or "—", env.get("aos_version") or "—",
            env.get("command_success_rate_pct") if env.get("command_success_rate_pct") is not None else "—")],
        ["AP", m.get("ap") or "—"],
        ["AP 型号 / Group", "%s / %s" % ((m.get("ap_info") or {}).get("type"),
                                        (m.get("ap_info") or {}).get("group"))],
        ["采样轮数", o.get("rounds", 0)],
        ["观测窗口 (s)", round(o.get("window_s", 0), 1)],
        ["", ""],
        ["双路 Ping 延迟实测 (AC有线 vs 终端无线)", ping_txt],
        ["本 AP 全部客户端合计 airtime (% of window)",
         round(v.get("own_airtime_pct_of_window") or 0, 4)],
        ["最忙 radio (r%s) Channel Busy 均值 (%%)" % v.get("busiest_radio", "?"),
         round(v.get("max_channel_busy_avg_pct") or 0, 1)],
        ["Datapath 会话 D(拦截) / Y(上游无回包)",
         "%d(持续%d) / %d(持续%d) (总活跃会话 %d)" % (
             dp.get("deny_count", 0), dp.get("persisted_deny", 0),
             dp.get("nosyn_count", 0), dp.get("persisted_nosyn", 0), dp.get("total_sessions", 0))
         if dp.get("available") else "未采集"],
        ["", ""],
        ["假设B 信道时间霸占", v.get("conclusion", "n/a")],
        ["假设B 说明", v.get("statement", "")],
    ]
    if "hypothesis_a" in v:
        srows += [
            ["假设A 下载大户", v.get("hypothesis_a", "n/a")],
            ["最大下行客户端", v.get("top_tx_client", "n/a")],
            ["其下行占比 (%)", round(v.get("top_tx_share_pct", 0), 1)],
            ["其下行吞吐 (Mbps)", round(v.get("top_tx_throughput_mbps", 0), 4)],
        ]
    srows.append(["", ""])
    for lk, lv in (diag.get("layers") or {}).items():
        srows.append(["[%s] %s" % (lv.get("badge") or lv.get("status"), lv.get("name")),
                      "；".join(lv.get("findings") or lv.get("missing") or [])])
    tv = o.get("target_victim")
    if tv:
        mcs = ((tv.get("record") or {}).get("mcs") or {})
        srows += [
            ["", ""],
            ["用户指定故障客户端", tv["mac"]],
            ["指定客户端状态 / 归因", "%s / %s" % (tv["status"], tv["attribution"])],
            ["指定客户端 MCS 主落点 / 低阶(0-3)占比",
             ("MCS%s / %.1f%% (%s, %d帧)" % (mcs["dominant"], mcs["low_pct"], mcs.get("source"), mcs["total"]))
             if mcs.get("total") else "无"],
            ["指定客户端说明", tv.get("note", "")],
        ]
    sheet("summary", ["项目", "值"], srows, [44, 76])

    # ---- radio（并列呈现 Channel Busy 均值/P95/最大 + 100ms 微突发 + 本 AP 数据空口%）----
    rr, rhl = [], []
    for i, (rd, r) in enumerate(sorted((o.get("radio") or {}).items())):
        pr = (o.get("per_radio") or {}).get(rd, {})
        if (r.get("channel_changes") or 0) > 0 or (r.get("radio_resets") or 0) > 0:
            rhl.append(i)
        rr.append([
            "r%s" % rd, r.get("band"), r.get("chan"), r.get("eirp"),
            round(r["channel_busy_1s_avg"], 1) if r.get("channel_busy_1s_avg") is not None else None,
            r.get("channel_busy_1s_p95"), r.get("channel_busy_1s_max"),
            r.get("microburst_max"), r.get("microburst_p95"), r.get("microburst_over_50_cnt"),
            r.get("noise_floor"),
            r.get("wmm_total_drops"), r.get("ps_queue_timeouts"),
            r.get("channel_changes"), r.get("radio_resets"),
            round(r.get("ap_total_airtime_pct") or 0, 3),
            pr.get("n_clients"),
            round(pr.get("effective_own_airtime_pct") or 0, 3),
        ])
    if rr:
        sheet("radio", [
            "radio", "频段", "信道", "EIRP(dBm)",
            "CH_BUSY均值%", "CH_BUSY_P95%", "CH_BUSY最大%",
            "100ms微突发峰值%", "微突发P95%", "微突发>=50次数", "噪声底",
            "WMM丢包", "省电超时", "信道切换", "Radio重置",
            "AP级空口%", "客户端数", "本AP有效空口%"], rr,
            [8, 8, 8, 10, 13, 13, 13, 15, 11, 14, 9, 10, 10, 10, 10, 12, 10, 14], rhl)

    # ---- clients（含 MCS 0-11 降速分布 / 上行重传 / 峰值空口 / WMM 丢包）----
    cr, hl = [], []
    for i, r in enumerate(o.get("clients") or []):
        mcs = r.get("mcs") or {}
        if (r.get("health_c_delta") is not None and r["health_c_delta"] <= -10) or (
                tv and r["mac"] == tv.get("mac")):
            hl.append(i)
        cr.append([
            r["mac"], ("r%s" % r["radio"]) if r.get("radio") is not None else None,
            r.get("essid"), r.get("bss_chan"), r.get("rounds_present"),
            r.get("airtime_us"),
            round(r.get("airtime_share_pct") or 0, 2),
            round(r.get("airtime_pct_of_window") or 0, 4),
            r.get("peak_round_airtime_pct"),
            round(r["tx_throughput_mbps"], 4) if r.get("tx_throughput_mbps") is not None else None,
            round(r["rx_throughput_mbps"], 4) if r.get("rx_throughput_mbps") is not None else None,
            r.get("tx_pkts"), r.get("tx_retries"),
            round(r["retry_rate_pct"], 2) if r.get("retry_rate_pct") is not None else None,
            round(r["rx_retry_rate_pct"], 2) if r.get("rx_retry_rate_pct") is not None else None,
            ("MCS%s" % mcs["dominant"]) if mcs.get("total") else None,
            mcs.get("low_pct") if mcs.get("total") else None,
            r.get("tx_rate_end"), r.get("rx_rate_end"),
            r.get("ack_snr_min"), r.get("ack_snr_end"),
            r.get("health_c_start"), r.get("health_c_end"),
            (r.get("wmm_vo_drops") or 0) + (r.get("wmm_be_drops") or 0),
            r.get("ps_timeouts"), r.get("ps_state_end"), r.get("station_error"),
        ])
    if cr:
        sheet("clients", [
            "MAC", "radio", "ESSID", "信道", "在线轮数", "airtime(us)",
            "air占比%", "占窗口%", "单轮峰值%", "下行Mbps", "上行Mbps",
            "ΔTx_Pkts", "ΔTx_Retries", "下行重传%", "上行重传%",
            "主MCS", "低阶MCS0-3%",
            "PHY_Tx", "PHY_Rx", "最低SNR", "末轮SNR", "health起", "health止",
            "WMM丢包", "省电超时", "PS状态", "station错误"], cr,
            [18, 7, 12, 8, 9, 12, 10, 10, 10, 11, 11, 10, 11, 10, 10,
             9, 12, 9, 9, 9, 9, 9, 9, 9, 9, 11, 18], hl)

    # ---- 指定受害者 + 逐轮 ----
    if tv and tv.get("record"):
        r = tv["record"]
        mcs = r.get("mcs") or {}
        tr = [
            ["MAC", tv["mac"]],
            ["状态 / 归因", "%s / %s" % (tv["status"], tv["attribution"])],
            ["说明", tv.get("note", "")],
            ["自身射频/功率/队列异常", "；".join(tv.get("self_signal_flags") or []) or "无"],
            ["radio / 频段 / EIRP", "r%s (%s) / %s dBm" % (
                tv.get("radio"), tv.get("radio_band"), tv.get("radio_eirp"))],
            ["MCS 0-11 分布",
             "主落点 MCS%s，低阶(0-3)=%.1f%%，高阶(7-11)=%.1f%% (%s)" % (
                 mcs["dominant"], mcs["low_pct"], mcs["high_pct"], mcs.get("source"))
             if mcs.get("total") else "无"],
            ["所在 radio CH_BUSY均值 / 微突发峰值", "%s%% / %s%%" % (
                round(tv["radio_channel_busy_avg"], 1) if tv.get("radio_channel_busy_avg") is not None else "n/a",
                tv.get("radio_microburst_max"))],
            ["本 AP 客户端空口 / 外部占用", "%s%% / %s pt" % (
                round(tv["radio_own_client_airtime_pct"], 2) if tv.get("radio_own_client_airtime_pct") is not None else "n/a",
                round(tv["radio_external_busy_pct"], 1) if tv.get("radio_external_busy_pct") is not None else "n/a")],
            ["下行 / 上行重传率", "%s%% / %s%%" % (
                round(r["retry_rate_pct"], 2) if r.get("retry_rate_pct") is not None else "n/a",
                round(r["rx_retry_rate_pct"], 2) if r.get("rx_retry_rate_pct") is not None else "n/a")],
            ["WMM 丢包 / 省电超时", "VO=%d BE=%d / PS=%d" % (
                r.get("wmm_vo_drops", 0), r.get("wmm_be_drops", 0), r.get("ps_timeouts", 0))],
        ]
        sheet("指定受害者", ["项目", "值"], tr, [34, 86])

        sr = []
        for e in (tv.get("series") or []):
            vd = e.get("victim") or {}
            sr.append([
                e["round"], e.get("iso"), e.get("radio_busy_1s"), e.get("radio_microburst_max"),
                vd.get("health_c"), vd.get("ack_snr"), vd.get("tx_rate"), vd.get("rx_rate"),
                vd.get("tx_retry_pct"), vd.get("rx_retry_pct"),
                vd.get("wmm_drops"), vd.get("ps_timeouts"), vd.get("ps_state"),
            ])
        if sr:
            sheet("指定受害者逐轮", [
                "轮", "时间", "CH_BUSY%", "微突发峰值%", "health", "SNR",
                "PHY_Tx", "PHY_Rx", "下行重传%", "上行重传%", "WMM丢包", "省电超时", "PS状态"],
                sr, [6, 20, 10, 12, 9, 8, 9, 9, 10, 10, 10, 10, 11])

    # ---- 卡顿打点关联 ----
    le = o.get("lag_event_correlations") or []
    if le:
        ler = []
        for x in le:
            sn = x.get("snapshot") or {}
            ler.append([
                x.get("iso"), x.get("label"), x.get("nearest_round"), x.get("offset_s"),
                sn.get("radio_busy_1s"), sn.get("radio_microburst_max"),
                sn.get("ping_client_ms"), sn.get("ping_wifi_delta_ms"),
                sn.get("victim_tx_retry_pct"), sn.get("victim_rx_retry_pct"),
                sn.get("victim_wmm_drops"), sn.get("victim_ps_timeouts"),
            ])
        sheet("卡顿打点对齐", [
            "打点时间", "标签", "最近轮次", "时间差(s)", "CH_BUSY%", "微突发峰值%",
            "终端RTT(ms)", "无线附加RTT(ms)", "下行重传%", "上行重传%", "WMM丢包", "省电超时"], ler,
            [20, 14, 10, 10, 10, 12, 12, 14, 10, 10, 10, 10])

    # ---- 2.4G + 5G 同频邻居 ----
    ccr = []
    for key, bname in (("cochannel_5g", "5GHz"), ("cochannel_24g", "2.4GHz")):
        cc = o.get(key) or {}
        if not cc.get("available"):
            continue
        for rd, cr_d in sorted((cc.get("radios") or {}).items()):
            for g in cr_d["neighbors"]:
                ccr.append([
                    bname, "r%s" % rd, cr_d["chan"], g.get("bssid_display") or (g["bssid_base"] + ":*"),
                    ", ".join(g["essids"]), g["ap_type"], g["chan"], g["width"],
                    "同主信道" if g["same_primary"] else g.get("overlap_kind", "重叠"),
                    ", ".join(str(x) for x in g["overlap_channels"]),
                    g["nstas"], ("-%s" % g["curr_rssi"]) if g["curr_rssi"] else None,
                    ("%s%s" % (g["rssi_age_s"], " [陈旧]" if g.get("stale") else ""))
                    if g.get("rssi_age_s") is not None else None,
                ])
    if ccr:
        sheet("同频邻居(2.4G+5G)", [
            "频段", "radio", "本AP信道", "邻居物理AP", "ESSID", "类型",
            "邻居信道", "带宽", "重叠类型", "重叠信道", "终端数", "RSSI(dBm)", "age(s)"], ccr,
            [8, 7, 14, 20, 22, 14, 10, 9, 10, 14, 8, 12, 14])

    # ---- 会话与上游(D-Y) + AP/Cluster/AAA 深度探测 ----
    dyr, dy_hl = [], []
    for r in (dp.get("deny_samples") or []):
        dy_hl.append(len(dyr))
        dyr.append(["D (AC ACL拦截)", r.get("src"), r.get("dst"), r.get("prot"), r.get("dport"), r.get("flags"), r.get("raw", "")[:120]])
    for r in (dp.get("nosyn_samples") or []):
        dy_hl.append(len(dyr))
        dyr.append(["Y (No-SYN上游无回包)", r.get("src"), r.get("dst"), r.get("prot"), r.get("dport"), r.get("flags"), r.get("raw", "")[:120]])
    gs = m.get("ap_gre_system") or {}
    if (gs.get("gre") or {}).get("nonzero_drops"):
        for k, val in gs["gre"]["nonzero_drops"].items():
            dyr.append(["AP GRE 丢包", k, str(val), "", "", "", "show ap debug gre-tun-stats"])
    if (gs.get("system") or {}).get("low_eth_speed"):
        dy_hl.append(len(dyr))
        dyr.append(["AP 有线口降速", "10/100Mbps 或半双工", "", "", "", "", "show ap debug system-status"])
    clu = m.get("cluster_health") or {}
    for fv in clu.get("failed_vlans") or []:
        dy_hl.append(len(dyr))
        dyr.append(["Cluster VLAN 探针失败", "", "", "", "", "", json.dumps(fv, ensure_ascii=False)[:140]])
    aaa = m.get("aaa_servers") or {}
    for oos in aaa.get("out_of_service") or []:
        dy_hl.append(len(dyr))
        dyr.append(["AAA Out-of-Service", "", "", "", "", "", json.dumps(oos, ensure_ascii=False)[:140]])
    if dyr:
        sheet("会话与上游(D-Y)", ["类型", "源/指标", "目的/值", "协议", "目的端口", "Flags", "原始详情"],
              dyr, [22, 18, 18, 8, 10, 12, 54], dy_hl)

    # ---- 终端与连接证据（含 user_log / kickout / radar / assoc-failure）----
    evr = []
    oe = o.get("offline_evidence")
    ce = o.get("client_evidence")
    if oe:
        for h in oe.get("blacklist_hits") or []:
            evr.append(["黑名单命中", h["host"], json.dumps(h["rows"], ensure_ascii=False)[:220], "高危"])
        for u in oe.get("user_logs") or []:
            evr.append(["user-log", u.get("host"), json.dumps(u.get("row"), ensure_ascii=False)[:220], ""])
        for d in oe.get("deauths") or []:
            evr.append(["Deauth", d.get("ts"), d.get("reason"), d.get("host")])
        for r in oe.get("roams") or []:
            evr.append(["漫游轨迹", r.get("ts"), r.get("ap") or "—", "%s @ %s" % (r.get("bssid"), r.get("host"))])
        for a in oe.get("auth_rows") or []:
            evr.append(["auth-tracebuf", a.get("host"), json.dumps(a.get("row"), ensure_ascii=False)[:220], ""])
    elif ce:
        wde = {d["ts"] for d in ce.get("window_deauths") or []}
        wro = {r["ts"] for r in ce.get("window_roams") or []}
        tr = ((ce.get("end") or {}).get("trail")
              or (ce.get("start") or {}).get("trail") or {})
        ul = ((ce.get("end") or {}).get("user_log") or {})
        for row in ul.get("rows") or []:
            evr.append(["user-log", ul.get("host"), json.dumps(row, ensure_ascii=False)[:220], ""])
        for line in ul.get("lines") or []:
            evr.append(["user-log", ul.get("host"), str(line)[:220], ""])
        for d in tr.get("deauth") or []:
            evr.append(["Deauth", d.get("ts"), d.get("reason"),
                        "窗口内" if d.get("ts") in wde else "历史"])
        for r in tr.get("mobility") or []:
            evr.append(["漫游轨迹", r.get("ts"), r.get("ap"),
                        "%s %s" % (r.get("bssid"), "窗口内" if r.get("ts") in wro else "历史")])
    ko = m.get("ap_kickout_logs") or {}
    for x in ko.get("victim_rows") or []:
        evr.append(["AP Kickout", m.get("ap"), json.dumps(x, ensure_ascii=False)[:220], "命中终端"])
    for x in ko.get("victim_lines") or []:
        evr.append(["AP Kickout", m.get("ap"), str(x)[:220], "命中终端"])
    af = m.get("ap_assoc_failures") or {}
    for x in af.get("victim_rows") or []:
        evr.append(["关联失败", m.get("ap"), json.dumps(x, ensure_ascii=False)[:220], "命中终端"])
    rad = m.get("ap_radar_logs") or {}
    for x in (rad.get("rows") or [])[:15]:
        evr.append(["DFS 雷达日志", m.get("ap"), json.dumps(x, ensure_ascii=False)[:220], ""])
    if evr:
        sheet("终端与连接证据", ["类别", "时间/主机", "内容", "详情"], evr, [16, 22, 58, 42])

    # ---- MM 手工深度排障指引 ----
    mmg = diag.get("mm_manual_guide") or []
    if mmg:
        mmr = [[g["item"], g["scope"], g["risk"], g["enable_hint"], g["rollback_hint"]]
               for g in mmg]
        sheet("MM手工排障指引(只读声明)", ["调试项", "生效层级", "现网风险", "人工开启参考", "回滚命令"],
              mmr, [24, 24, 34, 48, 36])

    # ---- 采集命令与 AC 来源清单 ----
    csum = o.get("command_summary") or []
    if csum:
        cr_cmd = [[c.get("stage"), c.get("host"), c.get("cmd"), c.get("status"),
                   c.get("count"), c.get("avg_ms"), c.get("note")] for c in csum]
        sheet("采集命令清单", ["阶段", "目标 AC", "只读命令 (show)", "状态", "次数", "平均耗时(ms)", "数据清洗与说明"],
              cr_cmd, [14, 16, 52, 10, 8, 13, 44])

    wb.save(path)
    return path


# ---------------------------------------------------------------------------
# HTML
# ---------------------------------------------------------------------------
CSS = """
:root{--ink:#1d2433;--paper:#f7f8fa;--red:#e84c3d;--blue:#147d9b;--orange:#ff8300;
--amber:#f5a623;--green:#00c781;--grey:#7b8799;--line:#e5e9f0}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--paper);color:var(--ink);
font-family:"PingFang SC","Hiragino Sans GB","Microsoft YaHei","Noto Sans SC",sans-serif;
line-height:1.6;padding:0 0 80px}
.wrap{max-width:1100px;margin:0 auto;padding:0 28px}
header{background:#fff;color:var(--ink);padding:36px 0 28px;margin-bottom:26px;border-bottom:3px solid var(--orange)}
header .kicker{font-size:12px;letter-spacing:.2em;text-transform:uppercase;color:var(--orange);font-weight:700;margin-bottom:8px}
header h1{font-size:32px;line-height:1.15;font-weight:800}
header .sub{margin-top:10px;font-size:14px;color:var(--grey);max-width:820px}
.meta{margin-top:16px;display:flex;flex-wrap:wrap;gap:8px}
.meta span{background:#f2f4f8;border:1px solid var(--line);padding:4px 11px;font-size:12px;border-radius:16px;color:#4b5565}
h2{font-size:20px;font-weight:800;margin:36px 0 6px}
h2 .num{color:var(--orange);margin-right:10px}
.rule{height:3px;background:var(--orange);width:44px;margin:8px 0 16px;border-radius:2px}
.verdict{background:#fff;border:1px solid var(--line);border-left:5px solid var(--red);border-radius:10px;padding:20px 24px;margin:18px 0;box-shadow:0 1px 4px rgba(16,24,40,.05)}
.verdict.ok{border-left-color:var(--green)}
.verdict .tag{display:inline-block;background:#fdeeed;color:#c53030;font-size:11.5px;font-weight:700;padding:3px 10px;border-radius:12px;margin-bottom:8px}
.verdict.ok .tag{background:#e9faf3;color:#018a5e}
.verdict h3{font-size:18px;font-weight:750;margin-bottom:6px}
.layers{display:grid;grid-template-columns:repeat(3,1fr);gap:14px;margin:16px 0}
.layer{background:#fff;padding:15px 17px;border:1px solid var(--line);border-top:3px solid var(--grey);border-radius:10px;box-shadow:0 1px 4px rgba(16,24,40,.04)}
.layer.ISSUE{border-top-color:var(--red)}.layer.WARN{border-top-color:var(--amber)}.layer.OK{border-top-color:var(--green)}
.layer h4{font-size:13.5px;margin-bottom:8px;display:flex;justify-content:space-between;align-items:center}
.pill{font-size:11px;padding:2px 8px;border-radius:12px;font-weight:700}
.layer.ISSUE .pill{background:#fdeeed;color:#c53030}
.layer.WARN .pill{background:#fef6e7;color:#b4690e}
.layer.OK .pill{background:#e9faf3;color:#018a5e}
.layer.UNKNOWN .pill{background:#f2f4f8;color:var(--grey)}
.layer ul{padding-left:17px;font-size:12.5px;color:#334155}
.layer .miss{font-size:11.5px;color:var(--grey);margin-top:6px}
table{width:100%;border-collapse:collapse;background:#fff;font-size:12.5px;border:1px solid var(--line);border-radius:8px;overflow:hidden;margin:14px 0}
th{background:#fafbfc;color:var(--grey);padding:8px 10px;text-align:left;font-weight:700;font-size:11.5px;border-bottom:1px solid var(--line);white-space:nowrap}
td{padding:8px 10px;border-bottom:1px solid var(--line)}
tr.bad td{background:#fdeeed}
.mono{font-family:"SF Mono",Menlo,Consolas,monospace;font-size:12px}
.note{font-size:12.5px;color:var(--grey);margin:8px 0}
.chart{background:#fff;border:1px solid var(--line);border-radius:10px;padding:18px;box-shadow:0 1px 4px rgba(16,24,40,.04);margin:16px 0}
.chart h4{font-size:14px;font-weight:700;margin-bottom:4px}
.mcs-bars{display:flex;align-items:flex-end;gap:8px;height:120px;padding:14px 10px 4px;border-bottom:1px solid var(--line)}
.mcs-col{flex:1;display:flex;flex-direction:column;align-items:center;gap:4px;font-size:11px;color:#4b5565}
.mcs-bar{width:100%;max-width:34px;border-radius:4px 4px 0 0;background:var(--blue)}
.mcs-bar.low{background:var(--red)}.mcs-bar.mid{background:var(--amber)}.mcs-bar.high{background:var(--green)}
footer{margin-top:44px;padding-top:16px;border-top:1px solid var(--line);font-size:12px;color:var(--grey)}
@media(max-width:900px){.layers{grid-template-columns:1fr}}
"""


def esc(s):
    return html.escape(str(s)) if s is not None else "—"


def timeline_svg(series, lag_events=None, width=1000, height=220):
    if not series:
        return "<p class='note'>无逐轮序列</p>"
    pad_l, pad_r, pad_t, pad_b = 46, 20, 20, 32
    pw, ph = width - pad_l - pad_r, height - pad_t - pad_b
    n = len(series)
    step = pw / max(n - 1, 1)
    cb_vals = [e.get("radio_busy_1s") or 0 for e in series]
    mb_vals = [e.get("radio_microburst_max") for e in series]
    ymax = max([100] + cb_vals + [v for v in mb_vals if v is not None])

    out = ['<svg viewBox="0 0 %d %d" width="100%%" role="img">' % (width, height)]
    out.append('<rect x="0" y="0" width="%d" height="%d" fill="#fff"/>' % (width, height))
    for g in range(5):
        gy = pad_t + ph * g / 4
        gv = ymax * (1 - g / 4)
        out.append('<line x1="%d" y1="%.1f" x2="%d" y2="%.1f" stroke="#eee"/>' % (pad_l, gy, width - pad_r, gy))
        out.append('<text x="%d" y="%.1f" font-size="11" fill="#888" text-anchor="end">%.0f%%</text>' % (pad_l - 6, gy + 4, gv))

    for ev in (lag_events or []):
        r_idx = ev.get("nearest_round")
        if r_idx is not None and 1 <= r_idx <= n:
            ex = pad_l + (r_idx - 1) * step
            out.append('<line x1="%.1f" y1="%d" x2="%.1f" y2="%d" stroke="#e84c3d" stroke-width="2" stroke-dasharray="4 3"/>'
                       % (ex, pad_t, ex, pad_t + ph))
            out.append('<text x="%.1f" y="%d" font-size="10.5" fill="#e84c3d" text-anchor="middle" font-weight="700">★卡顿</text>'
                       % (ex, pad_t - 4))

    def draw_line(vals, color, dashed=False):
        pts = []
        for i, v in enumerate(vals):
            if v is None:
                continue
            x = pad_l + i * step
            y = pad_t + ph - (ph * min(v, ymax) / ymax)
            pts.append((x, y, v))
        if not pts:
            return
        dash = ' stroke-dasharray="5 3"' if dashed else ''
        out.append('<polyline fill="none" stroke="%s" stroke-width="2.2"%s points="%s"/>'
                   % (color, dash, " ".join("%.1f,%.1f" % (x, y) for x, y, _ in pts)))
        for x, y, v in pts:
            out.append('<circle cx="%.1f" cy="%.1f" r="3" fill="%s"/>' % (x, y, color))
            out.append('<text x="%.1f" y="%.1f" font-size="10" fill="%s" text-anchor="middle">%s</text>'
                       % (x, y - 6, color, v))

    draw_line(cb_vals, "#147d9b")
    if any(v is not None for v in mb_vals):
        draw_line(mb_vals, "#ff8300", dashed=True)
    for i, e in enumerate(series):
        x = pad_l + i * step
        out.append('<text x="%.1f" y="%d" font-size="10" fill="#777" text-anchor="middle">R%d</text>'
                   % (x, height - 10, e["round"]))
    out.append('<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="#bbb"/>' % (pad_l, pad_t + ph, width - pad_r, pad_t + ph))
    out.append("</svg>")
    return "".join(out)


def mcs_html(mcs):
    if not mcs or not mcs.get("total"):
        return ""
    dist = mcs.get("dist") or {}
    tot = mcs["total"]
    mx = max(dist.values()) if dist else 1
    cols = []
    for i in range(12):
        cnt = dist.get(str(i), 0)
        p = cnt / tot * 100.0 if tot else 0.0
        h = max(2, int(round(cnt / mx * 86))) if cnt else 2
        cls = "low" if i <= 3 else ("mid" if i <= 6 else "high")
        cols.append("<div class='mcs-col'><span>%s</span><div class='mcs-bar %s' style='height:%dpx' title='MCS%d: %d 帧 (%.1f%%)'></div><b>M%d</b></div>"
                    % (("%.0f%%" % p if p >= 1 else ""), cls, h, i, cnt, p, i))
    return ("<div class='chart'><h4>目标终端 MCS 0–11 速率分布（主落点 MCS%s · 低阶 MCS 0–3 占 %.1f%% · 高阶 7–11 占 %.1f%%）</h4>"
            "<p class='note'>红=低阶抗噪降速(MCS 0–3) · 琥珀=中阶(4–6) · 绿=高阶高速(7–11) · 来源：%s</p>"
            "<div class='mcs-bars'>%s</div></div>"
            % (esc(mcs.get("dominant")), mcs.get("low_pct") or 0, mcs.get("high_pct") or 0,
               "采样窗口增量" if mcs.get("source") == "window_delta" else "累计参考", "".join(cols)))


def write_html(o, path):
    m = o.get("meta") or {}
    diag = o.get("diagnosis") or {}
    tv = o.get("target_victim")
    le = o.get("lag_event_correlations") or []
    dp = o.get("datapath_summary") or {}
    pp = o.get("ping_summary") or {}
    env = o.get("env_info") or {}
    env_spans = []
    if env.get("ac_model") or env.get("aos_version"):
        env_spans.append("<span>%s · AOS %s</span>" % (esc(env.get("ac_model") or "Aruba AC"), esc(env.get("aos_version") or "—")))
    if env.get("command_success_rate_pct") is not None:
        env_spans.append("<span>命令成功率 %s%%</span>" % esc(env.get("command_success_rate_pct")))
    P = [
        "<!DOCTYPE html><html lang='zh-CN'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width,initial-scale=1'>",
        "<title>Aruba 全栈 6 维取证报告 · %s</title>" % esc(m.get("ap") or m.get("victim_mac")),
        "<style>%s</style></head><body>" % CSS,
        "<header><div class='wrap'>",
        "<div class='kicker'>Aruba AOS8 Full-Stack 6D Diagnostics · v3.1.0 · show-only</div>",
        "<h1>Aruba 全栈 6 维无线故障取证报告</h1>",
        "<div class='sub'>基于 AC 只读采集与双路延迟实测构建 L1 射频到 L7 会话与上游的 6 维实证定界链，零配置下发、不执行 write memory。</div>",
        "<div class='meta'>",
        "<span>AP %s</span>" % esc(m.get("ap") or "离线取证"),
        "<span>终端 %s</span>" % esc(m.get("victim_mac") or "全 AP 体检"),
        "<span>%d 轮 · %.1fs</span>" % (o.get("rounds", 0), o.get("window_s", 0)),
        "".join(env_spans),
        "</div></div></header><div class='wrap'>",
    ]

    # 顶层 6 维定界矩阵
    is_clean = diag.get("primary_layer") == "CLEAN"
    P.append("<div class='verdict%s'><span class='tag'>主定界：%s · 置信度 %s</span>"
             "<h3>%s</h3></div>" % (
                 " ok" if is_clean else "",
                 esc(diag.get("primary_layer")), esc(diag.get("confidence")),
                 esc(diag.get("headline"))))
    if pp.get("available"):
        acs = pp.get("ac") or {}
        cs = pp.get("client") or {}
        if pp.get("icmp_blocked"):
            P.append("<div class='chart'><h4>双路延迟实测（ICMP Ping）</h4><p class='note'>有线至 AC(%s) 均值 <b>%sms</b> / P95 %sms / 丢包 %s%%；终端 %s <b>禁 Ping (ICMP 无响应)</b>。</p></div>"
                     % (esc(pp.get("ac_host")), esc(acs.get("avg_ms")), esc(acs.get("p95_ms")), esc(acs.get("loss_pct")), esc(pp.get("victim_ip"))))
        elif cs.get("sent"):
            P.append("<div class='chart'><h4>双路延迟实测（AC 有线基线 vs 终端无线端到端）</h4>"
                     "<p class='note'>AC(%s)：均值 <b>%sms</b> · P95 %sms · 丢包 %s%% &nbsp;|&nbsp; 终端(%s)：均值 <b>%sms</b> · P95 <b>%sms</b> · 抖动 <b>%sms</b> · 丢包 <b>%s%%</b> &nbsp;|&nbsp; 无线附加 P95：<b>%sms</b></p></div>"
                     % (esc(pp.get("ac_host")), esc(acs.get("avg_ms")), esc(acs.get("p95_ms")), esc(acs.get("loss_pct")),
                        esc(pp.get("victim_ip")), esc(cs.get("avg_ms")), esc(cs.get("p95_ms")),
                        esc(cs.get("jitter_ms")), esc(cs.get("loss_pct")), esc(pp.get("wifi_delta_p95_ms"))))
    P.append("<div class='layers'>")
    for lk, lv in (diag.get("layers") or {}).items():
        st = lv.get("status", "UNKNOWN")
        P.append("<div class='layer %s'><h4><span>%s</span><span class='pill'>%s</span></h4><ul>" % (
            esc(st), esc(lv.get("name")), esc(_status_sym(st))))
        for f in lv.get("findings") or []:
            P.append("<li>%s</li>" % esc(f))
        P.append("</ul>")
        if lv.get("missing"):
            P.append("<div class='miss'>证据缺失：%s</div>" % esc("；".join(lv["missing"])))
        P.append("</div>")
    P.append("</div>")

    # 01 时间轴 + MCS 分布
    if tv and tv.get("series"):
        P.append("<h2><span class='num'>01</span>空口微突发、卡顿打点与 MCS 分布</h2><div class='rule'></div>")
        P.append("<div class='chart'><h4>所在 Radio (r%s) Channel Busy 1s（青蓝）vs 100ms 微突发峰值（Aruba 橙虚线）</h4>"
                 "<p class='note'>红色虚线为玩家现场标记的卡顿瞬间；微突发取自 radio-stats @ beacon intvl。</p>%s</div>"
                 % (esc(tv.get("radio")), timeline_svg(tv["series"], le)))
        P.append(mcs_html((tv.get("record") or {}).get("mcs")))

    # 02 Radio 汇总表（并列呈现 Channel Busy 均值/P95/最大 + 微突发 + 本 AP 数据空口%）
    if o.get("radio"):
        P.append("<h2><span class='num'>02</span>Radio 侧空口、微突发与队列丢包</h2><div class='rule'></div>")
        P.append("<table><thead><tr><th>radio</th><th>频段/信道</th><th>EIRP(dBm)</th><th>CH_BUSY 均值/P95/最大</th>"
                 "<th>100ms微突发峰值/P95</th><th>本AP有效空口</th>"
                 "<th>WMM丢包</th><th>省电超时</th><th>信道切换</th></tr></thead><tbody>")
        for rd, r in sorted(o["radio"].items()):
            pr = (o.get("per_radio") or {}).get(rd, {})
            bad_r = (r.get("channel_changes") or 0) > 0 or (r.get("radio_resets") or 0) > 0
            P.append("<tr%s><td class='mono'>r%s</td><td>%s / %s</td><td>%s</td><td>%.1f%% / %s%% / %s%%</td>"
                     "<td><b>%s%%</b> / %s%%</td><td>%.2f%%</td>"
                     "<td>%d</td><td>%d</td><td>%d</td></tr>" % (
                         " class='bad'" if bad_r else "",
                         rd, esc(r.get("band")), esc(r.get("chan")), esc(r.get("eirp")),
                         r.get("channel_busy_1s_avg") or 0, esc(r.get("channel_busy_1s_p95")), esc(r.get("channel_busy_1s_max")),
                         esc(r.get("microburst_max")), esc(r.get("microburst_p95")),
                         pr.get("effective_own_airtime_pct") or 0,
                         r.get("wmm_total_drops") or 0, r.get("ps_queue_timeouts") or 0,
                         r.get("channel_changes") or 0))
        P.append("</tbody></table>")

    # 03 客户端表（含主 MCS 与低阶占比）
    if o.get("clients"):
        P.append("<h2><span class='num'>03</span>客户端空口、MCS 与上下行质量</h2><div class='rule'></div>")
        P.append("<table><thead><tr><th>MAC</th><th>radio</th><th>占窗口</th><th>单轮峰值</th>"
                 "<th>下行Mbps</th><th>下行重传</th><th>上行重传</th><th>主MCS / 低阶%</th>"
                 "<th>PHY Tx/Rx</th><th>SNR(低/末)</th><th>WMM/PS</th></tr></thead><tbody>")
        for r in o["clients"]:
            is_v = tv and r["mac"] == tv.get("mac")
            mcs = r.get("mcs") or {}
            mcs_s = ("MCS%s / %.0f%%" % (mcs["dominant"], mcs["low_pct"])) if mcs.get("total") else "—"
            P.append("<tr%s><td class='mono'>%s</td><td>r%s</td><td>%.3f%%</td><td>%.2f%%</td>"
                     "<td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s/%s</td><td>%s/%s</td><td>%d/%d</td></tr>" % (
                         " class='bad'" if is_v else "", esc(r["mac"]), esc(r.get("radio")),
                         r.get("airtime_pct_of_window") or 0, r.get("peak_round_airtime_pct") or 0,
                         ("%.3f" % r["tx_throughput_mbps"]) if r.get("tx_throughput_mbps") is not None else "—",
                         ("%.1f%%" % r["retry_rate_pct"]) if r.get("retry_rate_pct") is not None else "—",
                         ("%.1f%%" % r["rx_retry_rate_pct"]) if r.get("rx_retry_rate_pct") is not None else "—",
                         esc(mcs_s), esc(r.get("tx_rate_end")), esc(r.get("rx_rate_end")),
                         esc(r.get("ack_snr_min")), esc(r.get("ack_snr_end")),
                         (r.get("wmm_vo_drops") or 0) + (r.get("wmm_be_drops") or 0),
                         r.get("ps_timeouts") or 0))
        P.append("</tbody></table>")

    # 04 2.4G + 5G 同频邻居
    P.append("<h2><span class='num'>04</span>2.4G / 5G 同频与重叠邻居</h2><div class='rule'></div>")
    has_cc = False
    for key, label in (("cochannel_5g", "5GHz"), ("cochannel_24g", "2.4GHz")):
        cc = o.get(key) or {}
        if not cc.get("available"):
            continue
        for rd, cr_d in sorted((cc.get("radios") or {}).items()):
            has_cc = True
            P.append("<p class='note'><b>%s r%s</b>（本 AP %s）：同频/重叠邻居 AP %d 个（强信号新鲜 %d 个）</p>" % (
                label, rd, esc(cr_d["chan"]), cr_d["n_neighbor_aps"], cr_d.get("n_strong_fresh", 0)))
            if cr_d["neighbors"]:
                P.append("<table><thead><tr><th>物理 AP</th><th>ESSID</th><th>类型</th>"
                         "<th>信道/带宽</th><th>重叠</th><th>RSSI</th><th>age</th></tr></thead><tbody>")
                for g in cr_d["neighbors"][:15]:
                    P.append("<tr%s><td class='mono'>%s</td><td>%s</td><td>%s</td><td>%s/%s</td>"
                             "<td>%s</td><td>%s</td><td>%s</td></tr>" % (
                                 " class='bad'" if (not g.get("stale") and (g.get("curr_rssi") or 999) <= 70) else "",
                                 esc(g.get("bssid_display") or g["bssid_base"]),
                                 esc(", ".join(g["essids"])[:32]), esc(g["ap_type"]),
                                 esc(g["chan"]), esc(g["width"]), esc(g["overlap_channels"]),
                                 ("-%s dBm" % g["curr_rssi"]) if g["curr_rssi"] else "—",
                                 ("%ss%s" % (g["rssi_age_s"], " [陈旧]" if g.get("stale") else ""))
                                 if g.get("rssi_age_s") is not None else "—"))
                P.append("</tbody></table>")
    if not has_cc:
        P.append("<p class='note'>无同频邻居扫描数据（离线模式或未采集）。</p>")

    # 05 会话与上游定界 (D/Y) + AP/Cluster/AAA
    P.append("<h2><span class='num'>05</span>会话防火墙定界 (D/Y) 与 AP/Cluster 健康</h2><div class='rule'></div>")
    if dp.get("available"):
        P.append("<p class='note'>活跃会话 %d 条 · <b>D (AC ACL 拦截)</b>: %d 条 · <b>Y (No-SYN 上游无回包)</b>: %d 条（终端 IP: %s）</p>"
                 % (dp.get("total_sessions", 0), dp.get("deny_count", 0), dp.get("nosyn_count", 0), esc(dp.get("ip"))))
        dy_all = [("D · ACL拦截", r) for r in (dp.get("deny_samples") or [])] + [("Y · No-SYN上游无回包", r) for r in (dp.get("nosyn_samples") or [])]
        if dy_all:
            P.append("<table><thead><tr><th>判定</th><th>源 IP</th><th>目的 IP</th><th>协议</th><th>目的端口</th><th>Flags</th></tr></thead><tbody>")
            for tag, r in dy_all[:30]:
                P.append("<tr class='bad'><td><b>%s</b></td><td class='mono'>%s</td><td class='mono'>%s</td><td>%s</td><td class='mono'>%s</td><td class='mono'>%s</td></tr>"
                         % (esc(tag), esc(r.get("src")), esc(r.get("dst")), esc(r.get("prot")), esc(r.get("dport")), esc(r.get("flags"))))
            P.append("</tbody></table>")
    else:
        P.append("<p class='note'>未采集到 datapath session（终端离线、无有效 IPv4 或纯 AP 体检）。</p>")

    # 06 接入 / 认证 / Kickout / Deauth / 漫游
    oe = o.get("offline_evidence")
    ce = o.get("client_evidence")
    if oe or ce:
        P.append("<h2><span class='num'>06</span>接入 / 认证 / 踢出 / Deauth / 漫游证据</h2><div class='rule'></div>")
        deauths = (oe.get("deauths") if oe else ((ce.get("end") or {}).get("trail") or {}).get("deauth")) or []
        roams = (oe.get("roams") if oe else ((ce.get("end") or {}).get("trail") or {}).get("mobility")) or []
        auth_rows = (oe.get("auth_rows") if oe else ((ce.get("end") or {}).get("auth") or {}).get("rows")) or []
        mgmt_rows = [] if oe else (((ce.get("end") or {}).get("mgmt") or {}).get("rows") or [])
        ul_obj = {} if oe else ((ce.get("end") or {}).get("user_log") or {})
        ul_items = (oe.get("user_logs") if oe else (list(ul_obj.get("rows") or []) + list(ul_obj.get("lines") or []))) or []
        bl_hits = (oe.get("blacklist_hits") if oe else ([m["blacklist"]] if (m.get("blacklist") or {}).get("blacklisted") else [])) or []
        if bl_hits:
            P.append("<p class='note' style='color:#c53030;font-weight:700'>⚠ 终端命中黑名单：%s</p>" % esc(json.dumps(bl_hits, ensure_ascii=False)[:260]))
        if mgmt_rows:
            P.append("<table><thead><tr><th>802.11 管理帧时间</th><th>类型</th><th>SA</th><th>DA</th><th>信号</th><th>结果</th></tr></thead><tbody>")
            for mr in mgmt_rows[:25]:
                P.append("<tr><td class='mono'>%s</td><td><b>%s</b></td><td class='mono'>%s</td><td class='mono'>%s</td><td>%s</td><td>%s</td></tr>" % (
                    esc(mr.get("Timestamp")), esc(mr.get("stype")), esc(mr.get("SA")), esc(mr.get("DA")), esc(mr.get("signal")), esc(mr.get("Misc"))))
            P.append("</tbody></table>")
        if ul_items:
            P.append("<table><thead><tr><th>user-table mac log 流水（共 %d 条）</th></tr></thead><tbody>" % len(ul_items))
            for ui in ul_items[:30]:
                P.append("<tr><td class='mono'>%s</td></tr>" % esc(ui if isinstance(ui, str) else json.dumps(ui, ensure_ascii=False)[:280]))
            P.append("</tbody></table>")
        if auth_rows:
            P.append("<table><thead><tr><th>auth-tracebuf 匹配记录</th></tr></thead><tbody>")
            for ar in auth_rows[:25]:
                P.append("<tr><td class='mono'>%s</td></tr>" % esc(json.dumps(ar, ensure_ascii=False)[:280]))
            P.append("</tbody></table>")
        if deauths:
            P.append("<table><thead><tr><th>时间</th><th>Deauth 原因</th><th>来源</th></tr></thead><tbody>")
            for d in deauths[:20]:
                abn = "dormant" not in (d.get("reason") or "").lower()
                P.append("<tr%s><td class='mono'>%s</td><td>%s</td><td>%s</td></tr>" % (
                    " class='bad'" if abn else "", esc(d.get("ts")), esc(d.get("reason")), esc(d.get("host") or "trail")))
            P.append("</tbody></table>")
        if roams:
            P.append("<table><thead><tr><th>时间</th><th>AP</th><th>BSSID</th></tr></thead><tbody>")
            for r in roams[:20]:
                P.append("<tr><td class='mono'>%s</td><td>%s</td><td class='mono'>%s</td></tr>" % (
                    esc(r.get("ts")), esc(r.get("ap")), esc(r.get("bssid"))))
            P.append("</tbody></table>")

    # 07 MM 手工指引
    mmg = diag.get("mm_manual_guide") or []
    if mmg:
        P.append("<h2><span class='num'>07</span>MM / Group 深度排障手工指引（仅参考，绝不自动执行）</h2><div class='rule'></div>")
        P.append("<table><thead><tr><th>调试项</th><th>作用层级</th><th>现网风险</th><th>人工操作参考</th><th>回滚方法</th></tr></thead><tbody>")
        for g in mmg:
            P.append("<tr><td><b>%s</b></td><td>%s</td><td>%s</td><td class='mono'>%s</td><td class='mono'>%s</td></tr>" % (
                esc(g["item"]), esc(g["scope"]), esc(g["risk"]), esc(g["enable_hint"]), esc(g["rollback_hint"])))
        P.append("</tbody></table>")

    # 08 本次采集命令与 AC 来源清单（末尾注明）
    csum = o.get("command_summary") or []
    ctx = o.get("client_context") or {}
    sec_no = "08" if mmg else "07"
    P.append("<h2><span class='num'>%s</span>本次采集命令与 AC 来源清单（全程只读）</h2><div class='rule'></div>" % sec_no)
    if ctx.get("essid") or ctx.get("aaa_profile") or ctx.get("vlan"):
        P.append("<p class='note'><b>终端上下文清洗基准</b>：ESSID=%s · 认证=%s · AAA Profile=%s · VLAN=%s · 频段=%s · Role=%s</p>" % (
            esc(ctx.get("essid")), esc(ctx.get("auth_type") or "Open/未指定"),
            esc(ctx.get("aaa_profile")), esc(ctx.get("vlan")), esc(ctx.get("band")), esc(ctx.get("role"))))
    if csum:
        hosts_used = sorted({c.get("host") for c in csum if c.get("host")})
        P.append("<p class='note'>本次共执行/审计 <b>%d</b> 类只读命令，涉及 AC：<b>%s</b></p>" % (
            len(csum), esc(", ".join(hosts_used) or m.get("host"))))
        P.append("<table><thead><tr><th>阶段</th><th>目标 AC</th><th>只读命令 (show)</th><th>状态</th><th>次数</th><th>平均耗时</th><th>数据清洗与说明</th></tr></thead><tbody>")
        for c in csum:
            st = c.get("status") or "ok"
            st_txt = {"ok": "成功", "empty": "0字节降级", "skipped": "已清洗跳过", "error": "失败"}.get(st, st)
            P.append("<tr><td>%s</td><td class='mono'>%s</td><td class='mono'>%s</td><td>%s</td><td>×%s</td><td>%sms</td><td>%s</td></tr>" % (
                esc(c.get("stage")), esc(c.get("host")), esc(c.get("cmd")),
                esc(st_txt), esc(c.get("count", 1)), esc(c.get("avg_ms", 0)), esc(c.get("note") or "—")))
        P.append("</tbody></table>")
    else:
        P.append("<p class='note'>无命令审计记录。</p>")

    P.append("<footer>本报告由 Aruba 空口与无线全栈 6 维取证工具链 v3.1.0 自动生成 · 全程只读 show 命令 · 零配置下发</footer>")
    P.append("</div>"
             "<script>if(window.self===window.top&&location.hostname==='127.0.0.1'){"
             "var b=document.createElement('button');b.textContent='← 返回主页面';"
             "b.style.cssText='position:fixed;top:16px;right:20px;z-index:999;background:#ff8300;color:#fff;border:0;padding:8px 16px;border-radius:8px;font:600 13px -apple-system,sans-serif;cursor:pointer;box-shadow:0 3px 10px rgba(0,0,0,.15)';"
             "b.onclick=function(){if(history.length>1)history.back();else location.href='/';};document.body.appendChild(b);}</script>"
             "</body></html>")
    with open(path, "w", encoding="utf-8") as f:
        f.write("".join(P))
    return path


def main():
    ap = argparse.ArgumentParser(description="渲染交付物")
    ap.add_argument("--analysis", required=True)
    ap.add_argument("--xlsx", default="")
    ap.add_argument("--html", default="")
    a = ap.parse_args()
    with open(a.analysis, encoding="utf-8") as f:
        o = json.load(f)
    if a.xlsx:
        print("-> %s" % write_excel(o, a.xlsx))
    if a.html:
        print("-> %s" % write_html(o, a.html))
    return 0


if __name__ == "__main__":
    sys.exit(main())
