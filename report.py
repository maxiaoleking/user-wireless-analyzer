#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把 analyze.py (v4.0.1 全栈 6 维因果归因引擎) 的结果渲染成交付物：Excel(多 sheet) + 单文件自包含 HTML。

v4.0.0 升级:
  * 零第三方依赖容错：优先使用 openpyxl 生成带样式的 Excel；若运行环境无 openpyxl，自动启用标准库 OpenXML(.xlsx) 引擎，绝不崩溃！
  * 新增因果链推理卡片 (Causal Chain) 与 ArubaOS 8 专家排障/优化处方表 (Playbook)。
  * 支持上下行双向 MCS (Tx + Rx MCS) 对比柱状图、双 SNR (ACK vs Data Rx)、重传耗尽真实丢包、底噪与 PHY 错误帧。
  * 呈现双向会话零回包黑洞 (Fwd>=2, Rev=0)、已清洗的广播/NetBIOS 噪音 D 计数、主副信道错位碰撞 (OBSS Pri-on-Sec) 及转发模式 (Tunnel/Bridge)。
HTML 铁律：inline CSS/JS，零外部依赖，Aruba Central 浅色视觉，SVG 严格按 round ID 精确对齐。
"""
import argparse
import html
import json
import re
import sys
import zipfile


def _status_sym(st):
    return {"ISSUE": "◆ 强证据", "WARN": "▲ 疑似异常", "OK": "● 未见异常", "UNKNOWN": "○ 证据缺失"}.get(st, st)


def _write_xlsx_stdlib(sheets_spec, path):
    """纯标准库 OpenXML (.xlsx) 兜底写入器：无需 openpyxl 亦可输出标准多工作表 Excel。"""
    def xesc(val):
        return (str(val)
                .replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace('"', "&quot;"))

    def col_ref(idx):
        s = ""
        n = idx + 1
        while n > 0:
            n, r = divmod(n - 1, 26)
            s = chr(65 + r) + s
        return s

    safe_names = []
    for idx, (name, _headers, _rows, _widths, _hl) in enumerate(sheets_spec, start=1):
        clean = "".join(c for c in name if c not in '[]:*?/\\')[:31] or ("Sheet%d" % idx)
        safe_names.append(clean)

    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        overrides = "".join(
            '<Override PartName="/xl/worksheets/sheet%d.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' % i
            for i in range(1, len(sheets_spec) + 1)
        )
        zf.writestr("[Content_Types].xml", (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/xl/workbook.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
            + overrides + "</Types>"
        ))
        zf.writestr("_rels/.rels", (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
            'Target="xl/workbook.xml"/></Relationships>'
        ))
        sh_tags = "".join(
            '<sheet name="%s" sheetId="%d" r:id="rId%d"/>' % (xesc(nm), i, i)
            for i, nm in enumerate(safe_names, start=1)
        )
        zf.writestr("xl/workbook.xml", (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            '<sheets>' + sh_tags + '</sheets></workbook>'
        ))
        wb_rels = "".join(
            '<Relationship Id="rId%d" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
            'Target="worksheets/sheet%d.xml"/>' % (i, i)
            for i in range(1, len(sheets_spec) + 1)
        )
        zf.writestr("xl/_rels/workbook.xml.rels", (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            + wb_rels + '</Relationships>'
        ))

        for s_idx, (_name, headers, rows, _widths, _hl) in enumerate(sheets_spec, start=1):
            all_rows = [headers] + list(rows)
            xml_rows = []
            for r_idx, r in enumerate(all_rows, start=1):
                cells = []
                for c_idx, val in enumerate(r):
                    if val is None or val == "":
                        continue
                    ref = "%s%d" % (col_ref(c_idx), r_idx)
                    if isinstance(val, (int, float)) and not isinstance(val, bool):
                        cells.append('<c r="%s"><v>%s</v></c>' % (ref, val))
                    else:
                        cells.append('<c r="%s" t="inlineStr"><is><t>%s</t></is></c>' % (ref, xesc(val)))
                xml_rows.append('<row r="%d">%s</row>' % (r_idx, "".join(cells)))
            zf.writestr("xl/worksheets/sheet%d.xml" % s_idx, (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                '<sheetData>' + "".join(xml_rows) + '</sheetData></worksheet>'
            ))
    return path


# ---------------------------------------------------------------------------
# Excel
# ---------------------------------------------------------------------------
def _build_excel_sheets(o):
    sheets_spec = []

    def add_sheet(name, headers, rows, widths=None, hl=None):
        sheets_spec.append((name, headers, rows, widths, hl))

    m = o.get("meta") or {}
    v = o.get("verdict") or {}
    diag = o.get("diagnosis") or {}
    dp = o.get("datapath_summary") or {}
    pp = o.get("ping_summary") or {}
    env = o.get("env_info") or {}
    ctx = o.get("client_context") or {}

    def _fmt_ms(val):
        return ("%sms" % val) if val is not None else "—"

    ping_txt = None
    if pp.get("available") and not pp.get("disabled"):
        acs = pp.get("ac") or {}
        cs = pp.get("client") or {}
        has_valid_ping = (acs.get("recv") or 0) > 0 or (cs.get("recv") or 0) > 0
        if has_valid_ping:
            if pp.get("icmp_blocked"):
                ping_txt = "AC均值=%s(丢包%s%%) | 终端 %s ICMP无响应(禁Ping或跨网段隔离)" % (
                    _fmt_ms(acs.get("avg_ms")), acs.get("loss_pct"), pp.get("victim_ip"))
            elif cs.get("sent"):
                ping_txt = "AC均值=%s(丢包%s%%) | 终端最低=%s 均值=%s P95=%s 抖动=%s 丢包=%s%% (附加P95=%s)" % (
                    _fmt_ms(acs.get("avg_ms")), acs.get("loss_pct"), _fmt_ms(cs.get("min_ms")),
                    _fmt_ms(cs.get("avg_ms")), _fmt_ms(cs.get("p95_ms")),
                    _fmt_ms(cs.get("jitter_ms")), cs.get("loss_pct"), _fmt_ms(pp.get("wifi_delta_p95_ms")))
            elif acs.get("sent"):
                ping_txt = "AC有线基线均值=%s P95=%s 丢包=%s%%" % (
                    _fmt_ms(acs.get("avg_ms")), _fmt_ms(acs.get("p95_ms")), acs.get("loss_pct"))

    srows = [
        ["6 维全栈主定界结论", diag.get("headline", "n/a")],
        ["主故障维 / 置信度", "%s / %s" % (diag.get("primary_layer", "n/a"),
                                           diag.get("confidence", "n/a"))],
        ["因果链推理 (Causal Chain)", diag.get("causal_chain") or "单维独立结论（无级联症状混淆）"],
        ["", ""],
        ["AAC (射频锚点) / UAC (用户锚点)", "%s:%s / %s" % (
            m.get("host"), m.get("port"), env.get("uac_host") or m.get("user_host") or m.get("host"))
         if m.get("host") else ", ".join(m.get("hosts") or [])],
        ["AC 型号 / AOS 版本 / 命令成功率", "%s / %s / %s%%" % (
            env.get("ac_model") or "—", env.get("aos_version") or "—",
            env.get("command_success_rate_pct") if env.get("command_success_rate_pct") is not None else "—")],
        ["AP / 型号 / Group / 转发模式", "%s / %s / %s / %s" % (
            m.get("ap") or "—", (m.get("ap_info") or {}).get("type"),
            (m.get("ap_info") or {}).get("group"), ctx.get("forwarding_mode") or "Tunnel")],
        ["采样轮数 / 观测窗口 (s)", "%s 轮 / %.1f s" % (o.get("rounds", 0), o.get("window_s", 0))],
        ["", ""],
    ]
    if ping_txt:
        srows.append(["双路 Ping 延迟实测 (AC有线 vs 终端无线)", ping_txt])
    srows += [
        ["本 AP 射频数据空口 (% of window)",
         round(v.get("own_airtime_pct_of_window") or 0, 4)],
        ["最忙 radio (r%s) Channel Busy 均值 (%%)" % v.get("busiest_radio", "?"),
         round(v.get("max_channel_busy_avg_pct") or 0, 1)],
        ["Datapath 会话 (业务D / 已清洗噪音D / 单向候选 / Y)",
         "业务拦截=%d(持续%d) | 已清洗噪音D=%d 入向保护=%d | 单向候选=%d(DNS=%d) | Y=%d (总会话 %d)" % (
             dp.get("business_deny_count", dp.get("deny_count", 0)),
             dp.get("persisted_business_deny", dp.get("persisted_deny", 0)),
             dp.get("noise_deny_count", 0), dp.get("inbound_deny_count", 0),
             dp.get("unanswered_count", 0), dp.get("dns_unanswered_count", 0),
             dp.get("nosyn_count", 0), dp.get("total_sessions", 0))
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
    for _lk, lv in (diag.get("layers") or {}).items():
        srows.append(["[%s] %s" % (lv.get("badge") or lv.get("status"), lv.get("name")),
                      "；".join(lv.get("findings") or lv.get("missing") or [])])
    tv = o.get("target_victim")
    if tv:
        mcs = ((tv.get("record") or {}).get("mcs") or {})
        rx_mcs = ((tv.get("record") or {}).get("rx_mcs") or {})
        srows += [
            ["", ""],
            ["用户指定故障客户端", tv["mac"]],
            ["指定客户端状态 / 归因", "%s / %s (%s)" % (tv["status"], tv["attribution"], tv.get("sub_attribution") or "—")],
            ["下行 Tx MCS 主落点 / 低阶(0-3)占比",
             ("MCS%s / %.1f%% (%s, %d帧)" % (mcs["dominant"], mcs["low_pct"], mcs.get("source"), mcs["total"]))
             if mcs.get("total") else "无"],
            ["上行 Rx MCS 主落点 / 低阶(0-3)占比",
             ("MCS%s / %.1f%% (%s, %d帧)" % (rx_mcs["dominant"], rx_mcs["low_pct"], rx_mcs.get("source"), rx_mcs["total"]))
             if rx_mcs.get("total") else "无"],
            ["指定客户端说明", tv.get("note", "")],
        ]
    cp = o.get("client_profile") or {}
    if cp.get("available"):
        srows += [
            ["", ""],
            ["终端身份画像 (Vendor / Type / Hostname)",
             "%s / %s / %s (账号: %s, 在线: %s)" % (
                 cp.get("vendor"), cp.get("device_type"), cp.get("hostname"),
                 cp.get("username"), cp.get("age"))],
            ["终端能力对账 (声明 / 协商 / 当前)",
             "PHY=%s(声明 %s) | NSS=%s/%s/%s | 频宽=%s/%s/%s" % (
                 cp.get("phy"), cp.get("advertised_phy"),
                 cp.get("advertised_nss"), cp.get("negotiated_nss"), cp.get("current_nss"),
                 cp.get("advertised_width"), cp.get("negotiated_width"), cp.get("current_width"))],
            ["802.11k / 11v / 11r / 11w",
             "11k=%s | 11v=%s | 11r=%s | 11w=%s" % (
                 cp.get("dot11k"), cp.get("dot11v"), cp.get("dot11r"), cp.get("dot11w"))],
        ]
    add_sheet("summary", ["项目", "值"], srows, [46, 82])

    rc = o.get("roaming_chain") or {}
    rc_evs = rc.get("events") or []
    if rc_evs:
        rc_rows = [[
            ev.get("ts"),
            "%s / %s (%s ch%s)" % (ev.get("source_ap"), ev.get("source_bssid"), ev.get("source_band"), ev.get("source_chan")),
            "%s / %s (%s ch%s)" % (ev.get("target_ap"), ev.get("target_bssid"), ev.get("target_band"), ev.get("target_chan")),
            "%s -> %s" % (ev.get("source_rssi") if ev.get("source_rssi") is not None else "Unknown",
                          ev.get("target_rssi") if ev.get("target_rssi") is not None else "Unknown"),
            ("%.1fs" % ev["interval_since_prev_s"]) if ev.get("interval_since_prev_s") is not None else "Unknown",
            ev.get("roam_method"),
            "是" if ev.get("same_ap_band_switch") else "否",
        ] for ev in rc_evs]
        add_sheet("漫游事件链", ["切换时间", "源 AP / BSSID", "目标 AP / BSSID", "前/后信号", "距上次切换", "漫游方式", "同AP跨频段"],
                  rc_rows, [20, 34, 34, 18, 12, 22, 12])

    # ---- Aruba 专家处方 Playbook ----
    recs = diag.get("recommendations") or []
    if recs:
        rec_rows = [[r.get("priority"), r.get("layer"), r.get("title"), r.get("action")] for r in recs]
        add_sheet("专家排障处方(Playbook)", ["优先级", "归属维度", "根因治理事项", "ArubaOS 8 核查与优化建议"],
                  rec_rows, [10, 18, 34, 78], list(range(len(rec_rows))))

    # ---- radio ----
    rr, rhl = [], []
    for i, (rd, r) in enumerate(sorted((o.get("radio") or {}).items())):
        pr = (o.get("per_radio") or {}).get(rd, {})
        if (r.get("channel_changes") or 0) > 0 or (r.get("radio_resets") or 0) > 0:
            rhl.append(i)
        rr.append([
            "r%s" % rd, r.get("band"), r.get("chan"), r.get("width_mhz"), r.get("vaps_count"), r.get("eirp"),
            round(r["channel_busy_1s_avg"], 1) if r.get("channel_busy_1s_avg") is not None else None,
            r.get("channel_busy_1s_p95"), r.get("channel_busy_1s_max"),
            r.get("microburst_max"), r.get("microburst_p95"), r.get("microburst_over_50_cnt"),
            r.get("noise_floor"), r.get("phy_err_per_s"),
            r.get("wmm_total_drops"), r.get("ps_queue_timeouts"),
            r.get("channel_changes"), r.get("radio_resets"),
            round(r.get("ap_total_airtime_pct") or 0, 3),
            pr.get("n_clients"),
            round(pr.get("effective_own_airtime_pct") or 0, 3),
        ])
    if rr:
        add_sheet("radio", [
            "radio", "频段", "信道", "频宽MHz", "VAP数", "EIRP(dBm)",
            "CH_BUSY均值%", "CH_BUSY_P95%", "CH_BUSY最大%",
            "100ms微突发峰值%", "微突发P95%", "微突发>=50次数", "噪声底(dBm)", "PHY错帧/s",
            "WMM丢包", "省电超时", "信道切换", "Radio重置",
            "AP级空口%", "客户端数", "本AP有效空口%"], rr,
            [8, 8, 8, 9, 7, 10, 13, 13, 13, 15, 11, 14, 11, 11, 10, 10, 10, 10, 12, 10, 14], rhl)

    # ---- clients ----
    cr, hl = [], []
    for i, r in enumerate(o.get("clients") or []):
        mcs = r.get("mcs") or {}
        rx_mcs = r.get("rx_mcs") or {}
        if (r.get("health_c_delta") is not None and r["health_c_delta"] <= -10) or (
                tv and r["mac"] == tv.get("mac")):
            hl.append(i)
        cr.append([
            r["mac"], ("r%s" % r["radio"]) if r.get("radio") is not None else None,
            r.get("essid"), r.get("forwarding_mode") or "Tunnel", r.get("bss_chan"), r.get("rounds_present"),
            r.get("airtime_us"),
            round(r.get("airtime_share_pct") or 0, 2),
            round(r.get("airtime_pct_of_window") or 0, 4),
            r.get("peak_round_airtime_pct"),
            round(r["tx_throughput_mbps"], 4) if r.get("tx_throughput_mbps") is not None else None,
            round(r["rx_throughput_mbps"], 4) if r.get("rx_throughput_mbps") is not None else None,
            r.get("tx_pkts"), r.get("tx_retries"),
            round(r["retry_rate_pct"], 2) if r.get("retry_rate_pct") is not None else None,
            round(r["rx_retry_rate_pct"], 2) if r.get("rx_retry_rate_pct") is not None else None,
            r.get("tx_dropped_after_retry", 0),
            ("MCS%s" % mcs["dominant"]) if mcs.get("total") else None,
            mcs.get("low_pct") if mcs.get("total") else None,
            ("MCS%s" % rx_mcs["dominant"]) if rx_mcs.get("total") else None,
            rx_mcs.get("low_pct") if rx_mcs.get("total") else None,
            r.get("tx_rate_end"), r.get("rx_rate_end"),
            r.get("ack_snr_min"), r.get("rx_snr_min"),
            r.get("health_c_start"), r.get("health_c_end"),
            (r.get("wmm_vo_drops") or 0) + (r.get("wmm_vi_drops") or 0) + (r.get("wmm_be_drops") or 0),
            r.get("ps_timeouts"), r.get("ps_state_end"), r.get("station_error"),
        ])
    if cr:
        add_sheet("clients", [
            "MAC", "radio", "ESSID", "转发模式", "信道", "在线轮数", "airtime(us)",
            "air占比%", "占窗口%", "单轮峰值%", "下行Mbps", "上行Mbps",
            "ΔTx_Pkts", "ΔTx_Retries", "下行重传%", "上行重传%", "重传耗尽丢包",
            "下行主MCS", "下行低阶%", "上行主MCS", "上行低阶%",
            "PHY_Tx", "PHY_Rx", "最低ACK_SNR", "最低Rx_SNR", "health起", "health止",
            "WMM丢包", "省电超时", "PS状态", "station错误"], cr,
            [18, 7, 12, 10, 8, 9, 12, 10, 10, 10, 11, 11, 10, 11, 10, 10, 12,
             10, 10, 10, 10, 9, 9, 11, 11, 9, 9, 9, 9, 11, 18], hl)

    # ---- 指定受害者 + 逐轮 ----
    if tv and tv.get("record"):
        r = tv["record"]
        mcs = r.get("mcs") or {}
        rx_mcs = r.get("rx_mcs") or {}
        cap_aud = o.get("capability_audit") or {}
        clu_aud = o.get("cluster_anchor_audit") or {}
        tr = [
            ["MAC", tv["mac"]],
            ["状态 / 归因 / 子类", "%s / %s / %s" % (tv["status"], tv["attribution"], tv.get("sub_attribution") or "—")],
            ["说明", tv.get("note", "")],
            ["自身射频/链路预算/队列实证", "；".join(tv.get("self_signal_flags") or []) or "无"],
            ["radio / 频段 / EIRP", "r%s (%s) / %s dBm" % (
                tv.get("radio"), tv.get("radio_band"), tv.get("radio_eirp"))],
            ["运行能力(phy) / 网卡最高能力(phy_cap)", "%s / %s" % (
                cap_aud.get("operational_phy") or r.get("phy_type") or "—",
                cap_aud.get("max_capable_phy") or "—")],
            ["终端能力标志 / VAP 协议特性", "终端=%s | VAP=%s (WMM=%s, ListenInt=%s)" % (
                ",".join(cap_aud.get("client_capabilities") or []) or "—",
                ",".join(cap_aud.get("vap_features") or []) or "基础",
                cap_aud.get("vap_wmm") or "—",
                cap_aud.get("listen_interval") if cap_aud.get("listen_interval") is not None else "—")],
            ["A-MPDU 聚合率 / 空口膨胀系数 / 多天线链 SNR", "聚合率=%s | 膨胀系数=%s | 天线链=%s" % (
                ("%s%%" % r["ampdu_aggr_pct"]) if r.get("ampdu_aggr_pct") is not None else "n/a",
                ("%sx" % r["airtime_inflation_ratio"]) if r.get("airtime_inflation_ratio") is not None else "n/a",
                "/".join("%s:%sdB" % (k, v) for k, v in sorted((r.get("ctl_chain_snrs") or {}).items())) or "—")],
            ["Cluster 锚点映射 (UAC/S-UAC/AAC)", "Bucket=%s | Active UAC=%s | Standby S-UAC=%s (同步=%s, User/PTK=%s) | AAC=%s" % (
                clu_aud.get("bucket") if clu_aud.get("bucket") is not None else "—",
                clu_aud.get("uac_host") or "—",
                clu_aud.get("standby_uac") or "无",
                ("已就绪" if clu_aud.get("s_uac_synced") else "未同步") if clu_aud.get("s_uac_checked") else "—",
                clu_aud.get("s_uac_user_ptk") or "—",
                clu_aud.get("aac_host") or "—")],
            ["下行 Tx MCS 分布",
             "主落点 MCS%s，低阶(0-3)=%.1f%%，高阶(7+)=%.1f%% (%s)" % (
                 mcs["dominant"], mcs["low_pct"], mcs["high_pct"], mcs.get("source"))
             if mcs.get("total") else "无"],
            ["上行 Rx MCS 分布",
             "主落点 MCS%s，低阶(0-3)=%.1f%%，高阶(7+)=%.1f%% (%s)" % (
                 rx_mcs["dominant"], rx_mcs["low_pct"], rx_mcs["high_pct"], rx_mcs.get("source"))
             if rx_mcs.get("total") else "无"],
            ["ACK SNR / 数据 Rx SNR (最低)", "%s dB / %s dB (差值 %s dB)" % (
                r.get("ack_snr_min"), r.get("rx_snr_min"), r.get("snr_gap_db"))],
            ["下行 / 上行重传率 / 重传耗尽丢包", "%s%% / %s%% / %d 帧" % (
                round(r["retry_rate_pct"], 2) if r.get("retry_rate_pct") is not None else "n/a",
                round(r["rx_retry_rate_pct"], 2) if r.get("rx_retry_rate_pct") is not None else "n/a",
                r.get("tx_dropped_after_retry", 0))],
            ["WMM 丢包 / 省电超时", "VO=%d VI=%d BE=%d / PS=%d" % (
                r.get("wmm_vo_drops", 0), r.get("wmm_vi_drops", 0), r.get("wmm_be_drops", 0), r.get("ps_timeouts", 0))],
        ]
        add_sheet("指定受害者", ["项目", "值"], tr, [36, 86])

        sr = []
        for e in (tv.get("series") or []):
            vd = e.get("victim") or {}
            sr.append([
                e["round"], e.get("iso"), e.get("radio_busy_1s"), e.get("radio_microburst_max"),
                vd.get("health_c"), vd.get("ack_snr"), vd.get("rx_snr"),
                vd.get("tx_rate"), vd.get("rx_rate"),
                vd.get("tx_retry_pct"), vd.get("rx_retry_pct"),
                vd.get("retry_drops", 0), vd.get("wmm_drops"), vd.get("ps_timeouts"), vd.get("ps_state"),
            ])
        if sr:
            add_sheet("指定受害者逐轮", [
                "轮", "时间", "CH_BUSY%", "微突发峰值%", "health", "ACK_SNR", "Rx_SNR",
                "PHY_Tx", "PHY_Rx", "下行重传%", "上行重传%", "重传丢包", "WMM丢包", "省电超时", "PS状态"],
                sr, [6, 20, 10, 12, 9, 9, 9, 9, 9, 10, 10, 10, 10, 10, 11])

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
                x.get("correlation_verdict"),
            ])
        add_sheet("卡顿打点对齐", [
            "打点时间", "标签", "最近轮次", "时间差(s)", "CH_BUSY%", "微突发峰值%",
            "终端RTT(ms)", "无线附加RTT(ms)", "下行重传%", "上行重传%", "WMM丢包", "省电超时", "打点闭环结论"], ler,
            [14, 12, 10, 10, 10, 12, 12, 14, 10, 10, 9, 9, 44])

    # ---- 2.4G + 5G 同频/主副重叠邻居 ----
    ccr = []
    for key, bname in (("cochannel_5g", "5GHz"), ("cochannel_24g", "2.4GHz")):
        cc = o.get(key) or {}
        if not cc.get("available"):
            continue
        for rd, cr_d in sorted((cc.get("radios") or {}).items()):
            for g in cr_d["neighbors"]:
                okind = ("主副信道错位碰撞(ACI)" if g.get("pri_sec_collision")
                         else ("同信道块不同主信道(CCI)" if g.get("overlap_kind") == "cochannel_diff_primary" else ("同主信道(CCI)" if g["same_primary"] else g.get("overlap_kind", "重叠"))))
                ccr.append([
                    bname, "r%s" % rd, cr_d["chan"], g.get("bssid_display") or (g["bssid_base"] + ":*"),
                    ", ".join(g["essids"]), g["ap_type"], g["chan"], g["width"],
                    okind, ", ".join(str(x) for x in g["overlap_channels"]),
                    g["nstas"], ("-%s" % g["curr_rssi"]) if g["curr_rssi"] else None,
                    ("%s%s" % (g["rssi_age_s"], " [陈旧]" if g.get("stale") else ""))
                    if g.get("rssi_age_s") is not None else None,
                ])
    if ccr:
        add_sheet("同频与重叠邻居", [
            "频段", "radio", "本AP信道", "邻居物理AP", "ESSID", "类型",
            "邻居信道", "带宽", "干扰耦合类型", "重叠子信道", "终端数", "RSSI(dBm)", "age(s)"], ccr,
            [8, 7, 14, 20, 22, 14, 10, 9, 20, 14, 8, 12, 14])

    # ---- 会话与上游(双向回包黑洞 + 业务D + R重定向) ----
    dyr, dy_hl = [], []
    for r in (dp.get("unanswered_samples") or []):
        dy_hl.append(len(dyr))
        dyr.append(["单向未回包会话候选", r.get("src"), r.get("dst"), r.get("prot"), r.get("dport"),
                    r.get("flags"), "Fwd=%s包 / Rev=%s包" % (r.get("pkts"), r.get("rev_pkts", 0))])
    for r in (dp.get("business_deny_samples") or dp.get("deny_samples") or []):
        if r.get("noise"):
            continue
        dy_hl.append(len(dyr))
        dyr.append(["D (业务ACL拦截)", r.get("src"), r.get("dst"), r.get("prot"), r.get("dport"), r.get("flags"), ""])
    for r in (dp.get("redirect_samples") or []):
        dy_hl.append(len(dyr))
        dyr.append(["R (Portal重定向)", r.get("src"), r.get("dst"), r.get("prot"), r.get("dport"), r.get("flags"), ""])
    for r in (dp.get("nosyn_samples") or []):
        dy_hl.append(len(dyr))
        dyr.append(["Y (No-SYN会话)", r.get("src"), r.get("dst"), r.get("prot"), r.get("dport"), r.get("flags"), ""])
    gs = m.get("ap_gre_system") or {}
    if (gs.get("gre") or {}).get("nonzero_drops"):
        for k, val in gs["gre"]["nonzero_drops"].items():
            dyr.append(["AP GRE 计数", k, str(val), "", "", "", "show ap debug gre-tun-stats"])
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
        add_sheet("会话与上游(D-Y)", ["类型", "源/指标", "目的/值", "协议", "目的端口", "Flags", "包数与详情"],
                  dyr, [22, 18, 18, 8, 10, 12, 48], dy_hl)

    # ---- 终端与连接证据 ----
    evr = []
    oe = o.get("offline_evidence")
    ce = o.get("client_evidence")
    if oe:
        for h in oe.get("blacklist_hits") or []:
            evr.append(["黑名单命中", h["host"], json.dumps(h["rows"], ensure_ascii=False)[:220], "高危"])
        for al in oe.get("alerts") or []:
            evr.append(["Trail Alert", al.get("host"), json.dumps(al.get("row"), ensure_ascii=False)[:220], "控制器告警"])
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
        for al in tr.get("alerts") or []:
            evr.append(["Trail Alert", tr.get("host"), json.dumps(al, ensure_ascii=False)[:220], "控制器告警"])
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
        add_sheet("终端与连接证据", ["类别", "时间/主机", "内容", "详情"], evr, [16, 22, 58, 42])

    mmg = diag.get("mm_manual_guide") or []
    if mmg:
        mmr = [[g["item"], g["scope"], g["risk"], g["enable_hint"], g["rollback_hint"]]
               for g in mmg]
        add_sheet("MM手工排障指引(只读声明)", ["调试项", "生效层级", "现网风险", "人工开启参考", "回滚命令"],
                  mmr, [24, 24, 34, 48, 36])

    csum = o.get("command_summary") or []
    if csum:
        cr_cmd = [[c.get("stage"), c.get("host"), c.get("cmd"), c.get("status"),
                   c.get("count"), c.get("avg_ms"), c.get("note")] for c in csum]
        add_sheet("采集命令清单", ["阶段", "目标 AC", "只读命令 (show)", "状态", "次数", "平均耗时(ms)", "数据清洗与说明"],
                  cr_cmd, [14, 16, 52, 10, 8, 13, 44])
    return sheets_spec


def _safe_excel_val(v):
    """防护 Excel 公式注入：对以 = + - @ \\t \\r 开头的字符串添加前导单引号强制按纯文本渲染。"""
    if isinstance(v, str) and v and v[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + v
    return v


def write_excel(o, path):
    sheets_spec = _build_excel_sheets(o)
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Font, PatternFill, Alignment
        from openpyxl.utils import get_column_letter
    except ImportError:
        return _write_xlsx_stdlib(sheets_spec, path)

    wb = Workbook()
    hfill = PatternFill("solid", fgColor="1F3864")
    hfont = Font(bold=True, color="FFFFFF", size=10)
    warn = PatternFill("solid", fgColor="FCE4D6")
    wb.remove(wb.active)

    for name, headers, rows, widths, hl in sheets_spec:
        ws = wb.create_sheet(name[:31])
        ws.append([_safe_excel_val(h) for h in headers])
        for c in range(1, len(headers) + 1):
            cell = ws.cell(row=1, column=c)
            cell.fill = hfill
            cell.font = hfont
            cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        for r in rows:
            ws.append([_safe_excel_val(x) for x in r])
        for i, w in enumerate(widths or [16] * len(headers), start=1):
            ws.column_dimensions[get_column_letter(i)].width = w
        ws.freeze_panes = "A2"
        if hl:
            for ri in hl:
                for c in range(1, len(headers) + 1):
                    ws.cell(row=ri + 2, column=c).fill = warn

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
.wrap{max-width:1120px;margin:0 auto;padding:0 28px}
header{background:#fff;color:var(--ink);padding:36px 0 28px;margin-bottom:26px;border-bottom:3px solid var(--orange)}
header .kicker{font-size:12px;letter-spacing:.2em;text-transform:uppercase;color:var(--orange);font-weight:700;margin-bottom:8px}
header h1{font-size:30px;line-height:1.18;font-weight:800}
header .sub{margin-top:10px;font-size:14px;color:var(--grey);max-width:860px}
.meta{margin-top:16px;display:flex;flex-wrap:wrap;gap:8px}
.meta span{background:#f2f4f8;border:1px solid var(--line);padding:4px 11px;font-size:12px;border-radius:16px;color:#4b5565}
h2{font-size:20px;font-weight:800;margin:34px 0 6px}
h2 .num{color:var(--orange);margin-right:10px}
.rule{height:3px;background:var(--orange);width:44px;margin:8px 0 16px;border-radius:2px}
.verdict{background:#fff;border:1px solid var(--line);border-left:5px solid var(--red);border-radius:10px;padding:20px 24px;margin:18px 0;box-shadow:0 1px 4px rgba(16,24,40,.05)}
.verdict.ok{border-left-color:var(--green)}
.verdict .tag{display:inline-block;background:#fdeeed;color:#c53030;font-size:11.5px;font-weight:700;padding:3px 10px;border-radius:12px;margin-bottom:8px}
.verdict.ok .tag{background:#e9faf3;color:#018a5e}
.verdict h3{font-size:18px;font-weight:750;margin-bottom:6px}
.causal{margin-top:8px;padding:8px 12px;background:#fff4e8;border-left:3px solid var(--orange);border-radius:0 6px 6px 0;font-size:13px;color:#334155}
.playbook{background:#fff;border:1px solid var(--line);border-left:4px solid var(--orange);border-radius:10px;padding:16px 20px;margin:16px 0}
.playbook h4{font-size:14.5px;font-weight:750;margin-bottom:10px;color:var(--ink)}
.pb-item{display:flex;gap:10px;align-items:flex-start;padding:8px 0;border-top:1px solid var(--line);font-size:13px}
.pb-item:first-of-type{border-top:0}
.pb-prio{font-family:"SF Mono",Menlo,monospace;font-size:11px;font-weight:700;padding:2px 7px;border-radius:6px;background:#fdeeed;color:#c53030;white-space:nowrap}
.pb-prio.P1{background:#fef6e7;color:#b4690e}.pb-prio.P2{background:#eaf5f8;color:#147d9b}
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
.mcs-grid{display:grid;grid-template-columns:1fr 1fr;gap:14px}
.mcs-bars{display:flex;align-items:flex-end;gap:6px;height:118px;padding:14px 8px 4px;border-bottom:1px solid var(--line)}
.mcs-col{flex:1;display:flex;flex-direction:column;align-items:center;gap:4px;font-size:10.5px;color:#4b5565}
.mcs-bar{width:100%;max-width:30px;border-radius:4px 4px 0 0;background:var(--blue)}
.mcs-bar.low{background:var(--red)}.mcs-bar.mid{background:var(--amber)}.mcs-bar.high{background:var(--green)}
footer{margin-top:44px;padding-top:16px;border-top:1px solid var(--line);font-size:12px;color:var(--grey)}
@media(max-width:900px){.layers,.mcs-grid{grid-template-columns:1fr}}
"""


def esc(s):
    return html.escape(str(s)) if s is not None else "—"


def timeline_svg(series, lag_events=None, width=1000, height=220):
    if not series:
        return "<p class='note'>无逐轮序列</p>"
    pad_l, pad_r, pad_t, pad_b = 46, 20, 22, 32
    pw, ph = width - pad_l - pad_r, height - pad_t - pad_b
    n = len(series)
    step = pw / max(n - 1, 1)
    round_to_idx = {e.get("round"): idx for idx, e in enumerate(series)}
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
        r_id = ev.get("nearest_round")
        s_idx = round_to_idx.get(r_id)
        if s_idx is not None:
            ex = pad_l + s_idx * step
            out.append('<line x1="%.1f" y1="%d" x2="%.1f" y2="%d" stroke="#e84c3d" stroke-width="2" stroke-dasharray="4 3"/>'
                       % (ex, pad_t, ex, pad_t + ph))
            out.append('<text x="%.1f" y="%d" font-size="10.5" fill="#e84c3d" text-anchor="middle" font-weight="700">★卡顿</text>'
                       % (ex, pad_t - 5))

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
        out.append('<text x="%.1f" y="%d" font-size="10" fill="#777" text-anchor="middle">R%s</text>'
                   % (x, height - 10, e.get("round", i + 1)))
    out.append('<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="#bbb"/>' % (pad_l, pad_t + ph, width - pad_r, pad_t + ph))
    out.append("</svg>")
    return "".join(out)


def _single_mcs_card(mcs, label):
    if not mcs or not mcs.get("total"):
        return ""
    dist = mcs.get("dist") or {}
    tot = mcs["total"]
    mx = max(dist.values()) if dist else 1
    max_idx = max([11] + [int(k) for k in dist.keys()])
    cols = []
    for i in range(max_idx + 1):
        cnt = dist.get(str(i), 0)
        p = cnt / tot * 100.0 if tot else 0.0
        h = max(2, int(round(cnt / mx * 84))) if cnt else 2
        cls = "low" if i <= 3 else ("mid" if i <= 6 else "high")
        cols.append("<div class='mcs-col'><span>%s</span><div class='mcs-bar %s' style='height:%dpx' title='MCS%d: %d 帧 (%.1f%%)'></div><b>M%d</b></div>"
                    % (("%.0f%%" % p if p >= 1 else ""), cls, h, i, cnt, p, i))
    return ("<div class='chart'><h4>%s（主 MCS%s · 低阶 0–3 占 %.1f%% · 高阶 7+ 占 %.1f%%）</h4>"
            "<p class='note'>红=低阶抗噪降速(0–3) · 琥珀=中阶(4–6) · 绿=高阶高速(7+) · 来源：%s (%d 帧)</p>"
            "<div class='mcs-bars'>%s</div></div>"
            % (esc(label), esc(mcs.get("dominant")), mcs.get("low_pct") or 0, mcs.get("high_pct") or 0,
               "采样窗口增量" if mcs.get("source") == "window_delta" else "累计参考", tot, "".join(cols)))


def mcs_html(rec):
    if not rec:
        return ""
    tx_c = _single_mcs_card(rec.get("mcs"), "下行 Tx MCS 速率分布 (AP → 终端)")
    rx_c = _single_mcs_card(rec.get("rx_mcs"), "上行 Rx MCS 速率分布 (终端 → AP)")
    if tx_c and rx_c:
        return "<div class='mcs-grid'>%s%s</div>" % (tx_c, rx_c)
    return tx_c or rx_c


def write_html(o, path):
    m = o.get("meta") or {}
    diag = o.get("diagnosis") or {}
    tv = o.get("target_victim")
    le = o.get("lag_event_correlations") or []
    dp = o.get("datapath_summary") or {}
    pp = o.get("ping_summary") or {}
    env = o.get("env_info") or {}
    ctx = o.get("client_context") or {}
    cap_aud = o.get("capability_audit") or {}
    clu_aud = o.get("cluster_anchor_audit") or {}
    env_spans = []
    if env.get("ac_model") or env.get("aos_version"):
        env_spans.append("<span>%s · AOS %s</span>" % (esc(env.get("ac_model") or "Aruba AC"), esc(env.get("aos_version") or "—")))
    if clu_aud.get("bucket") is not None:
        env_spans.append("<span>Bucket %s · UAC %s · S-UAC %s · AAC %s</span>" % (
            esc(clu_aud.get("bucket")), esc(clu_aud.get("uac_host")),
            esc(clu_aud.get("standby_uac") or "—"), esc(clu_aud.get("aac_host"))))
    elif env.get("uac_host") and env.get("aac_host") and env.get("uac_host") != env.get("aac_host"):
        env_spans.append("<span>UAC %s · AAC %s</span>" % (esc(env.get("uac_host")), esc(env.get("aac_host"))))
    if cap_aud.get("operational_phy"):
        env_spans.append("<span>PHY %s%s</span>" % (
            esc(cap_aud.get("operational_phy")),
            (" (最高 %s)" % esc(cap_aud["max_capable_phy"])) if cap_aud.get("max_capable_phy") else ""))
    if ctx.get("forwarding_mode"):
        env_spans.append("<span>转发 %s</span>" % esc(ctx.get("forwarding_mode")))
    if env.get("command_success_rate_pct") is not None:
        env_spans.append("<span>命令成功率 %s%%</span>" % esc(env.get("command_success_rate_pct")))

    P = [
        "<!DOCTYPE html><html lang='zh-CN'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width,initial-scale=1'>",
        "<title>Aruba 全栈 6 维专家因果取证报告 · %s</title>" % esc(m.get("ap") or m.get("victim_mac")),
        "<style>%s</style></head><body>" % CSS,
        "<header><div class='wrap'>",
        "<div class='kicker'>Aruba AOS8 Full-Stack 6D Causal Forensics · v4.1.5 · show-only</div>",
        "<h1>Aruba 全栈 6 维无线故障因果归因报告</h1>",
        "<div class='sub'>对齐 Aruba ACMX 专家体系：UAC/AAC 双平面、Tunnel/Bridge 转发感知、下行 MCS/双向 PHY Rate/双 SNR 链路预算、频谱四象限细分与会话增量定界（全程只读 show）。</div>",
        "<div class='meta'>",
        "<span>AP %s</span>" % esc(m.get("ap") or "离线取证"),
        "<span>终端 %s</span>" % esc(m.get("victim_mac") or "全 AP 体检"),
        "<span>%d 轮 · %.1fs</span>" % (o.get("rounds", 0), o.get("window_s", 0)),
        "".join(env_spans),
        ("<span style='background:#fef6e7;color:#b4690e;border-color:#f5d08a'>⚠ AC 时钟偏差 %+.0fs（日志已换算对齐，建议核查 NTP）</span>"
         % float((m.get("ac_clock") or {}).get("clock_offset_s") or 0))
        if abs(float((m.get("ac_clock") or {}).get("clock_offset_s") or 0)) >= 15.0 else "",
        "</div></div></header><div class='wrap'>",
    ]

    is_clean = diag.get("primary_layer") == "CLEAN"
    causal_html = ("<div class='causal'><b>因果链推导：</b>%s</div>" % esc(diag["causal_chain"])) if diag.get("causal_chain") else ""
    P.append("<div class='verdict%s'><span class='tag'>主定界：%s · 置信度 %s</span>"
             "<h3>%s</h3>%s</div>" % (
                 " ok" if is_clean else "",
                 esc(diag.get("primary_layer")), esc(diag.get("confidence")),
                 esc(diag.get("headline")), causal_html))

    recs = diag.get("recommendations") or []
    if recs:
        P.append("<div class='playbook'><h4>ArubaOS 8 专家排障与优化处方（只读诊断建议）</h4>")
        for r in recs:
            P.append("<div class='pb-item'><span class='pb-prio %s'>%s · %s</span>"
                     "<div><b>%s</b><div style='color:#4b5565;font-size:12.5px;margin-top:2px'>%s</div></div></div>"
                     % (esc(r.get("priority")), esc(r.get("priority")), esc(r.get("layer")),
                        esc(r.get("title")), esc(r.get("action"))))
        P.append("</div>")

    def _hms(val):
        return ("%sms" % esc(val)) if val is not None else "—"

    if pp.get("available") and not pp.get("disabled"):
        acs = pp.get("ac") or {}
        cs = pp.get("client") or {}
        has_valid_ping = (acs.get("recv") or 0) > 0 or (cs.get("recv") or 0) > 0
        if has_valid_ping:
            if pp.get("icmp_blocked"):
                P.append("<div class='chart'><h4>双路延迟实测（ICMP Ping）</h4><p class='note'>有线至 AC(%s) 均值 <b>%s</b> / P95 %s / 丢包 %s%%；终端 %s <b>ICMP 无响应（禁 Ping 或跨网段隔离/NAT）</b>。</p></div>"
                         % (esc(pp.get("ac_host")), _hms(acs.get("avg_ms")), _hms(acs.get("p95_ms")), esc(acs.get("loss_pct")), esc(pp.get("victim_ip"))))
            elif cs.get("sent"):
                pmode = "TCP" if pp.get("client_probe_mode") == "tcp" else "ICMP"
                P.append("<div class='chart'><h4>双路并发延迟实测（运维机每 2s 并发探测：AC 有线基线 vs 终端 %s）</h4>"
                         "<p class='note'>AC(%s)：均值 <b>%s</b> · P95 %s · 丢包 %s%% &nbsp;|&nbsp; 终端(%s)：最低 <b>%s</b> · 均值 <b>%s</b> · P95 <b>%s</b> · 抖动 <b>%s</b> · 丢包 <b>%s%%</b> &nbsp;|&nbsp; 无线附加 P95：<b>%s</b>（样本 %s 包）</p></div>"
                         % (pmode, esc(pp.get("ac_host")), _hms(acs.get("avg_ms")), _hms(acs.get("p95_ms")), esc(acs.get("loss_pct")),
                            esc(pp.get("victim_ip")), _hms(cs.get("min_ms")), _hms(cs.get("avg_ms")), _hms(cs.get("p95_ms")),
                            _hms(cs.get("jitter_ms")), esc(cs.get("loss_pct")), _hms(pp.get("wifi_delta_p95_ms")), esc(cs.get("sent"))))

    cp = o.get("client_profile") or {}
    if cp.get("available"):
        def _cap_pill(val):
            v = str(val or "Unknown")
            if v == "Supported":
                return "<span style='display:inline-block;padding:1px 7px;border-radius:10px;background:#e6f6ec;color:#1b7a43;font-weight:600;font-size:11.5px'>Supported</span>"
            if v == "Unsupported":
                return "<span style='display:inline-block;padding:1px 7px;border-radius:10px;background:#fdecec;color:#b42318;font-weight:600;font-size:11.5px'>Unsupported</span>"
            return "<span style='display:inline-block;padding:1px 7px;border-radius:10px;background:#eef1f5;color:#5b667a;font-size:11.5px'>Unknown</span>"

        st_badge = (
            "<span style='background:#e6f6ec;color:#1b7a43;padding:2px 8px;border-radius:10px;font-size:11.5px;font-weight:600'>Connected</span>"
            if cp.get("status") == "Connected" else
            "<span style='background:#fdecec;color:#b42318;padding:2px 8px;border-radius:10px;font-size:11.5px;font-weight:600'>%s</span>" % esc(cp.get("status") or "Unknown")
        )
        mismatch_note = (
            "<div class='note' style='color:#b4690e;margin-top:6px'>⚠ 历史抓包中的 ap_association 关联行 MAC 与目标终端不匹配，已自动丢弃以防串台，能力字段诚实标为 Unknown。</div>"
            if cp.get("assoc_mac_mismatch") else ""
        )
        P.append(
            "<div class='chart' style='margin-bottom:16px'>"
            "<h4 style='display:flex;justify-content:space-between;align-items:center'>"
            "<span>终端身份与能力画像（Client Identity Profile · <span class='mono'>%s</span>）</span>%s</h4>"
            "<table style='margin-top:6px'><tbody>"
            "<tr><th>厂商 (OUI)</th><td>%s</td><th>设备类型</th><td>%s</td><th>主机名 / 账号</th><td>%s / %s</td></tr>"
            "<tr><th>IP / SSID / 在线时长</th><td><span class='mono'>%s</span> · %s · %s</td><th>当前 PHY</th><td class='mono'>%s</td><th>硬件声明 PHY</th><td class='mono'>%s</td></tr>"
            "<tr><th>空间流 (声明/协商/当前)</th><td>%s / %s / <b>%s</b></td><th>频宽 (声明/协商/当前)</th><td>%s / %s / <b>%s</b></td>"
            "<th>802.11k/v/r/w</th><td>11k %s · 11v %s · 11r %s · 11w %s</td></tr>"
            "</tbody></table>%s</div>" % (
                esc(cp.get("mac")), st_badge,
                esc(cp.get("vendor")), esc(cp.get("device_type")),
                esc(cp.get("hostname")), esc(cp.get("username")),
                esc(cp.get("ip")), esc(cp.get("essid")), esc(cp.get("age")),
                esc(cp.get("phy")), esc(cp.get("advertised_phy")),
                esc(cp.get("advertised_nss")), esc(cp.get("negotiated_nss")), esc(cp.get("current_nss")),
                esc(cp.get("advertised_width")), esc(cp.get("negotiated_width")), esc(cp.get("current_width")),
                _cap_pill(cp.get("dot11k")), _cap_pill(cp.get("dot11v")),
                _cap_pill(cp.get("dot11r")), _cap_pill(cp.get("dot11w")),
                mismatch_note,
            )
        )

    P.append("<div class='layers'>")
    for _lk, lv in (diag.get("layers") or {}).items():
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

    # 01 时间轴 + 双向 MCS 分布
    if tv and tv.get("series"):
        s01_title = "空口微突发、卡顿打点闭环与下行 MCS 分布（%d 轮采样 → %d 个差分区间）" % (o.get("rounds") or 0, max(0, (o.get("rounds") or 0) - 1)) if le else "空口微突发与下行 MCS 分布（%d 轮采样 → %d 个差分区间）" % (o.get("rounds") or 0, max(0, (o.get("rounds") or 0) - 1))
        P.append("<h2><span class='num'>01</span>%s</h2><div class='rule'></div>" % s01_title)
        P.append("<div class='chart'><h4>所在 Radio (r%s) Channel Busy 1s（青蓝）vs 100ms 微突发峰值（Aruba 橙虚线）</h4>"
                 "<p class='note'>%s微突发取自 radio-stats @ beacon intvl。</p>%s</div>"
                 % (esc(tv.get("radio")), "红色虚线为玩家现场标记的卡顿瞬间；" if le else "", timeline_svg(tv["series"], le)))
        P.append(mcs_html(tv.get("record")))

    # 02 Radio 汇总表
    if o.get("radio"):
        P.append("<h2><span class='num'>02</span>Radio 侧空口、底噪、PHY 错帧与队列丢包</h2><div class='rule'></div>")
        P.append("<table><thead><tr><th>radio</th><th>频段/信道/频宽</th><th>VAP数</th><th>EIRP</th><th>CH_BUSY 均值/P95/最大</th>"
                 "<th>100ms微突发峰值/P95</th><th>底噪 / PHY错帧</th><th>本AP有效空口</th>"
                 "<th>WMM/PS丢包</th><th>信道切换</th></tr></thead><tbody>")
        for rd, r in sorted(o["radio"].items()):
            pr = (o.get("per_radio") or {}).get(rd, {})
            bad_r = (r.get("channel_changes") or 0) > 0 or (r.get("radio_resets") or 0) > 0
            nf_phy = "%s dBm / %s/s" % (
                r.get("noise_floor") if r.get("noise_floor") is not None else "—",
                r.get("phy_err_per_s") if r.get("phy_err_per_s") is not None else "—")
            P.append("<tr%s><td class='mono'>r%s</td><td>%s / %s (%sMHz)</td><td>%s</td><td>%s dBm</td><td>%.1f%% / %s%% / %s%%</td>"
                     "<td><b>%s%%</b> / %s%%</td><td>%s</td><td>%.2f%%</td>"
                     "<td>%d / %d</td><td>%d</td></tr>" % (
                         " class='bad'" if bad_r else "",
                         rd, esc(r.get("band")), esc(r.get("chan")), esc(r.get("width_mhz") or 20),
                         esc(r.get("vaps_count") or "—"), esc(r.get("eirp")),
                         r.get("channel_busy_1s_avg") or 0, esc(r.get("channel_busy_1s_p95")), esc(r.get("channel_busy_1s_max")),
                         esc(r.get("microburst_max")), esc(r.get("microburst_p95")),
                         esc(nf_phy), pr.get("effective_own_airtime_pct") or 0,
                         r.get("wmm_total_drops") or 0, r.get("ps_queue_timeouts") or 0,
                         r.get("channel_changes") or 0))
        P.append("</tbody></table>")

    # 03 客户端表
    if o.get("clients"):
        P.append("<h2><span class='num'>03</span>客户端空口、下行 MCS、双向 PHY Rate 与双 SNR</h2><div class='rule'></div>")
        P.append("<table><thead><tr><th>MAC</th><th>radio</th><th>占窗口</th>"
                 "<th>下行/上行Mbps(AP视角)</th><th>下行/上行重传</th><th>重传丢包</th><th>下行Tx MCS</th><th>上行Rx MCS</th>"
                 "<th>PHY Tx/Rx</th><th>最低SNR(ACK/Rx)</th><th>WMM/PS</th></tr></thead><tbody>")
        for r in o["clients"]:
            is_v = tv and r["mac"] == tv.get("mac")
            mcs = r.get("mcs") or {}
            rxm = r.get("rx_mcs") or {}
            mcs_s = ("M%s (低%.0f%%)" % (mcs["dominant"], mcs["low_pct"])) if mcs.get("total") else "—"
            rxm_s = ("M%s (低%.0f%%)" % (rxm["dominant"], rxm["low_pct"])) if rxm.get("total") else "—"
            ret_s = "%s / %s" % (
                ("%.1f%%" % r["retry_rate_pct"]) if r.get("retry_rate_pct") is not None else "—",
                ("%.1f%%" % r["rx_retry_rate_pct"]) if r.get("rx_retry_rate_pct") is not None else "—")
            tput_s = "%s / %s" % (
                ("%.2f" % r["tx_throughput_mbps"]) if r.get("tx_throughput_mbps") is not None else "—",
                ("%.2f" % r["rx_throughput_mbps"]) if r.get("rx_throughput_mbps") is not None else "—")
            P.append("<tr%s><td class='mono'>%s</td><td>r%s</td><td>%.3f%%</td>"
                     "<td>%s</td><td>%s</td><td>%d</td><td>%s</td><td>%s</td><td>%s/%s</td><td>%s / %s</td><td>%d/%d</td></tr>" % (
                         " class='bad'" if is_v else "", esc(r["mac"]), esc(r.get("radio")),
                         r.get("airtime_pct_of_window") or 0,
                         esc(tput_s),
                         esc(ret_s), r.get("tx_dropped_after_retry") or 0,
                         esc(mcs_s), esc(rxm_s), esc(r.get("tx_rate_end")), esc(r.get("rx_rate_end")),
                         esc(r.get("ack_snr_min")), esc(r.get("rx_snr_min")),
                         (r.get("wmm_vo_drops") or 0) + (r.get("wmm_vi_drops") or 0) + (r.get("wmm_be_drops") or 0),
                         r.get("ps_timeouts") or 0))
        P.append("</tbody></table>")

    # 04 同频与主副重叠邻居
    P.append("<h2><span class='num'>04</span>2.4G / 5G 同频(CCI)与主副信道错位(ACI)邻居</h2><div class='rule'></div>")
    has_cc = False
    for key, label in (("cochannel_5g", "5GHz"), ("cochannel_24g", "2.4GHz")):
        cc = o.get(key) or {}
        if not cc.get("available"):
            continue
        for rd, cr_d in sorted((cc.get("radios") or {}).items()):
            has_cc = True
            P.append("<p class='note'><b>%s r%s</b>（本 AP %s）：重叠邻居 AP %d 个（强信号新鲜 %d 个 · 主副错位/邻频碰撞 %d 个）</p>" % (
                label, rd, esc(cr_d["chan"]), cr_d["n_neighbor_aps"],
                cr_d.get("n_strong_fresh", 0), cr_d.get("n_pri_sec_collisions", 0)))
            if cr_d["neighbors"]:
                P.append("<table><thead><tr><th>物理 AP</th><th>ESSID</th><th>类型</th>"
                         "<th>信道/带宽</th><th>干扰耦合类型</th><th>重叠子信道</th><th>RSSI</th><th>age</th></tr></thead><tbody>")
                for g in cr_d["neighbors"][:15]:
                    okind = ("⚠ 主副错位/邻频碰撞" if g.get("pri_sec_collision")
                             else ("同信道块(CCI)" if g.get("overlap_kind") == "cochannel_diff_primary"
                                   else ("同主信道(CCI)" if g.get("same_primary") else "副信道重叠")))
                    P.append("<tr%s><td class='mono'>%s</td><td>%s</td><td>%s</td><td>%s/%s</td>"
                             "<td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
                                 " class='bad'" if (not g.get("stale") and ((g.get("curr_rssi") or 999) <= 70 or g.get("pri_sec_collision"))) else "",
                                 esc(g.get("bssid_display") or g["bssid_base"]),
                                 esc(", ".join(g["essids"])[:32]), esc(g["ap_type"]),
                                 esc(g["chan"]), esc(g["width"]), esc(okind), esc(g["overlap_channels"]),
                                 ("-%s dBm" % g["curr_rssi"]) if g["curr_rssi"] else "—",
                                 ("%ss%s" % (g["rssi_age_s"], " [陈旧]" if g.get("stale") else ""))
                                 if g.get("rssi_age_s") is not None else "—"))
                P.append("</tbody></table>")
    if not has_cc:
        P.append("<p class='note'>无同频邻居扫描数据（离线模式或未采集）。</p>")

    # 05 双向会话与上游定界
    P.append("<h2><span class='num'>05</span>双向会话防火墙定界（单向未回包候选 / 业务 ACL D / 噪音清洗）</h2><div class='rule'></div>")
    if dp.get("available"):
        P.append("<p class='note'>活跃会话 %d 条 · <b>真实业务 D 拦截</b>: %d 条（已清洗广播/NetBIOS噪音 %d 条、入向保护 %d 条）· "
                 "<b>单向未回包会话候选</b>: %d 条（DNS=%d，含 UDP/短时单向，不作黑洞定论）· <b>Y (No-SYN)</b>: %d 条（终端 IP: %s）</p>"
                 % (dp.get("total_sessions", 0), dp.get("business_deny_count", dp.get("deny_count", 0)),
                    dp.get("noise_deny_count", 0), dp.get("inbound_deny_count", 0),
                    dp.get("unanswered_count", 0), dp.get("dns_unanswered_count", 0),
                    dp.get("nosyn_count", 0), esc(dp.get("ip"))))
        dy_all = (
            [("○ 单向未回包候选", r) for r in (dp.get("unanswered_samples") or [])]
            + [("◆ D · 业务ACL拦截", r) for r in (dp.get("business_deny_samples") or [])]
            + [("▲ R · Portal重定向", r) for r in (dp.get("redirect_samples") or [])]
            + [("▲ Y · No-SYN会话", r) for r in (dp.get("nosyn_samples") or [])]
        )
        if dy_all:
            P.append("<table><thead><tr><th>判定</th><th>源 IP</th><th>目的 IP</th><th>协议</th><th>目的端口</th><th>包数</th><th>Flags</th></tr></thead><tbody>")
            for tag, r in dy_all[:30]:
                pk_s = ("Fwd=%s / Rev=%s" % (r.get("pkts"), r.get("rev_pkts", "—"))) if r.get("pkts") is not None else "—"
                P.append("<tr class='bad'><td><b>%s</b></td><td class='mono'>%s</td><td class='mono'>%s</td><td>%s</td><td class='mono'>%s</td><td class='mono'>%s</td><td class='mono'>%s</td></tr>"
                         % (esc(tag), esc(r.get("src")), esc(r.get("dst")), esc(r.get("prot")), esc(r.get("dport")), esc(pk_s), esc(r.get("flags"))))
            P.append("</tbody></table>")
    else:
        P.append("<p class='note'>未采集到 datapath session（Bridge 本地转发模式、终端离线、无有效 IPv4 或纯 AP 体检）。</p>")

    # 06 接入 / 认证 / Kickout / Deauth / 漫游
    oe = o.get("offline_evidence")
    ce = o.get("client_evidence")
    if oe or ce:
        P.append("<h2><span class='num'>06</span>接入 / 认证解码 / Trail 告警 / Deauth / 漫游证据</h2><div class='rule'></div>")
        deauths = (oe.get("deauths") if oe else ((ce.get("end") or {}).get("trail") or {}).get("deauth")) or []
        roams = (oe.get("roams") if oe else ((ce.get("end") or {}).get("trail") or {}).get("mobility")) or []
        alerts = (oe.get("alerts") if oe else (ce.get("alerts") or [])) or []
        auth_rows = (oe.get("auth_rows") if oe else ((ce.get("end") or {}).get("auth") or {}).get("rows")) or []
        mgmt_rows = [] if oe else (((ce.get("end") or {}).get("mgmt") or {}).get("rows") or [])
        ul_obj = {} if oe else ((ce.get("end") or {}).get("user_log") or {})
        ul_items = (oe.get("user_logs") if oe else (list(ul_obj.get("rows") or []) + list(ul_obj.get("lines") or []))) or []
        bl_hits = (oe.get("blacklist_hits") if oe else ([m["blacklist"]] if (m.get("blacklist") or {}).get("blacklisted") else [])) or []
        if bl_hits:
            P.append("<p class='note' style='color:#c53030;font-weight:700'>⚠ 终端命中黑名单：%s</p>" % esc(json.dumps(bl_hits, ensure_ascii=False)[:260]))
        rc = o.get("roaming_chain") or {}
        rc_evs = rc.get("events") or []
        if rc_evs:
            pp_tag = " · <b style='color:#c53030'>检测到 30 分钟内乒乓漫游</b>" if rc.get("ping_pong_30m") else ""
            P.append("<p class='note'><b>漫游事件链（Roaming Event Chain）：</b>%s%s（注：trail-info 仅含单点记录时间，未提供精确空口中断毫秒数）。</p>"
                     % (esc(rc.get("note") or ""), pp_tag))
            P.append("<table><thead><tr><th>切换时间</th><th>源 AP / BSSID (频段/信道)</th><th>目标 AP / BSSID (频段/信道)</th>"
                     "<th>前/后信号</th><th>距上次切换</th><th>漫游方式</th></tr></thead><tbody>")
            for ev in rc_evs:
                s_bc = ("%s ch%s" % (ev["source_band"], ev["source_chan"])) if ev.get("source_band") not in (None, "Unknown") else "Unknown"
                t_bc = ("%s ch%s" % (ev["target_band"], ev["target_chan"])) if ev.get("target_band") not in (None, "Unknown") else "Unknown"
                s_rs = ("%s dBm" % ev["source_rssi"]) if ev.get("source_rssi") is not None else "Unknown"
                t_rs = ("%s dBm" % ev["target_rssi"]) if ev.get("target_rssi") is not None else "Unknown"
                gap_t = ("%.1fs" % ev["interval_since_prev_s"]) if ev.get("interval_since_prev_s") is not None else "Unknown"
                cls = " class='bad'" if ev.get("same_ap_band_switch") and ev.get("in_recent_30m") else ""
                P.append("<tr%s><td class='mono'>%s</td><td class='mono'>%s / %s (%s)</td><td class='mono'>%s / %s (%s)</td>"
                         "<td>%s → %s</td><td>%s</td><td>%s</td></tr>" % (
                             cls, esc(ev.get("ts")),
                             esc(ev.get("source_ap")), esc(ev.get("source_bssid")), esc(s_bc),
                             esc(ev.get("target_ap")), esc(ev.get("target_bssid")), esc(t_bc),
                             esc(s_rs), esc(t_rs), esc(gap_t), esc(ev.get("roam_method"))))
            P.append("</tbody></table>")
        elif rc.get("available"):
            P.append("<p class='note'><b>漫游事件链：</b>%s。</p>" % esc(rc.get("note") or "无漫游记录"))
        if alerts:
            P.append("<table><thead><tr><th>Client Trail Alerts 控制器告警（共 %d 条）</th></tr></thead><tbody>" % len(alerts))
            for al in alerts[:20]:
                al_txt = json.dumps(al, ensure_ascii=False)[:280]
                is_norm_al = bool(re.search(r"roamed\s+to\s+another\s+ap", al_txt, re.I))
                P.append("<tr%s><td class='mono'>%s</td></tr>" % ("" if is_norm_al else " class='bad'", esc(al_txt)))
            P.append("</tbody></table>")
        if mgmt_rows:
            P.append("<table><thead><tr><th>802.11 管理帧时间</th><th>类型</th><th>SA</th><th>DA</th><th>信号</th><th>结果</th></tr></thead><tbody>")
            for mr in mgmt_rows[:25]:
                P.append("<tr><td class='mono'>%s</td><td><b>%s</b></td><td class='mono'>%s</td><td class='mono'>%s</td><td>%s</td><td>%s</td></tr>" % (
                    esc(mr.get("Timestamp")), esc(mr.get("stype")), esc(mr.get("SA")), esc(mr.get("DA")), esc(mr.get("signal")), esc(mr.get("Misc"))))
            P.append("</tbody></table>")
        if ul_items:
            ul_tail = ul_items[-30:]
            P.append("<table><thead><tr><th>user-table mac log 流水（最近 %d / 共 %d 条）</th></tr></thead><tbody>" % (len(ul_tail), len(ul_items)))
            for ui in ul_tail:
                P.append("<tr><td class='mono'>%s</td></tr>" % esc(ui if isinstance(ui, str) else json.dumps(ui, ensure_ascii=False)[:280]))
            P.append("</tbody></table>")
        if auth_rows:
            P.append("<table><thead><tr><th>auth-tracebuf 匹配记录</th></tr></thead><tbody>")
            cleaned_auth = []
            for ar in auth_rows[:40]:
                if isinstance(ar, dict) and list(ar.keys()) == ["null"]:
                    val = str(ar.get("null") or "").strip()
                    if val:
                        cleaned_auth.append(val)
                elif isinstance(ar, dict):
                    cleaned_auth.append(json.dumps(ar, ensure_ascii=False)[:280])
                else:
                    cleaned_auth.append(str(ar)[:280])
            # 若 AOS 8.13 REST 把单行拆成多个 {"null": token}，按 4 个一组或去重合并为可读摘要
            if cleaned_auth and all(isinstance(ar, dict) and list(ar.keys()) == ["null"] for ar in auth_rows[:min(10, len(auth_rows))]):
                seen_tok = []
                for tok in cleaned_auth:
                    if tok not in seen_tok:
                        seen_tok.append(tok)
                P.append("<tr><td class='mono'>AOS 8.13 无表头令牌汇总（%d 条原始片段）：%s</td></tr>" % (len(auth_rows), esc(" | ".join(seen_tok[:20]))))
            else:
                for line in cleaned_auth[:25]:
                    P.append("<tr><td class='mono'>%s</td></tr>" % esc(line))
            P.append("</tbody></table>")
        if deauths:
            P.append("<table><thead><tr><th>时间</th><th>Deauth 原因</th><th>来源</th></tr></thead><tbody>")
            _norm_d_re = re.compile(r"dormant|inactivity|idle|sta\s+(?:has\s+)?left|client\s+(?:has\s+)?left|sapcp\s+ageout|roamed\s+to\s+another\s+ap", re.I)
            for d in deauths[:20]:
                abn = not _norm_d_re.search(d.get("reason") or "")
                P.append("<tr%s><td class='mono'>%s</td><td>%s</td><td>%s</td></tr>" % (
                    " class='bad'" if abn else "", esc(d.get("ts")), esc(d.get("reason")), esc(d.get("host") or "trail")))
            P.append("</tbody></table>")
        if roams:
            bss_tbl = ((o.get("meta") or {}).get("bss_table") or {})
            P.append("<table><thead><tr><th>时间</th><th>AP</th><th>BSSID (频段/信道)</th></tr></thead><tbody>")
            for r in roams[:20]:
                b_raw = r.get("bssid") or ""
                bi = bss_tbl.get(b_raw.strip().lower()) or {}
                b_band = r.get("band") or bi.get("band")
                b_chan = r.get("chan") or bi.get("chan")
                b_disp = "%s (%s ch%s)" % (b_raw, b_band, b_chan or "?") if b_band else b_raw
                P.append("<tr><td class='mono'>%s</td><td>%s</td><td class='mono'>%s</td></tr>" % (
                    esc(r.get("ts")), esc(r.get("ap")), esc(b_disp)))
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

    # 08 本次采集命令与 AC 来源清单
    csum = o.get("command_summary") or []
    sec_no = "08" if mmg else "07"
    P.append("<h2><span class='num'>%s</span>本次采集命令与 AC 来源清单（全程只读）</h2><div class='rule'></div>" % sec_no)
    if ctx.get("essid") or ctx.get("aaa_profile") or ctx.get("vlan"):
        P.append("<p class='note'><b>终端上下文清洗基准</b>：ESSID=%s · 转发=%s · 认证=%s · AAA Profile=%s · VLAN=%s · 频段=%s · Role=%s</p>" % (
            esc(ctx.get("essid")), esc(ctx.get("forwarding_mode") or "Tunnel"),
            esc(ctx.get("auth_type") or "Open/未指定"),
            esc(ctx.get("aaa_profile")), esc(ctx.get("vlan")), esc(ctx.get("band")), esc(ctx.get("role"))))
    if csum:
        hosts_used = sorted({c.get("host") for c in csum if c.get("host")})
        P.append("<p class='note'>本次共执行/审计 <b>%d</b> 类只读命令，涉及 AC：<b>%s</b></p>" % (
            len(csum), esc(", ".join(hosts_used) or m.get("host"))))
        P.append("<table><thead><tr><th>阶段</th><th>目标 AC</th><th>只读命令 (show)</th><th>状态</th><th>次数</th><th>平均耗时</th><th>数据清洗与说明</th></tr></thead><tbody>")
        for c in csum:
            st = c.get("status") or "ok"
            st_txt = {"ok": "成功", "empty": "0字节降级", "skipped": "已清洗跳过", "error": "失败", "blocked": "安全拦截"}.get(st, st)
            P.append("<tr><td>%s</td><td class='mono'>%s</td><td class='mono'>%s</td><td>%s</td><td>×%s</td><td>%sms</td><td>%s</td></tr>" % (
                esc(c.get("stage")), esc(c.get("host")), esc(c.get("cmd")),
                esc(st_txt), esc(c.get("count", 1)), esc(c.get("avg_ms", 0)), esc(c.get("note") or "—")))
        P.append("</tbody></table>")
    else:
        P.append("<p class='note'>无命令审计记录。</p>")

    P.append("<footer>本报告由 Aruba 空口与无线全栈 6 维因果取证工具链 v4.1.5 自动生成 · 全程只读 show 命令 · 零配置下发</footer>")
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
