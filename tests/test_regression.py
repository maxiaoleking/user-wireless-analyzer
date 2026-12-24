#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""v4.0.1 全栈回归与 Aruba ACMX 专家物理/因果诊断测试套件。"""
import glob
import json
import os
import sys
import tempfile
import time
import unittest
import urllib.request
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "app"))
for _pd in (
    os.path.join(ROOT, "app", "build", "空口归因.app", "Contents", "Resources", "pydeps"),
    os.path.join(ROOT, "app", "pydeps"),
):
    if os.path.isdir(_pd):
        sys.path.insert(0, _pd)
        break

import aruba_ro  # noqa: E402
import locate  # noqa: E402
import collect  # noqa: E402
import analyze  # noqa: E402
import report  # noqa: E402


def _make_base_run(eirp=22.0, band="5GHz", chan="40E", mcs_source="window_delta",
                   mcs_low_frames=0, mcs_high_frames=100,
                   rx_mcs_low_frames=0, rx_mcs_high_frames=100,
                   tx_rate=866, rx_rate=866, tx_retries_delta=1, rx_retry=0,
                   tx_dropped_after_retry=0,
                   ack_snr=35, rx_snr=32, ps_state="Awake",
                   cb=5, noise_floor=-93, phy_err_delta=0, ch_changes=0,
                   dp_start=None, dp_end=None, ping_probe=None,
                   l2_only=False, forwarding_mode="Tunnel",
                   role="authenticated", auth_rows=None, trail_alerts=None,
                   deauth_rows=None, kickout_rows=None, monitor_rows=None,
                   gre_start=None, gre_end=None,
                   cluster_health=None, role_rights=None, events=None,
                   ap_tx_time_delta=10000, vaps_count=2):
    t0 = 1765000000.0
    st0 = {
        "Tx Data Bytes": "100000", "Rx Data Bytes": "50000",
        "Tx Time Data": "10000", "Rx Time Data": "5000",
        "Rx Data Frames": "100", "Rx Data Frames Retried": "0",
        "Tx Dropped After Retry": "0",
        "Tx Data Frames MCS 1": "100" if mcs_source == "cumulative" else "0",
        "Tx Data Frames MCS 9": "100",
        "Rx Data Frames MCS 1": "0",
        "Rx Data Frames MCS 8": "100",
    }
    st1 = {
        "Tx Data Bytes": "200000", "Rx Data Bytes": "90000",
        "Tx Time Data": "20000", "Rx Time Data": "10000",
        "Rx Data Frames": "200", "Rx Data Frames Retried": str(rx_retry),
        "Tx Dropped After Retry": str(tx_dropped_after_retry),
        "Tx Data Frames MCS 1": "100" if mcs_source == "cumulative" else str(mcs_low_frames),
        "Tx Data Frames MCS 9": "100" if mcs_source == "cumulative" else str(100 + mcs_high_frames),
        "Rx Data Frames MCS 1": str(rx_mcs_low_frames),
        "Rx Data Frames MCS 8": str(100 + rx_mcs_high_frames),
    }
    meta = {
        "host": "192.0.2.10", "user_host": "192.0.2.11", "port": 4343, "ap": "ap-test-01",
        "forwarding_mode": forwarding_mode,
        "vaps_per_radio": {"0": vaps_count},
        "ap_info": {"name": "ap-test-01", "type": "515", "group": "lab",
                    "radios": [{"radio": 0, "parsed": True, "band": band, "chan": chan,
                                "eirp": eirp, "max_eirp": 27.0, "clients": 1}]},
        "radios": [0], "rounds": 2, "interval": 6.0, "started": "2026-12-07 10:00:00",
        "victim_mac": "aa:bb:cc:dd:ee:ff",
        "l2_only_dhcp_fault": l2_only,
        "ac_version": {"available": True, "ac_model": "Aruba7008", "aos_version": "8.10.0.16"},
        "aaa_servers": {"available": False, "applicable": False, "out_of_service": []},
        "cluster_health": cluster_health or {"available": True, "l3_only_nodes": [], "failed_vlans": []},
        "role_rights": role_rights or {"available": True, "role": role, "has_bw_contract": False, "n_rules": 5},
        "ap_gre_system": gre_start or {"gre": {"available": True, "nonzero_drops": {}},
                                       "system": {"available": True, "low_eth_speed": False, "mem_used_pct": 40.0, "load_1m": 0.3}},
        "ap_gre_system_end": gre_end,
        "ap_radar_logs": {"available": True, "count": 0, "rows": [], "lines": []},
        "ap_kickout_logs": {"available": True, "victim_rows": kickout_rows or [], "victim_lines": []},
        "client_evidence_start": {"commands": {
            "user_mac": {"host": "192.0.2.11", "rows": (
                [] if (forwarding_mode == "Bridge" and not dp_start) else
                [{"IP": "192.0.2.50", "Role": role,
                  "Profile": "open_prof", "Essid/Bssid/Phy": "lab/00:11:22:33:44:55/%s-HE" % band}]
            )},
            "datapath_sessions": dp_start or {"available": forwarding_mode != "Bridge",
                                              "host": "192.0.2.11", "ip": "192.0.2.50",
                                              "total_sessions": 10 if forwarding_mode != "Bridge" else 0,
                                              "deny_count": 0, "deny_samples": [],
                                              "nosyn_count": 0, "nosyn_samples": []},
            "trail_info": {"tables": {"Deauth Reason": deauth_rows or [], "Mobility Trail": [],
                                      "Alerts": trail_alerts or [], "Client Trail Info": []}},
            "auth_tracebuf": {"rows": auth_rows if auth_rows is not None else [{"msg": "open system"}]},
            "mgmt_frames": {"rows": []},
        }},
        "client_evidence_end": {"commands": {
            "user_mac": {"host": "192.0.2.11", "rows": (
                [] if (forwarding_mode == "Bridge" and not dp_end) else
                [{"IP": "192.0.2.50", "Role": role,
                  "Profile": "open_prof", "Essid/Bssid/Phy": "lab/00:11:22:33:44:55/%s-HE" % band}]
            )},
            "datapath_sessions": dp_end or {"available": forwarding_mode != "Bridge",
                                            "host": "192.0.2.11", "ip": "192.0.2.50",
                                            "total_sessions": 12 if forwarding_mode != "Bridge" else 0,
                                            "deny_count": 0, "deny_samples": [],
                                            "nosyn_count": 0, "nosyn_samples": []},
            "trail_info": {"tables": {"Deauth Reason": deauth_rows or [], "Mobility Trail": [],
                                      "Alerts": trail_alerts or [], "Client Trail Info": []}},
            "auth_tracebuf": {"rows": auth_rows if auth_rows is not None else [{"msg": "open system"}]},
            "mgmt_frames": {"rows": []},
        }},
    }
    if monitor_rows is not None:
        meta["monitor_ap_list"] = {"iso": "2026-12-07 10:00:00", "rows": monitor_rows}
    if ping_probe is not None:
        meta["ping_probe"] = ping_probe
    if events is not None:
        meta["events"] = events
    snaps = [
        {
            "round": 0, "ts": t0, "iso": "2026-12-07 10:00:00",
            "radios": {"0": {"kv": {"Channel Busy 1s": str(cb), "Channel Busy 64s": str(cb),
                                    "Current Noise Floor": str(noise_floor),
                                    "Rx PHY Errors": "10",
                                    "Ch Busy perct @ beacon intvl": "3 4 5 6",
                                    "Tx Time Data": "10000", "Rx Time Data": "5000",
                                    "Tx Data Bytes": "100000", "Rx Data Bytes": "50000",
                                    "Channel Changes": "0", "Total Radio Resets": "0"}}},
            "client_table": {"rows": [{"mac": "aa:bb:cc:dd:ee:ff", "essid": "lab", "radio": 0,
                                       "bss_chan": chan, "bss_band": band, "forwarding_mode": forwarding_mode,
                                       "tx_pkts": 100, "rx_pkts": 100,
                                       "tx_retries": 1, "tx_rate": tx_rate, "rx_rate": rx_rate,
                                       "ack_snr": ack_snr, "rx_snr": rx_snr, "health_c": 95, "ps_state": ps_state}]},
            "stations": {"aa:bb:cc:dd:ee:ff": {"kv": st0}},
        },
        {
            "round": 1, "ts": t0 + 6.0, "iso": "2026-12-07 10:00:06",
            "radios": {"0": {"kv": {"Channel Busy 1s": str(cb), "Channel Busy 64s": str(cb),
                                    "Current Noise Floor": str(noise_floor),
                                    "Rx PHY Errors": str(10 + phy_err_delta),
                                    "Ch Busy perct @ beacon intvl": "4 5 6 8",
                                    "Tx Time Data": str(10000 + ap_tx_time_delta), "Rx Time Data": "10000",
                                    "Tx Data Bytes": "200000", "Rx Data Bytes": "90000",
                                    "Channel Changes": str(ch_changes), "Total Radio Resets": "0"}}},
            "client_table": {"rows": [{"mac": "aa:bb:cc:dd:ee:ff", "essid": "lab", "radio": 0,
                                       "bss_chan": chan, "bss_band": band, "forwarding_mode": forwarding_mode,
                                       "tx_pkts": 200, "rx_pkts": 200,
                                       "tx_retries": 1 + tx_retries_delta, "tx_rate": tx_rate, "rx_rate": rx_rate,
                                       "ack_snr": ack_snr, "rx_snr": rx_snr, "health_c": 95, "ps_state": ps_state}]},
            "stations": {"aa:bb:cc:dd:ee:ff": {"kv": st1}},
        },
    ]
    return {"meta": meta, "snaps": snaps}


def _analyze_obj(obj):
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False)
        p = f.name
    try:
        return analyze.analyze(p, verbose=False)
    finally:
        os.unlink(p)


class SecurityTests(unittest.TestCase):
    def test_readonly_whitelist_accepts_show(self):
        self.assertEqual(
            aruba_ro.validate_readonly_cmd("show ap debug client-table ap-name AP-01"),
            "show ap debug client-table ap-name AP-01",
        )

    def test_readonly_whitelist_blocks_write_and_injection(self):
        bad_cmds = [
            "configure terminal",
            "write memory",
            "reload",
            "stm remove-blacklist-client aa:bb:cc:dd:ee:ff",
            "show ap active; write memory",
            "show ap active | include foo",
            "show ap active\nwrite memory",
            "show ap active $(id)",
            "show ap active `whoami`",
            "",
        ]
        for cmd in bad_cmds:
            with self.assertRaises(aruba_ro.ArubaError, msg="Should block: %r" % cmd):
                aruba_ro.validate_readonly_cmd(cmd)

    def test_cli_arg_validation(self):
        self.assertEqual(aruba_ro.validate_cli_arg("AP_Floor1-01:aa", "AP"), "AP_Floor1-01:aa")
        for bad in ("ap1; reload", "ap 1", "ap1|cat", "ap1\nreload", ""):
            with self.assertRaises(aruba_ro.ArubaError):
                aruba_ro.validate_cli_arg(bad, "AP")

    def test_client_blocks_before_network_and_audits(self):
        c = aruba_ro.ArubaClient("127.0.0.1", "u", "p", verify_tls=True)
        self.assertTrue(c.verify_tls)
        with self.assertRaises(aruba_ro.ArubaError):
            c.run("write memory")
        self.assertEqual(c.audit_log[-1]["status"], "blocked")


class DiagnosisAndPhysicsTests(unittest.TestCase):
    def test_eirp_and_24g_no_false_positive(self):
        o = _analyze_obj(_make_base_run(eirp=23.5, band="2.4GHz", chan="6"))
        diag = o["diagnosis"]
        self.assertEqual(diag["primary_layer"], "CLEAN")
        self.assertEqual(diag["layers"]["client_rf"]["status"], "OK")
        self.assertIsNone(o["per_radio"]["0"]["external_busy_pct"])
        self.assertIsNotNone(o["radio"]["0"]["channel_busy_1s_p95"])

    def test_1x1_20mhz_72mbps_and_12pct_ampdu_retry_no_false_positive(self):
        """1x1 HT20 (上限 72Mbps) 且 A-MPDU 重传 12% 属健康无线常态，绝不能误报速率低或重传高！"""
        o = _analyze_obj(_make_base_run(
            band="2.4GHz", chan="1", tx_rate=72, rx_rate=65, tx_retries_delta=12))
        self.assertEqual(o["diagnosis"]["primary_layer"], "CLEAN")
        self.assertEqual(o["diagnosis"]["layers"]["client_rf"]["status"], "OK")

    def test_cumulative_mcs_never_triggers_alert(self):
        o = _analyze_obj(_make_base_run(mcs_source="cumulative"))
        self.assertEqual(o["diagnosis"]["layers"]["client_rf"]["status"], "OK")
        o2 = _analyze_obj(_make_base_run(mcs_source="window_delta", mcs_low_frames=60, mcs_high_frames=40))
        self.assertEqual(o2["diagnosis"]["layers"]["client_rf"]["status"], "ISSUE")

    def test_uplink_rx_mcs_and_dual_snr_asymmetry_and_retry_drops(self):
        """20MHz ACK SNR=28dB 良好，但 80MHz 上行数据 Rx_SNR=11dB 且上行 Rx MCS 跌落 -> 精准捕获上下行不对称！"""
        o = _analyze_obj(_make_base_run(
            ack_snr=28, rx_snr=11, rx_mcs_low_frames=70, rx_mcs_high_frames=20,
            tx_dropped_after_retry=5))
        self.assertEqual(o["diagnosis"]["layers"]["client_rf"]["status"], "ISSUE")
        findings_txt = " ".join(o["diagnosis"]["layers"]["client_rf"]["findings"])
        self.assertIn("不对称", findings_txt)
        self.assertIn("Tx Dropped After Retry", findings_txt)
        self.assertTrue(any(r["layer"] == "CLIENT_RF" for r in o["diagnosis"]["recommendations"]))

    def test_powersave_dtim_sleep_ping_no_false_alarm(self):
        """息屏省电 (PowerSave) 手机在无流量时因 DTIM 缓冲产生 85ms Ping RTT (0% 丢包, 射频极佳)，绝不误报射频劣化！"""
        pp = {
            "available": True, "ac_host": "192.0.2.10", "victim_ip": "192.0.2.50",
            "icmp_blocked": False,
            "ac": {"sent": 6, "recv": 6, "loss_pct": 0.0, "min_ms": 1.0, "avg_ms": 1.2, "p95_ms": 1.8, "jitter_ms": 0.2},
            "client": {"sent": 6, "recv": 6, "loss_pct": 0.0, "min_ms": 12.0, "avg_ms": 48.0, "p95_ms": 88.0, "jitter_ms": 28.0},
            "wifi_delta_min_ms": 11.0, "wifi_delta_avg_ms": 46.8, "wifi_delta_p95_ms": 86.2,
            "samples": [],
        }
        run = _make_base_run(ps_state="PS", ping_probe=pp)
        # 低空闲流量 (< 80 包)
        run["snaps"][1]["client_table"]["rows"][0]["tx_pkts"] = 115
        run["snaps"][1]["client_table"]["rows"][0]["rx_pkts"] = 110
        o = _analyze_obj(run)
        self.assertEqual(o["diagnosis"]["layers"]["client_rf"]["status"], "OK")
        self.assertEqual(o["diagnosis"]["primary_layer"], "CLEAN")
        self.assertIn("DTIM", " ".join(o["diagnosis"]["layers"]["client_rf"]["findings"]))

        # 同时回归 write_html 对 Trail Alerts 与 Deauth 降噪渲染（确保无 NameError 且正常漫游/离网不标红）
        run["meta"]["client_evidence_end"]["commands"]["trail_info"]["tables"]["Alerts"] = [
            {"Reason": "STA has roamed to another AP", "Timestamp": "Dec 11 11:41:41"}
        ]
        run["meta"]["client_evidence_end"]["commands"]["trail_info"]["tables"]["Deauth Reason"] = [
            {"Reason": "STA has left and is disassociated", "Timestamp": "Dec 11 12:26:42"}
        ]
        o2 = _analyze_obj(run)
        with tempfile.TemporaryDirectory() as td:
            hp = os.path.join(td, "r.html")
            report.write_html(o2, hp)
            htxt = open(hp, encoding="utf-8").read()
            self.assertIn("STA has roamed to another AP", htxt)
            self.assertNotIn("<tr class='bad'><td class='mono'>{&quot;Reason&quot;: &quot;STA has roamed to another AP", htxt)
            self.assertNotIn("<tr class='bad'><td class='mono'>Dec 11 12:26:42</td><td>STA has left", htxt)

    def test_active_download_p95_jitter_and_microburst_do_not_mask_upstream_dns_blackhole(self):
        """活跃下载下射频满分、0% 丢包、均值延迟正常(<25ms) 仅偶发 P95=56.5ms 及 R7 73% 微突发，绝不压制上游 DNS 53 零回包黑洞！"""
        dp_rows = [
            {"Source IP": "192.0.2.50", "Destination IP": "192.0.2.26", "Prot": "17", "SPort": "61988", "DPort": "53", "Pkts": "13", "Bytes": "910", "Flags": "FCI"},
            {"Source IP": "192.0.2.26", "Destination IP": "192.0.2.50", "Prot": "17", "SPort": "53", "DPort": "61988", "Pkts": "0", "Bytes": "0", "Flags": "FYI"},
        ]
        dp = collect.classify_datapath_rows(dp_rows, "192.0.2.50")
        dp.update(available=True, host="192.0.2.11", ip="192.0.2.50")
        run = _make_base_run(
            band="5GHz", chan="149E", cb=12, noise_floor=-92,
            ack_snr=46, rx_snr=53, tx_rate=1200, rx_rate=1200,
            tx_retries_delta=0, ap_tx_time_delta=124000,  # ~2.07% AP airtime
            dp_start=dp, dp_end=dp,
            ping_probe={
                "available": True, "ac_host": "192.0.2.10", "victim_ip": "192.0.2.50",
                "icmp_blocked": False,
                "ac": {"sent": 34, "recv": 34, "loss_pct": 0.0, "min_ms": 2.0, "avg_ms": 5.95, "p95_ms": 13.38, "jitter_ms": 2.5},
                "client": {"sent": 34, "recv": 34, "loss_pct": 0.0, "min_ms": 5.49, "avg_ms": 19.72, "p95_ms": 69.88, "jitter_ms": 17.86, "max_consec_loss": 0},
                "wifi_delta_min_ms": 3.49, "wifi_delta_avg_ms": 13.77, "wifi_delta_p95_ms": 56.5,
                "samples": [],
            },
        )
        run["snaps"][1]["stations"]["aa:bb:cc:dd:ee:ff"]["kv"]["Tx Data Bytes"] = "10500000"  # ~13.8 Mbps active flow
        run["snaps"][1]["radios"]["0"]["kv"]["Ch Busy perct @ beacon intvl"] = "10 12 73 53 11"
        o = _analyze_obj(run)
        diag = o["diagnosis"]
        # 已取消上游零回包黑洞判定，射频侧仅 WARN 抖动/微突发
        self.assertEqual(diag["layers"]["upstream_net"]["status"], "OK")
        self.assertEqual(diag["layers"]["client_rf"]["status"], "WARN")
        self.assertEqual(diag["layers"]["airtime_rf"]["status"], "WARN")
        self.assertIn("MICROBURST", " ".join(diag["layers"]["airtime_rf"]["findings"]))

    def test_review_improvements_cci_guard_udp_nosyn_and_recent_band_pingpong(self):
        """评审吸收回归：18.1% Busy + 5% 他BSS不判CCI；UDP Y不误判No-SYN；30分钟内同AP跨频段乒乓漫游被检出且BSSID解码。"""
        # 1) UDP Y 不应算入 nosyn_count
        udp_y = [
            {"Source IP": "192.0.2.50", "Destination IP": "192.0.2.38", "Prot": "17", "SPort": "50000", "DPort": "3722", "Pkts": "0", "Flags": "FY"},
            {"Source IP": "192.0.2.50", "Destination IP": "192.0.2.38", "Prot": "6", "SPort": "50001", "DPort": "443", "Pkts": "2", "Flags": "FY"},
        ]
        cls = collect.classify_datapath_rows(udp_y, "192.0.2.50")
        self.assertEqual(cls["nosyn_count"], 1)
        self.assertEqual(cls["nosyn_samples"][0]["prot"], "6")

        # 2) 18.1% Busy + CCA other_bss=5% 不得误判 COCHANNEL_CCI；30 分钟内同 AP :40<->:50 乒乓应触发 ACCESS WARN
        run = _make_base_run(band="5GHz", chan="149E", cb=18, noise_floor=-92)
        run["snaps"][0]["radios"]["0"]["kv"].update({
            "CCA percentage of our bss": "8", "CCA percentage of other bss": "5", "CCA percentage of interference": "12",
        })
        run["snaps"][1]["radios"]["0"]["kv"].update({
            "CCA percentage of our bss": "8", "CCA percentage of other bss": "5", "CCA percentage of interference": "12",
        })
        run["meta"]["monitor_ap_list"] = {"iso": "2026-12-07 10:00:00", "rows": [
            {"bssid": "cc:d0:83:e7:0e:01", "essid": "leo_home", "band": "5GHz", "chan": 149,
             "chan_raw": "149E", "curr_rssi": 38, "rssi_age_s": 0, "self": False},
        ]}
        run["meta"]["bss_table"] = {
            "f4:e1:fc:6a:95:40": {"band": "2.4GHz", "chan": "11", "essid": "lab"},
            "f4:e1:fc:6a:95:50": {"band": "5GHz", "chan": "149E", "essid": "lab"},
        }
        # 构造采样前 10 分钟内的 4 次同 AP 跨频段乒乓漫游
        base_dt = time.localtime(1765000000.0 - 600)
        ts_a = time.strftime("%b %d %H:%M:%S", base_dt)
        ts_b = time.strftime("%b %d %H:%M:%S", time.localtime(1765000000.0 - 580))
        ts_c = time.strftime("%b %d %H:%M:%S", time.localtime(1765000000.0 - 300))
        ts_d = time.strftime("%b %d %H:%M:%S", time.localtime(1765000000.0 - 260))
        run["meta"]["client_evidence_end"]["commands"]["trail_info"]["tables"]["Mobility Trail"] = [
            {"AP-name": "ap-test-01", "BSSID": "f4:e1:fc:6a:95:50", "ESSID": "lab", "Timestamp": ts_d},
            {"AP-name": "ap-test-01", "BSSID": "f4:e1:fc:6a:95:40", "ESSID": "lab", "Timestamp": ts_c},
            {"AP-name": "ap-test-01", "BSSID": "f4:e1:fc:6a:95:50", "ESSID": "lab", "Timestamp": ts_b},
            {"AP-name": "ap-test-01", "BSSID": "f4:e1:fc:6a:95:40", "ESSID": "lab", "Timestamp": ts_a},
        ]
        o = _analyze_obj(run)
        self.assertEqual(o["diagnosis"]["layers"]["airtime_rf"]["status"], "OK")
        self.assertEqual(o["diagnosis"]["layers"]["access_auth"]["status"], "WARN")
        self.assertIn("乒乓漫游", " ".join(o["diagnosis"]["layers"]["access_auth"]["findings"]))
        self.assertIn("2.4GHz", " ".join(o["diagnosis"]["layers"]["access_auth"]["findings"]))
        # 端到端校验 write_html 渲染漫游 BSSID 频段解码（防 NameError）
        with tempfile.TemporaryDirectory() as td:
            hp = os.path.join(td, "roam.html")
            report.write_html(o, hp)
            with open(hp, encoding="utf-8") as rf:
                htxt = rf.read()
            self.assertIn("f4:e1:fc:6a:95:40 (2.4GHz ch11)", htxt)
            self.assertIn("f4:e1:fc:6a:95:50 (5GHz ch149E)", htxt)

    def test_time_aligned_ping_ps_correlation_microburst_refutation_and_single_dns_warn(self):
        """二次复核回归：分轮时间对齐证实 Power-save 阶跃延迟、反证高微突发轮低 Ping、单快照 1 条 DNS 降为 WARN！"""
        t0 = 1765000000.0
        # 6 轮快照：R0-R2 Power-save(低微突发 5-10%)，R3-R5 Awake(高微突发 45-66%)
        snaps = []
        ps_seq = ["Power-save", "Power-save", "Power-save", "Awake", "Awake", "Awake"]
        mb_seq = ["5 8 10", "5 6 9", "4 5 8", "10 44 45", "12 46 66", "8 40 42"]
        for i in range(6):
            ts = t0 + i * 6.0
            snaps.append({
                "round": i, "ts": ts,
                "radios": {"0": {"kv": {
                    "Channel Busy 1s": "5", "Channel Busy 64s": "6", "Current Noise Floor": "92",
                    "Ch Busy perct @ beacon intvl": mb_seq[i],
                    "CCA percentage of our bss": "6", "CCA percentage of other bss": "4",
                    "CCA percentage of interference": "14" if i == 4 else "2",
                    "Tx Time Data": str(10000 + i * 5000), "Rx Time Data": "10000",
                    "Tx Data Bytes": str(100000 + i * 100000), "Rx Data Bytes": str(50000 + i * 500000),
                    "Channel Changes": "0", "Total Radio Resets": "0",
                }}},
                "client_table": {"rows": [{"mac": "aa:bb:cc:dd:ee:ff", "essid": "lab", "radio": 0,
                                           "bss_chan": "149E", "bss_band": "5GHz", "forwarding_mode": "Tunnel",
                                           "tx_pkts": 100 + i * 20, "rx_pkts": 100 + i * 50,
                                           "tx_retries": 1, "tx_rate": 1200, "rx_rate": 1200,
                                           "ack_snr": 60, "rx_snr": 63, "health_c": 99, "ps_state": ps_seq[i]}]},
                "stations": {"aa:bb:cc:dd:ee:ff": {"kv": {
                    "Tx Data Bytes": str(100000 + i * 100000), "Rx Data Bytes": str(50000 + i * 500000),
                    "Tx Time Data": str(10000 + i * 5000), "Rx Time Data": "10000",
                    "Rx Data Frames": str(100 + i * 50), "Rx Data Frames Retried": "0",
                    "Tx Dropped After Retry": "0",
                    "Tx Data Frames MCS 11": str(100 + i * 20),
                    "Rx Data Frames MCS 11": str(100 + i * 50),
                }}},
            })
        # Ping 样本：PS 轮(0..12s) 延迟 65-110ms；Awake+高微突发轮(18..30s) 延迟 7-10ms！
        ping_samples = [
            {"ts": t0 + 0.5, "ac_ms": 5.0, "client_ms": 74.0},
            {"ts": t0 + 2.5, "ac_ms": 5.0, "client_ms": 110.0},
            {"ts": t0 + 6.5, "ac_ms": 5.0, "client_ms": 88.0},
            {"ts": t0 + 12.5, "ac_ms": 5.0, "client_ms": 68.0},
            {"ts": t0 + 18.5, "ac_ms": 5.0, "client_ms": 8.0},
            {"ts": t0 + 24.5, "ac_ms": 5.0, "client_ms": 7.5},
            {"ts": t0 + 30.0, "ac_ms": 5.0, "client_ms": 9.0},
        ]
        # 单快照 1 条 DNS 未回包（start 无，仅 end 有 -> persisted=0）
        dp_start = {"available": True, "host": "192.0.2.11", "ip": "192.0.2.50",
                    "total_sessions": 67, "deny_count": 0, "deny_samples": [], "nosyn_count": 0, "nosyn_samples": [],
                    "unanswered_count": 0, "dns_unanswered_count": 0, "unanswered_samples": []}
        dp_end = {"available": True, "host": "192.0.2.11", "ip": "192.0.2.50",
                  "total_sessions": 96, "deny_count": 0, "deny_samples": [], "nosyn_count": 0, "nosyn_samples": [],
                  "unanswered_count": 1, "dns_unanswered_count": 1,
                  "unanswered_samples": [{"src": "192.0.2.50", "dst": "172.16.2.26", "prot": "17", "dport": "53", "pkts": 4, "flags": "FCI"}]}
        run = _make_base_run(dp_start=dp_start, dp_end=dp_end, ping_probe={
            "available": True, "ac_host": "192.0.2.10", "victim_ip": "192.0.2.50", "icmp_blocked": False,
            "ac": {"sent": 7, "recv": 7, "loss_pct": 0.0, "min_ms": 4.8, "avg_ms": 5.0, "p95_ms": 5.5, "jitter_ms": 0.3},
            "client": {"sent": 7, "recv": 7, "loss_pct": 0.0, "min_ms": 7.5, "avg_ms": 52.0, "p95_ms": 103.0, "jitter_ms": 38.0, "max_consec_loss": 0},
            "wifi_delta_min_ms": 2.7, "wifi_delta_avg_ms": 47.0, "wifi_delta_p95_ms": 97.5,
            "samples": ping_samples,
        })
        run["snaps"] = snaps
        o = _analyze_obj(run)
        prc = o["ping_round_correlation"]
        self.assertTrue(prc["ps_correlated"])
        self.assertTrue(prc["mb_anti_correlated"])
        # CLIENT_RF 降为 WARN（省电阶跃嫌疑），AIRTIME 反证为 OK，UPSTREAM 取消零回包黑洞噪音后为 OK
        self.assertEqual(o["diagnosis"]["layers"]["client_rf"]["status"], "WARN")
        self.assertEqual(o["diagnosis"]["layers"]["airtime_rf"]["status"], "OK")
        self.assertEqual(o["diagnosis"]["layers"]["upstream_net"]["status"], "OK")
        self.assertIn("时间轴交叉验证", " ".join(o["diagnosis"]["layers"]["client_rf"]["findings"]))
        self.assertIn("反证微突发", " ".join(o["diagnosis"]["layers"]["airtime_rf"]["findings"]))

    def test_l2_only_downgraded_to_warn_and_bridge_mode_clean(self):
        o = _analyze_obj(_make_base_run(l2_only=True))
        self.assertEqual(o["diagnosis"]["layers"]["access_auth"]["status"], "WARN")
        self.assertEqual(o["diagnosis"]["layers"]["access_auth"]["badge"], "疑似异常")
        self.assertEqual(o["diagnosis"]["primary_layer"], "ACCESS")

        # Bridge 本地转发模式下控制器无 L3 用户/会话表项属正常架构，绝不误报 DHCP 故障！
        o_br = _analyze_obj(_make_base_run(
            l2_only=False, forwarding_mode="Bridge",
            ping_probe={"available": True, "ac_host": "192.0.2.10", "victim_ip": None,
                        "ac": {"sent": 4, "recv": 4, "loss_pct": 0.0, "avg_ms": 1.1, "p95_ms": 1.4},
                        "client": None, "samples": []}))
        self.assertEqual(o_br["diagnosis"]["layers"]["access_auth"]["status"], "OK")
        self.assertEqual(o_br["diagnosis"]["primary_layer"], "CLEAN")

    def test_datapath_noise_deny_stripped_vs_business_deny_alerted(self):
        """NetBIOS(137)/mDNS(5353)/广播(255.255.255.255) 的持续 D 拦截应被自动清洗，不误报防火墙故障！"""
        raw_rows = [
            {"Source IP": "192.0.2.50", "Destination IP": "255.255.255.255", "Prot": "17", "SPort": "137", "DPort": "137", "Pkts": "12", "Flags": "DC"},
            {"Source IP": "192.0.2.50", "Destination IP": "224.0.0.251", "Prot": "17", "SPort": "5353", "DPort": "5353", "Pkts": "8", "Flags": "DC"},
            {"Source IP": "198.51.100.99", "Destination IP": "192.0.2.50", "Prot": "6", "SPort": "51111", "DPort": "445", "Pkts": "3", "Flags": "DC"},
        ]
        cls_noise = collect.classify_datapath_rows(raw_rows, "192.0.2.50")
        cls_noise.update(available=True, host="192.0.2.11", ip="192.0.2.50")
        o_clean = _analyze_obj(_make_base_run(dp_start=cls_noise, dp_end=cls_noise))
        self.assertEqual(o_clean["diagnosis"]["layers"]["cluster_policy"]["status"], "OK")
        self.assertEqual(o_clean["diagnosis"]["primary_layer"], "CLEAN")

        # 真实业务端口 (UDP 7777 游戏服) 出向 D 拦截持续命中 -> 必须触发 POLICY_UPSTREAM ISSUE！
        biz_rows = raw_rows + [
            {"Source IP": "192.0.2.50", "Destination IP": "203.0.113.88", "Prot": "17", "SPort": "55001", "DPort": "7777", "Pkts": "15", "Flags": "DC"},
        ]
        cls_biz = collect.classify_datapath_rows(biz_rows, "192.0.2.50")
        cls_biz.update(available=True, host="192.0.2.11", ip="192.0.2.50")
        o_biz = _analyze_obj(_make_base_run(dp_start=cls_biz, dp_end=cls_biz))
        self.assertEqual(o_biz["diagnosis"]["layers"]["cluster_policy"]["status"], "ISSUE")
        self.assertEqual(o_biz["diagnosis"]["primary_layer"], "POLICY_UPSTREAM")

    def test_bidirectional_zero_return_upstream_blackhole(self):
        """正反向五元组配对：客户端向 DNS(53) 发了 4 包而反向 0 包 -> 实锤上游/DNS 黑洞！"""
        rows = [
            {"Source IP": "192.0.2.50", "Destination IP": "8.8.8.8", "Prot": "17", "SPort": "61000", "DPort": "53", "Pkts": "4", "Bytes": "280", "Flags": "FC"},
            {"Source IP": "8.8.8.8", "Destination IP": "192.0.2.50", "Prot": "17", "SPort": "53", "DPort": "61000", "Pkts": "0", "Bytes": "0", "Flags": "F"},
        ]
        dp = collect.classify_datapath_rows(rows, "192.0.2.50")
        dp.update(available=True, host="192.0.2.11", ip="192.0.2.50")
        self.assertEqual(dp["unanswered_count"], 1)
        self.assertEqual(dp["dns_unanswered_count"], 1)
        # 已按策略取消上游零回包黑洞自动判定，避免噪音误报
        o = _analyze_obj(_make_base_run(dp_start=dp, dp_end=dp))
        self.assertEqual(o["diagnosis"]["layers"]["upstream_net"]["status"], "OK")
        self.assertNotIn("强证据上游无回包黑洞", " ".join(o["diagnosis"]["layers"]["upstream_net"]["findings"]))

    def test_datapath_single_vs_persisted_and_warn_layer_mapping(self):
        sample_y = [{"src": "192.0.2.50", "dst": "203.0.113.9", "prot": "6", "dport": "443", "pkts": 3, "bytes": 180, "flags": "FYC"}]
        o1 = _analyze_obj(_make_base_run(
            dp_start={"available": True, "host": "192.0.2.10", "ip": "192.0.2.50",
                      "total_sessions": 10, "deny_count": 0, "deny_samples": [],
                      "nosyn_count": 1, "nosyn_samples": sample_y},
            dp_end={"available": True, "host": "192.0.2.10", "ip": "192.0.2.50",
                    "total_sessions": 10, "deny_count": 0, "deny_samples": [],
                    "nosyn_count": 0, "nosyn_samples": []},
        ))
        # Y(No-SYN) 无丢包/阻断佐证时仅作观察项，不将上游维度升级为 WARN/疑似异常
        self.assertEqual(o1["datapath_summary"]["nosyn_count"], 1)
        self.assertEqual(o1["diagnosis"]["layers"]["upstream_net"]["status"], "OK")
        self.assertEqual(o1["diagnosis"]["primary_layer"], "CLEAN")

        o2 = _analyze_obj(_make_base_run(
            dp_start={"available": True, "host": "192.0.2.10", "ip": "192.0.2.50",
                      "total_sessions": 10, "deny_count": 0, "deny_samples": [],
                      "nosyn_count": 1, "nosyn_samples": sample_y},
            dp_end={"available": True, "host": "192.0.2.10", "ip": "192.0.2.50",
                    "total_sessions": 10, "deny_count": 0, "deny_samples": [],
                    "nosyn_count": 1, "nosyn_samples": sample_y},
        ))
        self.assertEqual(o2["datapath_summary"]["persisted_nosyn"], 1)
        self.assertEqual(o2["diagnosis"]["layers"]["upstream_net"]["status"], "OK")
        self.assertEqual(o2["diagnosis"]["primary_layer"], "CLEAN")

    def test_causal_precedence_captive_portal_and_sticky_client(self):
        """因果链测试 1: 终端在 logon 门户角色且触发会话 D 拦截 -> 根因在 ACCESS 门户未登录，而非防火墙配错！"""
        biz_d = {"available": True, "host": "192.0.2.11", "ip": "192.0.2.50", "total_sessions": 4,
                 "deny_count": 2, "business_deny_count": 2,
                 "business_deny_samples": [{"src": "192.0.2.50", "dst": "1.1.1.1", "prot": "6", "dport": "443", "flags": "DC"}],
                 "deny_samples": [{"src": "192.0.2.50", "dst": "1.1.1.1", "prot": "6", "dport": "443", "flags": "DC"}],
                 "redirect_count": 1, "redirect_samples": [{"src": "192.0.2.50", "dst": "1.1.1.1", "prot": "6", "dport": "80", "flags": "RC"}]}
        o_cp = _analyze_obj(_make_base_run(role="guest-logon", dp_start=biz_d, dp_end=biz_d))
        self.assertEqual(o_cp["diagnosis"]["primary_layer"], "ACCESS")
        self.assertIsNotNone(o_cp["diagnosis"]["causal_chain"])
        self.assertIn("Captive Portal", o_cp["diagnosis"]["headline"])

        """因果链测试 2: 终端严重弱信号粘滞 (SNR=11dB) + 重传丢包 + 被 AP Kickout 踢出 -> 根因在 CLIENT_RF 覆盖粘滞！"""
        o_sticky = _analyze_obj(_make_base_run(
            ack_snr=11, rx_snr=9, tx_dropped_after_retry=8,
            kickout_rows=[{"mac": "aa:bb:cc:dd:ee:ff", "reason": "Low RSSI sticky client kickout"}]))
        self.assertEqual(o_sticky["diagnosis"]["primary_layer"], "CLIENT_RF")
        self.assertIn("Sticky Client", o_sticky["diagnosis"]["headline"])
        self.assertIsNotNone(o_sticky["diagnosis"]["causal_chain"])

    def test_5g_channel_bonding_165_and_obss_pri_sec_collision_and_non_wifi_l1(self):
        # ch165 20MHz 与 80MHz 边界验证（绝不能错误落入 149-161！）
        self.assertEqual(analyze.chan_set_5g(165, "", 20), {165})
        self.assertEqual(analyze.chan_set_5g(165, "E", 80), {165, 169, 173, 177})
        self.assertEqual(analyze.chan_set_5g(144, "E", 80), {132, 136, 140, 144})

        # 本 AP 在 40E/80MHz (36,40,44,48, 主=40)，强邻居在 44+/40MHz (44,48 部分重叠且主=44 落在本 AP 副信道!) + Busy 32% -> OBSS_PRI_SEC_ACI!
        mon = [
            {"bssid": "00:aa:bb:cc:dd:10", "self": False, "essid": "lab-neighbor", "ap_type": "AP",
             "band": "5GHz", "chan_raw": "44+", "chan": 44, "chan_offset": "+", "width": "40MHz",
             "ht": "HE", "nstas": 8, "curr_rssi": 62, "curr_snr": 31, "rssi_age_s": 5},
        ]
        o_aci = _analyze_obj(_make_base_run(chan="40E", cb=32, monitor_rows=mon))
        self.assertEqual(o_aci["diagnosis"]["primary_layer"], "AIRTIME")
        self.assertEqual(o_aci["target_victim"]["sub_attribution"], "OBSS_PRI_SEC_ACI")

        # 底噪飙至 -75 dBm + 大量 PHY 错误帧 + 无 Wi-Fi 邻居 -> NON_WIFI_L1 非 Wi-Fi 物理干扰！
        o_l1 = _analyze_obj(_make_base_run(cb=35, noise_floor=-75, phy_err_delta=3000, monitor_rows=[]))
        self.assertEqual(o_l1["diagnosis"]["primary_layer"], "AIRTIME")
        self.assertEqual(o_l1["target_victim"]["sub_attribution"], "NON_WIFI_L1")

    def test_auth_tracebuf_psk_and_8021x_semantic_decoding(self):
        o_psk = _analyze_obj(_make_base_run(
            auth_rows=[{"mac": "aa:bb:cc:dd:ee:ff", "event": "wpa2 key msg 2 MIC failure - wrong key"}]))
        self.assertEqual(o_psk["diagnosis"]["primary_layer"], "ACCESS")
        self.assertEqual(o_psk["diagnosis"]["layers"]["access_auth"]["status"], "ISSUE")
        self.assertIn("4-Way", o_psk["diagnosis"]["headline"])

    def test_bss_to_radio_three_tier_matching_and_hardware_airtime_floor(self):
        ap_radios = [
            {"radio": 0, "parsed": True, "band": "5GHz", "chan": "36E", "primary_chan": 36},
            {"radio": 1, "parsed": True, "band": "2.4GHz", "chan": "6", "primary_chan": 6},
        ]
        # BSS 表返回主信道 "36" 而 active 表为 "36E" 时，仍必须精确匹配到 radio 0！
        self.assertEqual(collect._match_bss_to_radio({"chan": "36", "band": "5GHz"}, ap_radios), 0)
        # 即使单终端 station_stats 被跳过，radio-stats 硬件级 24% Tx Time 也必须保底识别为 INTERNAL_CONTENTION！
        o_hw = _analyze_obj(_make_base_run(cb=28, ap_tx_time_delta=1500000))  # 1.5s / 6s = 25% AP airtime
        self.assertGreaterEqual(o_hw["per_radio"]["0"]["effective_own_airtime_pct"], 25.0)
        self.assertEqual(o_hw["target_victim"]["attribution"], "INTERNAL_CONTENTION")

    def test_ping_probe_issue_and_lag_alignment(self):
        t0 = 1765000000.0
        pp = {
            "available": True, "ac_host": "192.0.2.10", "victim_ip": "192.0.2.50",
            "icmp_blocked": False,
            "ac": {"sent": 5, "recv": 5, "loss_pct": 0.0, "min_ms": 1.0, "avg_ms": 1.2, "p95_ms": 1.8, "jitter_ms": 0.3},
            "client": {"sent": 5, "recv": 5, "loss_pct": 0.0, "min_ms": 4.0, "avg_ms": 38.0, "p95_ms": 82.0, "jitter_ms": 22.0},
            "wifi_delta_min_ms": 3.0, "wifi_delta_avg_ms": 36.8, "wifi_delta_p95_ms": 80.2,
            "samples": [{"ts": t0 + 5.5, "iso": "10:00:05", "ac_ms": 1.3, "client_ms": 82.0}],
        }
        o = _analyze_obj(_make_base_run(
            ping_probe=pp,
            events=[{"ts": t0 + 5.8, "iso": "10:00:05", "label": "游戏卡顿"}],
        ))
        self.assertEqual(o["diagnosis"]["layers"]["client_rf"]["status"], "ISSUE")
        self.assertEqual(o["diagnosis"]["primary_layer"], "CLIENT_RF")
        corr = o["lag_event_correlations"][0]["snapshot"]
        self.assertEqual(corr["ping_client_ms"], 82.0)
        self.assertAlmostEqual(corr["ping_wifi_delta_ms"], 80.7, places=1)
        self.assertTrue(o["lag_event_correlations"][0]["wifi_correlated"])

    def test_gre_window_delta_no_historical_false_alarm(self):
        gre_s = {"gre": {"available": True, "nonzero_drops": {"In IP Frags_ap": "5"}},
                 "system": {"available": True, "low_eth_speed": False}}
        gre_e_same = {"gre": {"available": True, "nonzero_drops": {"In IP Frags_ap": "5"}},
                      "system": {"available": True, "low_eth_speed": False}}
        gre_e_tiny = {"gre": {"available": True, "nonzero_drops": {"In IP Frags_ap": "6"}},
                      "system": {"available": True, "low_eth_speed": False}}
        gre_e_inc = {"gre": {"available": True, "nonzero_drops": {"In IP Frags_ap": "17"}},
                     "system": {"available": True, "low_eth_speed": False}}
        o_same = _analyze_obj(_make_base_run(gre_start=gre_s, gre_end=gre_e_same))
        self.assertEqual(o_same["diagnosis"]["layers"]["ap_tunnel"]["status"], "OK")
        o_tiny = _analyze_obj(_make_base_run(gre_start=gre_s, gre_end=gre_e_tiny))
        self.assertEqual(o_tiny["diagnosis"]["layers"]["ap_tunnel"]["status"], "OK")
        o_inc = _analyze_obj(_make_base_run(gre_start=gre_s, gre_end=gre_e_inc))
        self.assertEqual(o_inc["diagnosis"]["layers"]["ap_tunnel"]["status"], "WARN")
        self.assertEqual(o_inc["diagnosis"]["primary_layer"], "AP_TUNNEL")

    def test_unknown_dimensions_reduce_confidence(self):
        obj = _make_base_run()
        obj["meta"]["ap_gre_system"] = {"gre": {"available": False}, "system": {"available": False}}
        obj["meta"]["cluster_health"] = {"available": False}
        obj["meta"]["role_rights"] = {"available": False}
        obj["meta"]["client_evidence_start"]["commands"]["datapath_sessions"] = {"available": False}
        obj["meta"]["client_evidence_end"]["commands"]["datapath_sessions"] = {"available": False}
        o = _analyze_obj(obj)
        self.assertEqual(o["diagnosis"]["primary_layer"], "CLEAN")
        self.assertEqual(o["diagnosis"]["confidence"], "MEDIUM")

    def test_leap_year_and_cross_timezone_trail_ts(self):
        ref = 1709337600.0  # 2024-03-02 UTC
        ts = analyze._trail_ts("Feb 29 12:00:00", 2024, ref)
        self.assertIsNotNone(ts)
        # 跨时区确定性验证: ac_wall_offset_s=28800 (UTC+8)
        ts_det = analyze._trail_ts("Mar 2 08:00:00", 2024, ref, ac_wall_offset_s=28800.0)
        self.assertEqual(ts_det, 1709337600.0)

    def test_stdlib_xlsx_and_html_and_server_import(self):
        """验证无 openpyxl 环境下标准库 .xlsx 生成、HTML 渲染以及 server.py /api/import 全链路闭环！"""
        run_obj = _make_base_run(
            ack_snr=12, rx_snr=10, tx_dropped_after_retry=6,
            kickout_rows=[{"mac": "aa:bb:cc:dd:ee:ff", "reason": "sticky"}])
        o = _analyze_obj(run_obj)
        with tempfile.TemporaryDirectory() as td:
            xlsx_p = os.path.join(td, "stdlib.xlsx")
            html_p = os.path.join(td, "report.html")
            sheets = report._build_excel_sheets(o)
            report._write_xlsx_stdlib(sheets, xlsx_p)
            report.write_html(o, html_p)
            self.assertTrue(zipfile.is_zipfile(xlsx_p))
            with open(html_p, encoding="utf-8") as fh:
                htxt = fh.read()
            self.assertIn("因果链推导", htxt)
            self.assertIn("ArubaOS 8 专家排障与优化处方", htxt)

            # 测试 server.py 离线 JSON 导入流水线端到端流转（纯内存调用，兼容无网络沙箱）
            import server as srv_mod
            srv_mod.DATA_DIR = td
            srv_mod.RUNS_DIR = os.path.join(td, "runs")
            os.makedirs(srv_mod.RUNS_DIR, exist_ok=True)
            t = srv_mod.new_task("", "", [], "offline-import", None, 0, 0, True)
            srv_mod.run_import_json(t, run_obj, "case.json")
            self.assertEqual(t["phase"], "done")
            self.assertEqual(t["primary_layer"], "CLIENT_RF")
            self.assertTrue(os.path.exists(os.path.join(t["dir"], "report.xlsx")))
            self.assertTrue(os.path.exists(os.path.join(t["dir"], "report.html")))

    def test_cluster_split_uac_aac_and_auto_discovery_mock(self):
        """验证单 IP 输入自动发现 Cluster 兄弟节点，并正确分离 AAC(仅有 L2 关联) 与 UAC(持有 L3 IPv4)！"""
        fake_responses = {
            ("192.0.2.1", "show lc-cluster group-membership"): {
                "Cluster Info": [{"IPv4 Address": "192.0.2.1", "Connection-Type": "self"},
                                 {"IPv4 Address": "10.0.0.2", "Connection-Type": "L2-connected"}],
            },
            # 192.0.2.1 是纯 AAC：有 Association Table 但无 L3 Users IP！
            ("192.0.2.1", "show user mac aa:bb:cc:dd:ee:ff"): {
                "Association Table": [{"mac": "aa:bb:cc:dd:ee:ff", "Name": "AP-lab-3f",
                                       "bssid": "00:11:22:33:44:55", "essid": "CorpWiFi",
                                       "phy": "5GHz-HE", "assoc. time": "0:0:5"}],
                "Users": [],
            },
            ("192.0.2.1", "show user-table"): {"Users": []},
            ("192.0.2.1", "show ap database"): {
                "AP Database": [{"Name": "AP-lab-3f", "Status": "Up 10d", "Flags": "2", "Switch IP": "192.0.2.1"}],
            },
            ("192.0.2.1", "show ap active"): {
                "Active AP Table": [{"Name": "AP-lab-3f", "IP Address": "192.0.2.150", "AP Type": "515",
                                     "Group": "HQ", "Radio 0 Band Ch/EIRP/MaxEIRP/Clients": "AP:5GHz-HE:36E/18.0/21.0/4"}],
            },
            ("192.0.2.1", "show ap bss-table ap-name AP-lab-3f"): {
                "Aruba AP BSS Table": [{"bss": "00:11:22:33:44:55", "essid": "CorpWiFi",
                                        "ch/EIRP/max-EIRP": "36E/18.0/21.0",
                                        "band/ht-mode/bandwidth": "5GHz/HE/80MHz", "fm": "T"}],
            },
            # 10.0.0.2 是自动发现的真 UAC：持有 L3 Users IPv4 + Role！
            ("10.0.0.2", "show user mac aa:bb:cc:dd:ee:ff"): {
                "Users": [{"MAC": "aa:bb:cc:dd:ee:ff", "IP": "192.0.2.40", "Role": "employee",
                           "User Type": "WIRELESS", "AP name": "AP-lab-3f",
                           "Essid/Bssid/Phy": "CorpWiFi/00:11:22:33:44:55/5GHz-HE", "Age(d:h:m)": "0:0:5"}],
            },
        }

        class FakePool(object):
            def __init__(self, *a, **kw):
                self.audit_log = []

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def get(self, host, stage=None):
                pool_self = self

                class FakeClient(object):
                    def __init__(self, h):
                        self.host = h
                        self.port = 4343

                    def run(self, cmd):
                        aruba_ro.validate_readonly_cmd(cmd)
                        obj = fake_responses.get((self.host, cmd), {})
                        pool_self.audit_log.append({"host": self.host, "cmd": cmd, "status": "ok", "stage": stage or "定位"})
                        return aruba_ro.Result(cmd, b"{}", obj, 2.0)

                return FakeClient(host)

            def flush_audit(self, host, stage):
                pass

            def close_all(self, default_stage="定位"):
                pass

        orig_pool = locate.ArubaSessionPool
        locate.ArubaSessionPool = FakePool
        try:
            res = locate.locate(["192.0.2.1"], "ro", "secret", "aa-bb-cc-dd-ee-ff", logger=lambda _m: None)
            self.assertEqual(res["verdict"], "FOUND")
            self.assertEqual(res["auto_discovered_hosts"], ["10.0.0.2"])
            self.assertEqual(res["aac_host"], "192.0.2.1")
            self.assertEqual(res["uac_host"], "10.0.0.2")
            self.assertTrue(res["has_ipv4"])
            self.assertEqual(res["forwarding_mode"], "Tunnel")
            self.assertIn("192.0.2.40", res["ips"])
        finally:
            locate.ArubaSessionPool = orig_pool

    def test_aos813_cluster_aac_resolution_and_fast_locate(self):
        """复刻 Aruba9240 / AOS 8.13.0.1 四节点大集群真实输出结构：
        - lc-cluster group-membership 返回纯文本 _data (含 &#32; HTML 实体)
        - UAC (192.0.2.3) 上 show user mac 返回 '... Stats' + 'Association Table' (无 Users 表)
        - UAC (192.0.2.3) 的 ap database 残留历史 Status='Down', Switch IP='192.0.2.3' 幽灵行
        - Active AP / BSS Table 明确指示 'U (AAC=192.0.2.5)'，且 192.0.2.5 为 'A (S-AAC=192.0.2.2)'
        必须精准锁定 UAC=192.0.2.3 + AAC=192.0.2.5，且绝不在 .2/.4/.5 空节点执行慢速 show user-table！"""
        self.assertEqual(collect.extract_cluster_aac("U (AAC=192.0.2.5)", "192.0.2.3"), "192.0.2.5")
        self.assertEqual(collect.extract_cluster_aac("U  (AAC=192.0.2.5)", "192.0.2.3"), "192.0.2.5")
        self.assertEqual(collect.extract_cluster_aac("S (AAC=192.0.2.5)", "192.0.2.2"), "192.0.2.5")
        # S-AAC 是备机，当前节点首字母 A 才是主用 Active AAC！
        self.assertEqual(collect.extract_cluster_aac("A (S-AAC=192.0.2.2)", "192.0.2.5"), "192.0.2.5")

        mac = "aa:bb:cc:11:22:33"
        ap = "AP-lab-325"
        bssid = "00:11:22:33:44:55"
        fake_responses = {
            ("192.0.2.2", "show lc-cluster group-membership"): {
                "_data": [
                    "Cluster&#32;Enabled,&#32;Profile&#32;Name&#32;CLUSTER-01",
                    "&#32;&#32;Self&#32;Node&#32;IP&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;192.0.2.2",
                    "&#32;&#32;Peer&#32;Node&#32;IP&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;192.0.2.3,&#32;REDUNDANCY,CONNECTED(Member)",
                    "&#32;&#32;Peer&#32;Node&#32;IP&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;192.0.2.4,&#32;REDUNDANCY,CONNECTED(Member)",
                    "&#32;&#32;Peer&#32;Node&#32;IP&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;192.0.2.5,&#32;REDUNDANCY,CONNECTED(Leader)",
                ],
            },
            ("192.0.2.3", "show user mac %s" % mac): {
                " %s-%s Stats" % (mac, bssid): [
                    {"Parameter": "Rx Data Bytes", "Value": "2828749"},
                    {"Parameter": "Tx Data Bytes", "Value": "35291502"},
                ],
                "Association Table": [
                    {"Name": ap, "assoc. time": "22m:35s", "bssid": bssid,
                     "essid": "lab-student", "mac": mac, "phy": "5GHz-HE", "tunnel-id": "0x109bb"},
                ],
            },
            ("192.0.2.3", "show user-table"): {
                "Users": [
                    {"MAC": mac, "IP": "192.0.2.88", "Role": "guest", "Age(d:h:m)": "00:00:22",
                     "Auth": None, "AP name": ap, "Roaming": "Wireless",
                     "Essid/Bssid/Phy": "lab-student/%s/5GHz-HE" % bssid,
                     "Profile": "lab-student_aaa_prof", "Forward mode": "tunnel", "Type": "LW",
                     "User Type": "WIRELESS"},
                    {"MAC": mac, "IP": "fe80::1234:abcd", "Role": "guest", "Age(d:h:m)": "00:00:22",
                     "AP name": ap, "Essid/Bssid/Phy": "lab-student/%s/5GHz-HE" % bssid,
                     "Profile": "lab-student_aaa_prof", "Type": "LW", "User Type": "WIRELESS"},
                ],
            },
            # 192.0.2.3 上残留历史 Status=Down 幽灵行！绝不能被采纳为 AAC！
            ("192.0.2.3", "show ap database"): {
                "AP Database": [
                    {"Name": ap, "Group": "lab", "AP Type": "505", "IP Address": "192.0.2.12",
                     "Status": "Down", "Flags": "2", "Switch IP": "192.0.2.3", "Standby IP": "0.0.0.0"},
                ],
            },
            ("192.0.2.3", "show ap active ap-name %s" % ap): {
                "Active AP Table": [
                    {"Name": ap, "Group": "lab", "IP Address": "192.0.2.12", "AP Type": "505",
                     "Flags": "", "Cluster Role": "U (AAC=192.0.2.5)", "Uptime": "28d:8h:52m:4s",
                     "Radio 0 Band Ch/EIRP/MaxEIRP/Clients": "AP:5GHz-HE:149E/18.0/23.0/13",
                     "Radio 1 Band Ch/EIRP/MaxEIRP/Clients": "AP:2.4GHz-HE:1/9.0/21.5/1"},
                ],
            },
            ("192.0.2.3", "show ap bss-table ap-name %s" % ap): {
                "Aruba AP BSS Table": [
                    {"bss": bssid, "ess": "lab-student", "ip": "192.0.2.12",
                     "ap name": ap, "ch/EIRP/max-EIRP": "149E/18.0/23.0", "cur-cl": "13",
                     "fm": "T", "cluster": "U  (AAC=192.0.2.5)", "band/ht-mode/bandwidth": "5GHz/HE/80MHz"},
                ],
            },
            ("192.0.2.5", "show ap active ap-name %s" % ap): {
                "Active AP Table": [
                    {"Name": ap, "Group": "lab", "IP Address": "192.0.2.12", "AP Type": "505",
                     "Flags": "", "Cluster Role": "A (S-AAC=192.0.2.2)", "Uptime": "28d:8h:52m:5s",
                     "Radio 0 Band Ch/EIRP/MaxEIRP/Clients": "AP:5GHz-HE:149E/18.0/23.0/13",
                     "Radio 1 Band Ch/EIRP/MaxEIRP/Clients": "AP:2.4GHz-HE:1/9.0/21.5/1"},
                ],
            },
            ("192.0.2.5", "show ap bss-table ap-name %s" % ap): {
                "Aruba AP BSS Table": [
                    {"bss": bssid, "ess": "lab-student", "ip": "192.0.2.12",
                     "ap name": ap, "ch/EIRP/max-EIRP": "149E/18.0/23.0", "cur-cl": "13",
                     "fm": "T", "cluster": "A  (S-AAC=192.0.2.2)", "band/ht-mode/bandwidth": "5GHz/HE/80MHz"},
                ],
            },
        }
        executed_cmds = []

        class FakePool813(object):
            def __init__(self, *a, **kw):
                self.audit_log = []

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def get(self, host, stage=None):
                pool_self = self

                class FakeClient(object):
                    def __init__(self, h):
                        self.host = h
                        self.port = 4343

                    def run(self, cmd):
                        aruba_ro.validate_readonly_cmd(cmd)
                        executed_cmds.append((self.host, cmd))
                        obj = fake_responses.get((self.host, cmd), {})
                        pool_self.audit_log.append({"host": self.host, "cmd": cmd, "status": "ok", "stage": stage or "定位"})
                        return aruba_ro.Result(cmd, b"{}", obj, 2.0)

                return FakeClient(host)

            def flush_audit(self, host, stage):
                pass

            def close_all(self, default_stage="定位"):
                pass

        orig_pool = locate.ArubaSessionPool
        locate.ArubaSessionPool = FakePool813
        try:
            res = locate.locate(["192.0.2.2"], "ro", "secret", mac, logger=lambda _m: None)
            self.assertEqual(res["verdict"], "FOUND")
            self.assertEqual(res["auto_discovered_hosts"], ["192.0.2.3", "192.0.2.4", "192.0.2.5"])
            self.assertEqual(res["uac_host"], "192.0.2.3")
            self.assertEqual(res["aac_host"], "192.0.2.5")
            self.assertEqual(res["collect_host"], "192.0.2.5")
            self.assertEqual(res["essid"], "lab-student")
            self.assertEqual(res["forwarding_mode"], "Tunnel")
            self.assertTrue(res["has_ipv4"])
            self.assertIn("192.0.2.88", res["ips"])
            # 性能契约：未命中的 .2 / .4 / .5 绝不拉取慢速全量 user-table 或 station-table，也不拉取 ap database！
            for empty_h in ("192.0.2.2", "192.0.2.4", "192.0.2.5"):
                self.assertNotIn((empty_h, "show user-table"), executed_cmds)
                self.assertNotIn((empty_h, "show station-table"), executed_cmds)
            self.assertNotIn(("192.0.2.3", "show ap database"), executed_cmds)

            # 纯 AP 体检入口 resolve_ap_host 同样必须无视 .3 的 Status=Down 幽灵行，直接锁定 192.0.2.5！
            chost, cdb = locate.resolve_ap_host(["192.0.2.3"], "ro", "secret", ap, logger=lambda _m: None)
            self.assertEqual(chost, "192.0.2.5")
            self.assertEqual(cdb["Switch IP"], "192.0.2.5")
        finally:
            locate.ArubaSessionPool = orig_pool

    def test_aos813_collector_autoredirect_and_client_context_recovery(self):
        """验证即使直接对非 AAC (192.0.2.3) 调用 Collector，也会自动切换至真 AAC (192.0.2.5) 并保留 UAC，
        且当 AOS 8.13 show user mac 不返回 Users 表时能从 user_log / seed_user 完整恢复 IP、Role 与 Datapath 会话！"""
        mac = "aa:bb:cc:11:22:33"
        ap = "AP-lab-325"
        bssid = "00:11:22:33:44:55"
        mock_db = {
            ("192.0.2.3", "show ap active ap-name %s" % ap): {
                "Active AP Table": [
                    {"Name": ap, "Group": "lab", "IP Address": "192.0.2.12", "AP Type": "505",
                     "Cluster Role": "U (AAC=192.0.2.5)",
                     "Radio 0 Band Ch/EIRP/MaxEIRP/Clients": "AP:5GHz-HE:149E/18.0/23.0/1"},
                ],
            },
            ("192.0.2.3", "show ap bss-table ap-name %s" % ap): {
                "Aruba AP BSS Table": [
                    {"bss": bssid, "ess": "lab-student", "ch/EIRP/max-EIRP": "149E/18.0/23.0",
                     "fm": "T", "cluster": "U  (AAC=192.0.2.5)", "band/ht-mode/bandwidth": "5GHz/HE/80MHz"},
                ],
            },
            ("192.0.2.3", "show ap debug client-table ap-name %s" % ap): "EMPTY",
            ("192.0.2.3", "show user mac %s" % mac): {
                " %s-%s Stats" % (mac, bssid): [{"Parameter": "Rx Data Bytes", "Value": "1000"}],
                "Association Table": [{"Name": ap, "bssid": bssid, "essid": "lab-student",
                                       "mac": mac, "phy": "5GHz-HE", "assoc. time": "5m:10s"}],
            },
            ("192.0.2.3", "show user-table mac %s log" % mac): {
                "_data": [
                    "Dec&#32;8&#32;15:20:41&#32;Role&#32;assigned&#32;*&#32;guest",
                    "Dec&#32;8&#32;15:20:41&#32;gsm-ip-user-publish&#32;192.0.2.88",
                ],
            },
            ("192.0.2.3", "show datapath session table 192.0.2.88"): {
                "Datapath Session Table Entries": [
                    {"Source IP": "192.0.2.88", "Destination IP": "203.0.113.10", "Prot": "17",
                     "SPort": "52000", "DPort": "443", "Pkts": "25", "Bytes": "4800", "Flags": "FC"},
                    {"Source IP": "203.0.113.10", "Destination IP": "192.0.2.88", "Prot": "17",
                     "SPort": "443", "DPort": "52000", "Pkts": "28", "Bytes": "19200", "Flags": "F"},
                ],
            },
            ("192.0.2.5", "show ap active ap-name %s" % ap): {
                "Active AP Table": [
                    {"Name": ap, "Group": "lab", "IP Address": "192.0.2.12", "AP Type": "505",
                     "Cluster Role": "A (S-AAC=192.0.2.2)",
                     "Radio 0 Band Ch/EIRP/MaxEIRP/Clients": "AP:5GHz-HE:149E/18.0/23.0/1"},
                ],
            },
            ("192.0.2.5", "show ap bss-table ap-name %s" % ap): {
                "Aruba AP BSS Table": [
                    {"bss": bssid, "ess": "lab-student", "ch/EIRP/max-EIRP": "149E/18.0/23.0",
                     "fm": "T", "cluster": "A  (S-AAC=192.0.2.2)", "band/ht-mode/bandwidth": "5GHz/HE/80MHz"},
                ],
            },
            ("192.0.2.5", "show ap debug client-table ap-name %s" % ap): {
                "Client Table": [
                    {"MAC": mac, "ESSID": "lab-student", "BSSID": bssid, "Assoc_State": "Assoc",
                     "Tx_Pkts": "100", "Rx_Pkts": "90", "Tx_Bytes": "50000", "Rx_Bytes": "20000",
                     "Tx_Retries": "3", "Tx_Rate": "866", "Rx_Rate": "780",
                     "Last_ACK_SNR": "34", "Last_Rx_SNR": "31", "Client health (C/R)": "96/92",
                     "PS_State": "Awake", "PHY_Type": "5GHz-HE"},
                ],
            },
        }

        class MockArubaClient(object):
            def __init__(self, host, user, password, port=None, timeout=30, verify_tls=False):
                self.host = host
                self.port = port or 4343
                self.verify_tls = verify_tls
                self.audit_log = []

            def detect_port(self):
                return self.port

            def login(self):
                return "tok"

            def logout(self):
                pass

            def record_skip(self, cmd, reason=""):
                self.audit_log.append({"host": self.host, "cmd": cmd, "status": "skipped", "note": reason, "elapsed_ms": 0.0})

            def run(self, cmd):
                aruba_ro.validate_readonly_cmd(cmd)
                val = mock_db.get((self.host, cmd), {})
                if val == "EMPTY":
                    self.audit_log.append({"host": self.host, "cmd": cmd, "status": "empty", "elapsed_ms": 1.0})
                    raise aruba_ro.EmptyResponse("0 字节响应: %s" % cmd)
                self.audit_log.append({"host": self.host, "cmd": cmd, "status": "ok", "elapsed_ms": 1.5})
                return aruba_ro.Result(cmd, b"{}", val, 1.5)

        orig_ac = collect.ArubaClient
        collect.ArubaClient = MockArubaClient
        try:
            col = collect.Collector("192.0.2.3", "ro", "secret", logger=lambda _m: None)
            col.ap_info = col.ap_by_name(ap)
            bss = col.bss_table(ap)
            ap_info, bss = col.ensure_true_aac(ap, bss, preserve_as_uac=True)
            self.assertEqual(col.host, "192.0.2.5")
            self.assertIsNotNone(col.uac)
            self.assertEqual(col.uac.host, "192.0.2.3")
            ct = col.client_table(ap)
            self.assertEqual(len(ct["rows"]), 1)
            self.assertEqual(ct["rows"][0]["mac"], mac)

            ev = col.client_evidence(ap, mac, user_host="192.0.2.3")
            ctx = collect._extract_client_context(ev, mac, bss_table=bss)
            self.assertEqual(ctx["ip"], "192.0.2.88")
            self.assertEqual(ctx["role"], "guest")
            self.assertEqual(ctx["essid"], "lab-student")
            dp = ev["commands"]["datapath_sessions"]
            self.assertTrue(dp["available"])
            self.assertEqual(dp["host"], "192.0.2.3")
            self.assertEqual(dp["total_sessions"], 2)
            col.close()
        finally:
            collect.ArubaClient = orig_ac

    def test_aos813_roam_trail_alerts_and_sapcp_ageout_no_false_alarm(self):
        """AOS 8.13 trail-info Alerts 中的 'STA has roamed to another AP' 与 Deauth 中的
        'Sapcp Ageout (internal ageout)' / 'STA has left and is deauthenticated' 属正常漫游/离开，绝不误报故障！"""
        run = _make_base_run(
            trail_alerts=[{"Reason": "STA has roamed to another AP"}],
            deauth_rows=[
                {"Reason": "Sapcp Ageout (internal ageout)", "Timestamp": "Dec 7 10:00:02"},
                {"Reason": "STA has left and is deauthenticated", "Timestamp": "Dec 7 10:00:03"},
            ],
        )
        o = _analyze_obj(run)
        self.assertEqual(o["access_forensics"]["trail_dhcp_arp_dns_alerts"], [])
        self.assertEqual(o["client_evidence"]["abnormal_window_deauths"], [])
        self.assertEqual(o["diagnosis"]["layers"]["access_auth"]["status"], "OK")
        self.assertEqual(o["diagnosis"]["primary_layer"], "CLEAN")

    def test_aos813_live_vmc_noisefloor_bw_dp_cpuid_and_capability_audit(self):
        """复刻真实 ArubaMC-VA / AOS 8.13.0.1 Lab 实测报文细节：
        1. Current Noise Floor 返回正数 '92' (代表 -92dBm)，绝不能误判为 > -82dBm 非 Wi-Fi 干扰！
        2. client-stats 频宽键名为 'Tx Data Frames BW 80 :' (无 MHz 后缀)，必须正常识别！
        3. datapath session table 含双词 'tunnel 23'、十六进制 TAge '2e0'、空 Flags 行及末尾 'CPU ID' 数字列，
           绝不能把 CPU ID '5' 误识为 Flags 而漏掉 FC/FYI/DC！
        4. association 表对比运行能力 '5GHz-VHT-80sgi-1ss' vs 网卡上限 '5GHz-HE-160-2ss-VM' 精准捕获空间流降级！"""
        dp_lines = [
            "Source IP or MAC  Destination IP  Prot SPort DPort Cntr     Prio ToS Age Destination TAge Packets    Bytes      Flags           CPU ID",
            "----------------- --------------- ---- ----- ----- -------- ---- --- --- ----------- ---- ---------- ---------- --------------- -------",
            "192.0.2.50        198.51.100.10   6    53429 443    0/0     0    0   0   tunnel 23   2e0  686        49606      FC              5",
            "198.51.100.10     192.0.2.50      6    443   53429  0/0     0    0   0   tunnel 23   3    1200       987654                     4",
            "192.0.2.50        198.51.100.99   17   51000 53     0/0     0    0   1   tunnel 23   1f   4          280        FC              5",
            "198.51.100.99     192.0.2.50      17   53    51000  0/0     0    0   1   tunnel 23   1f   0          0          FYI             5",
        ]
        parsed_dp = collect._parse_dp_text_lines(dp_lines, filter_ip="192.0.2.50")
        self.assertEqual(len(parsed_dp), 4)
        self.assertEqual(parsed_dp[0]["Flags"], "FC")
        self.assertEqual(parsed_dp[0]["Pkts"], "686")
        self.assertEqual(parsed_dp[1]["Flags"], "")
        self.assertEqual(parsed_dp[1]["Pkts"], "1200")
        self.assertEqual(parsed_dp[3]["Flags"], "FYI")
        cls_dp = collect.classify_datapath_rows(parsed_dp, "192.0.2.50")
        self.assertEqual(cls_dp["dns_unanswered_count"], 1)

        # 验证正数 Current Noise Floor='92' 归一化为 -92 dBm 且 BW 80 : 正常解析
        run = _make_base_run(noise_floor=92, cb=4)
        run["snaps"][0]["stations"]["aa:bb:cc:dd:ee:ff"]["kv"]["Tx Data Frames BW 80 :"] = "100"
        run["snaps"][1]["stations"]["aa:bb:cc:dd:ee:ff"]["kv"]["Tx Data Frames BW 80 :"] = "220"
        run["meta"]["ap_association"] = {
            "available": True,
            "operational_phy": collect._parse_phy_spec("5GHz-VHT-80sgi-1ss"),
            "max_capable_phy": collect._parse_phy_spec("5GHz-HE-160-2ss-VM"),
            "nss_degraded": True,
            "capabilities": ["WMM", "802.11v(BTM)"],
            "vlan_id": "174",
            "listen_interval": 20,
        }
        run["meta"]["cluster_user_anchor"] = {
            "available": True, "bucket": 192,
            "active_uac": "192.0.2.11", "standby_uac": "192.0.2.10",
            "s_uac_check": {"host": "192.0.2.10", "checked": True, "synced": True, "counts_user_ptk": "2/0"},
        }
        o = _analyze_obj(run)
        self.assertEqual(o["radio"]["0"]["noise_floor"], -92)
        self.assertEqual(o["diagnosis"]["layers"]["airtime_rf"]["status"], "OK")
        self.assertEqual(o["clients"][0]["phy_details"]["bw_dist"]["tx"].get("80"), 120)
        self.assertTrue(o["capability_audit"]["nss_degraded"])
        self.assertEqual(o["diagnosis"]["layers"]["client_rf"]["status"], "WARN")
        self.assertEqual(o["cluster_anchor_audit"]["bucket"], 192)
        self.assertTrue(o["cluster_anchor_audit"]["s_uac_synced"])

    def test_p0_phy_events_split_and_cca_interference_unlocks_with_neighbors(self):
        """P0-1 & P0-2: Rx PHY Events 不混入错帧率；CCA 非 Wi-Fi 干扰 >=20% 即使存在强邻居也应判 NON_WIFI_L1！"""
        run = _make_base_run(band="2.4GHz", chan="11", cb=54, noise_floor=-94, phy_err_delta=0)
        run["snaps"][0]["radios"]["0"]["kv"].update({
            "Rx PHY Events": "123321487", "Rx CRC Errors": "7420668", "Rx PLCP Errors": "2438473",
            "Rx Frames Received": "37903579",
            "CCA percentage of our bss": "9", "CCA percentage of other bss": "44",
            "CCA percentage of interference": "2",
        })
        run["snaps"][1]["radios"]["0"]["kv"].update({
            "Rx PHY Events": "123323047", "Rx CRC Errors": "7420723", "Rx PLCP Errors": "2438485",
            "Rx Frames Received": "37904467",
            "CCA percentage of our bss": "8", "CCA percentage of other bss": "37",
            "CCA percentage of interference": "2",
        })
        run["meta"]["monitor_ap_list"] = {"iso": "2026-12-11 12:00:00", "rows": [
            {"bssid": "aa:00:00:00:00:01", "essid": "Neighbor1", "band": "2.4GHz", "chan": 11,
             "chan_raw": "11", "curr_rssi": 55, "rssi_age_s": 5, "self": False},
        ]}
        o = _analyze_obj(run)
        # 6s 窗口内 CRC+PLCP=67 -> 11.2/s，PHY Events=1560 独立记录不污染错帧率
        self.assertLess(o["radio"]["0"]["phy_err_per_s"], 25.0)
        self.assertGreater(o["radio"]["0"]["phy_events_per_s"], 200.0)
        self.assertEqual(o["radio"]["0"]["cca_interference_avg_pct"], 2.0)
        self.assertEqual(o["per_radio"]["0"]["interference_peak_pct"], 2)
        # 2.4G CCI 处方不应包含 5GHz DFS（P1-1）
        recs = " ".join(r["action"] for r in o["diagnosis"]["recommendations"])
        self.assertIn("1/6/11", recs)
        self.assertNotIn("DFS", recs)

        # 当 CCA 非 Wi-Fi 干扰升至 28%，即便存在强 Wi-Fi 邻居 (n_strong > 0) 也必须命中 NON_WIFI_L1！
        run["snaps"][1]["radios"]["0"]["kv"]["CCA percentage of interference"] = "28"
        o2 = _analyze_obj(run)
        self.assertIn("非 Wi-Fi L1", o2["diagnosis"]["headline"])

    def test_p0_3_no_victim_marks_access_and_policy_unknown_and_converges_conf(self):
        """P0-3 & P1-2 & P1-3: 未指定终端时 ACCESS/POLICY_UPSTREAM 必须为 UNKNOWN，ISSUE 置信度降为 MEDIUM！"""
        run = _make_base_run(band="2.4GHz", chan="11", cb=54, noise_floor=-94)
        run["meta"]["victim_mac"] = None
        run["meta"]["client_evidence_start"] = {}
        run["meta"]["client_evidence_end"] = {}
        run["meta"]["role_rights"] = {"available": False}
        run["meta"]["monitor_ap_list"] = {"iso": "2026-12-11 12:00:00", "rows": [
            {"bssid": "aa:00:00:00:00:01", "essid": "Neighbor1", "band": "2.4GHz", "chan": 11,
             "chan_raw": "11", "curr_rssi": 55, "rssi_age_s": 5, "self": False},
        ]}
        o = _analyze_obj(run)
        diag = o["diagnosis"]
        self.assertEqual(diag["layers"]["access_auth"]["status"], "UNKNOWN")
        self.assertEqual(diag["layers"]["cluster_policy"]["status"], "UNKNOWN")
        self.assertEqual(diag["layers"]["client_rf"]["status"], "UNKNOWN")
        self.assertEqual(diag["layers"]["upstream_net"]["status"], "UNKNOWN")
        self.assertEqual(diag["primary_layer"], "AIRTIME")
        self.assertEqual(diag["confidence"], "MEDIUM")
        self.assertIn("2.4GHz", diag["headline"])

    def test_p0_4_system_status_structured_tables_eth_poe_mtu(self):
        """P0-4: 解析 system-status 结构化表（Ethernet Speed/Duplex、Power Status、MTU Discovery、CPU）。"""
        class FakeClient(object):
            host = "192.0.2.10"
            def run(self, cmd):
                if "gre-tun-stats" in cmd:
                    return aruba_ro.Result(cmd, b"{}", {"AP GRE Tunnel": []}, 1.0)
                obj = {
                    "Ethernet Duplex/Speed Settings": [{"Iface": "bond0", "Speed (Mbps)": "100", "Duplex": "Full"}],
                    "Power Status": [
                        {"Item": "Power Supply", "Value": ": POE-AF"},
                        {"Item": "LLDP Power", "Value": ": status: POE AF, LLDP power: 0.0W"},
                    ],
                    "MTU Discovery": [
                        {"IP": "192.0.2.10", "1500:tx/rx": "100/100", "1578/1598:tx/rx": "100/0"},
                    ],
                    "CPU and Memory Usage": [{"CPU Util(%)": "12", "Memory Util(%)": "35"}],
                    "Peak CPU Util in the last one hour": [{"CPU Util(%)": "90", "Memory Util(%)": "40"}],
                    "_data": [],
                }
                return aruba_ro.Result(cmd, b"{}", obj, 1.0)

        gs = collect.probe_ap_gre_and_system(FakeClient(), "AP-Test")
        syss = gs["system"]
        self.assertTrue(syss["low_eth_speed"])
        self.assertEqual(syss["eth_speed_mbps"], 100)
        self.assertTrue(syss["poe_restricted"])
        self.assertTrue(syss["gre_mtu_frag_risk"])
        self.assertEqual(syss["cpu_peak_pct"], 90.0)

        run = _make_base_run(gre_start=gs)
        o = _analyze_obj(run)
        self.assertEqual(o["diagnosis"]["layers"]["ap_tunnel"]["status"], "ISSUE")
        f_txt = " ".join(o["diagnosis"]["layers"]["ap_tunnel"]["findings"])
        self.assertIn("PoE", f_txt)
        self.assertIn("1578/1598", f_txt)

    def test_p1_arm_history_blacklist_single_round_utf8_and_formula_safety(self):
        """P1-4, P1-5, P1-6, P1-7, P1-8, P2-1, P2-2, P2-3 全量回归。"""
        # P1-4: ARM 历史过滤开机 Random(0->161E) 与纯功率调整(161E->161E)
        class ArmClient(object):
            host = "192.0.2.10"
            def run(self, cmd):
                if "blacklist" in cmd:
                    raise aruba_ro.EmptyResponse("0 bytes")
                return aruba_ro.Result(cmd, b"{}", {"ARM History": [
                    {"Old Channel": "161E", "New Channel": "161E", "Old Power": "27", "New Power": "21", "Reason": "AM MaxEIRP"},
                    {"Old Channel": "0", "New Channel": "161E", "Old Power": "0", "New Power": "Max", "Reason": "Random"},
                    {"Old Channel": "36E", "New Channel": "149E", "Old Power": "21", "New Power": "21", "Reason": "R"},
                ]}, 1.0)

        arm = collect.probe_ap_arm_history(ArmClient(), "AP-01")
        self.assertEqual(len(arm["channel_events"]), 1)
        self.assertEqual(arm["channel_events"][0]["New Channel"], "149E")
        self.assertEqual(len(arm["power_events"]), 1)

        # P1-8: 黑名单探针失败返回 unknown=True 且 blacklisted=None
        bl = collect.probe_blacklist(ArmClient(), "aa:bb:cc:dd:ee:ff")
        self.assertTrue(bl["unknown"])
        self.assertIsNone(bl["blacklisted"])

        # P1-7: UTF-8 中文/括号与含空格 AP 名安全引号包裹
        self.assertEqual(aruba_ro.validate_cli_arg("3F-会议室-(A)AP01", "AP名称", allow_space=True), "3F-会议室-(A)AP01")
        self.assertEqual(aruba_ro.validate_cli_arg("3F Meeting AP01", "AP名称", allow_space=True), '"3F Meeting AP01"')
        self.assertEqual(
            aruba_ro.validate_readonly_cmd('show ap bss-table ap-name "3F Meeting AP01"'),
            'show ap bss-table ap-name "3F Meeting AP01"',
        )
        self.assertEqual(
            aruba_ro.validate_readonly_cmd("show ap bss-table ap-name 3F-会议室-AP01"),
            "show ap bss-table ap-name 3F-会议室-AP01",
        )

        # P1-5 & P1-6: 单轮导入抛 ValueError 而非 SystemExit，server 捕获并置 failed；默认 max_stations=15
        import server as srv_mod
        with tempfile.TemporaryDirectory() as td:
            srv_mod.DATA_DIR = td
            srv_mod.RUNS_DIR = os.path.join(td, "runs")
            os.makedirs(srv_mod.RUNS_DIR, exist_ok=True)
            t = srv_mod.new_task("", "", [], "u", None, 2, 3, True)
            self.assertEqual(t["max_stations"], 15)
            bad_run = _make_base_run()
            bad_run["snaps"] = bad_run["snaps"][:1]
            srv_mod.run_import_json(t, bad_run, "one_round.json")
            self.assertEqual(t["phase"], "failed")
            self.assertIn("至少 2 轮", t["error"])

        # P2-1: MCS 空索引总计行识别
        mcs = analyze._extract_mcs_profile([
            {"Tx Data Frames MCS 1 :": "10", "Tx Data Frames MCS 9 :": "90", "Tx Data Frames MCS :": "100"},
            {"Tx Data Frames MCS 1 :": "20", "Tx Data Frames MCS 9 :": "180", "Tx Data Frames MCS :": "200"},
        ], "tx")
        self.assertEqual(mcs["total"], 100)
        self.assertEqual(mcs["reported_total"], 100)
        self.assertFalse(mcs["sum_mismatch"])

        # P2-2: Excel 公式注入防护
        self.assertEqual(report._safe_excel_val("=CMD|' /C calc'!A0"), "'=CMD|' /C calc'!A0")
        self.assertEqual(report._safe_excel_val("Normal-SSID"), "Normal-SSID")

        # P2-3: ArubaCommandError 独立于 ArubaAuthError
        self.assertTrue(issubclass(aruba_ro.ArubaCommandError, aruba_ro.ArubaError))
        self.assertFalse(issubclass(aruba_ro.ArubaCommandError, aruba_ro.ArubaAuthError))

    def test_ap503_2x2_ctl_sentinel_92_and_light_idle_dtim_no_false_alarm(self):
        """复现 AP-503 2x2 真机案例：CTL2/CTL3=92 为未装配天线链哨兵，且轻载 0% 丢包 DTIM=1 唤醒延迟不误报 CLIENT_RF ISSUE！"""
        run = _make_base_run(
            band="5GHz", chan="149E", cb=6, noise_floor=-92,
            ack_snr=46, rx_snr=50, tx_rate=1134, rx_rate=1200,
            tx_retries_delta=1, ps_state="Awake",
            ping_probe={
                "available": True, "ac_host": "192.0.2.10", "victim_ip": "192.0.2.50",
                "icmp_blocked": False,
                "ac": {"sent": 34, "recv": 34, "loss_pct": 0.0, "min_ms": 2.1, "avg_ms": 5.65, "p95_ms": 11.89, "jitter_ms": 3.0},
                "client": {"sent": 34, "recv": 34, "loss_pct": 0.0, "min_ms": 6.58, "avg_ms": 54.57, "p95_ms": 106.65, "jitter_ms": 43.54, "max_consec_loss": 0},
                "wifi_delta_min_ms": 4.48, "wifi_delta_avg_ms": 48.92, "wifi_delta_p95_ms": 94.76,
                "samples": [],
            },
        )
        run["snaps"][1]["stations"]["aa:bb:cc:dd:ee:ff"]["kv"].update({
            "Rx Last SNR CTL0": "54", "Rx Last SNR CTL1": "50",
            "Rx Last SNR CTL2": "92", "Rx Last SNR CTL3": "92",
        })
        o = _analyze_obj(run)
        # CTL2/CTL3=92 应被过滤，仅保留 CTL0=54 / CTL1=50（差值 4dB 正常）
        self.assertEqual(o["clients"][0]["ctl_chain_snrs"], {"CTL0": 54, "CTL1": 50})
        self.assertEqual(o["clients"][0]["ctl_chain_imbalance_db"], 4)
        self.assertEqual(o["diagnosis"]["layers"]["client_rf"]["status"], "OK")
        self.assertEqual(o["diagnosis"]["primary_layer"], "CLEAN")
        self.assertIn("DTIM", " ".join(o["diagnosis"]["layers"]["client_rf"]["findings"]))

        # 同时回归 write_html 对 Trail Alerts 与 Deauth 降噪渲染（确保无 NameError 且正常漫游/离网不标红）
        run["meta"]["client_evidence_end"]["commands"]["trail_info"]["tables"]["Alerts"] = [
            {"Reason": "STA has roamed to another AP", "Timestamp": "Dec 11 11:41:41"}
        ]
        run["meta"]["client_evidence_end"]["commands"]["trail_info"]["tables"]["Deauth Reason"] = [
            {"Reason": "STA has left and is disassociated", "Timestamp": "Dec 11 12:26:42"}
        ]
        o2 = _analyze_obj(run)
        with tempfile.TemporaryDirectory() as td:
            hp = os.path.join(td, "r.html")
            report.write_html(o2, hp)
            htxt = open(hp, encoding="utf-8").read()
            self.assertIn("STA has roamed to another AP", htxt)
            self.assertNotIn("<tr class='bad'><td class='mono'>{&quot;Reason&quot;: &quot;STA has roamed to another AP", htxt)
            self.assertNotIn("<tr class='bad'><td class='mono'>Dec 11 12:26:42</td><td>STA has left", htxt)

    def test_active_download_p95_jitter_and_microburst_do_not_mask_upstream_dns_blackhole(self):
        """活跃下载下射频满分、0% 丢包、均值延迟正常(<25ms) 仅偶发 P95=56.5ms 及 R7 73% 微突发，绝不压制上游 DNS 53 零回包黑洞！"""
        dp_rows = [
            {"Source IP": "192.0.2.50", "Destination IP": "192.0.2.26", "Prot": "17", "SPort": "61988", "DPort": "53", "Pkts": "13", "Bytes": "910", "Flags": "FCI"},
            {"Source IP": "192.0.2.26", "Destination IP": "192.0.2.50", "Prot": "17", "SPort": "53", "DPort": "61988", "Pkts": "0", "Bytes": "0", "Flags": "FYI"},
        ]
        dp = collect.classify_datapath_rows(dp_rows, "192.0.2.50")
        dp.update(available=True, host="192.0.2.11", ip="192.0.2.50")
        run = _make_base_run(
            band="5GHz", chan="149E", cb=12, noise_floor=-92,
            ack_snr=46, rx_snr=53, tx_rate=1200, rx_rate=1200,
            tx_retries_delta=0, ap_tx_time_delta=124000,  # ~2.07% AP airtime
            dp_start=dp, dp_end=dp,
            ping_probe={
                "available": True, "ac_host": "192.0.2.10", "victim_ip": "192.0.2.50",
                "icmp_blocked": False,
                "ac": {"sent": 34, "recv": 34, "loss_pct": 0.0, "min_ms": 2.0, "avg_ms": 5.95, "p95_ms": 13.38, "jitter_ms": 2.5},
                "client": {"sent": 34, "recv": 34, "loss_pct": 0.0, "min_ms": 5.49, "avg_ms": 19.72, "p95_ms": 69.88, "jitter_ms": 17.86, "max_consec_loss": 0},
                "wifi_delta_min_ms": 3.49, "wifi_delta_avg_ms": 13.77, "wifi_delta_p95_ms": 56.5,
                "samples": [],
            },
        )
        run["snaps"][1]["stations"]["aa:bb:cc:dd:ee:ff"]["kv"]["Tx Data Bytes"] = "10500000"  # ~13.8 Mbps active flow
        run["snaps"][1]["radios"]["0"]["kv"]["Ch Busy perct @ beacon intvl"] = "10 12 73 53 11"
        o = _analyze_obj(run)
        diag = o["diagnosis"]
        # 已取消上游零回包黑洞判定，射频侧仅 WARN 抖动/微突发
        self.assertEqual(diag["layers"]["upstream_net"]["status"], "OK")
        self.assertEqual(diag["layers"]["client_rf"]["status"], "WARN")
        self.assertEqual(diag["layers"]["airtime_rf"]["status"], "WARN")
        self.assertIn("MICROBURST", " ".join(diag["layers"]["airtime_rf"]["findings"]))

    def test_review_improvements_cci_guard_udp_nosyn_and_recent_band_pingpong(self):
        """评审吸收回归：18.1% Busy + 5% 他BSS不判CCI；UDP Y不误判No-SYN；30分钟内同AP跨频段乒乓漫游被检出且BSSID解码。"""
        # 1) UDP Y 不应算入 nosyn_count
        udp_y = [
            {"Source IP": "192.0.2.50", "Destination IP": "192.0.2.38", "Prot": "17", "SPort": "50000", "DPort": "3722", "Pkts": "0", "Flags": "FY"},
            {"Source IP": "192.0.2.50", "Destination IP": "192.0.2.38", "Prot": "6", "SPort": "50001", "DPort": "443", "Pkts": "2", "Flags": "FY"},
        ]
        cls = collect.classify_datapath_rows(udp_y, "192.0.2.50")
        self.assertEqual(cls["nosyn_count"], 1)
        self.assertEqual(cls["nosyn_samples"][0]["prot"], "6")

        # 2) 18.1% Busy + CCA other_bss=5% 不得误判 COCHANNEL_CCI；30 分钟内同 AP :40<->:50 乒乓应触发 ACCESS WARN
        run = _make_base_run(band="5GHz", chan="149E", cb=18, noise_floor=-92)
        run["snaps"][0]["radios"]["0"]["kv"].update({
            "CCA percentage of our bss": "8", "CCA percentage of other bss": "5", "CCA percentage of interference": "12",
        })
        run["snaps"][1]["radios"]["0"]["kv"].update({
            "CCA percentage of our bss": "8", "CCA percentage of other bss": "5", "CCA percentage of interference": "12",
        })
        run["meta"]["monitor_ap_list"] = {"iso": "2026-12-07 10:00:00", "rows": [
            {"bssid": "cc:d0:83:e7:0e:01", "essid": "leo_home", "band": "5GHz", "chan": 149,
             "chan_raw": "149E", "curr_rssi": 38, "rssi_age_s": 0, "self": False},
        ]}
        run["meta"]["bss_table"] = {
            "f4:e1:fc:6a:95:40": {"band": "2.4GHz", "chan": "11", "essid": "lab"},
            "f4:e1:fc:6a:95:50": {"band": "5GHz", "chan": "149E", "essid": "lab"},
        }
        # 构造采样前 10 分钟内的 4 次同 AP 跨频段乒乓漫游
        base_dt = time.localtime(1765000000.0 - 600)
        ts_a = time.strftime("%b %d %H:%M:%S", base_dt)
        ts_b = time.strftime("%b %d %H:%M:%S", time.localtime(1765000000.0 - 580))
        ts_c = time.strftime("%b %d %H:%M:%S", time.localtime(1765000000.0 - 300))
        ts_d = time.strftime("%b %d %H:%M:%S", time.localtime(1765000000.0 - 260))
        run["meta"]["client_evidence_end"]["commands"]["trail_info"]["tables"]["Mobility Trail"] = [
            {"AP-name": "ap-test-01", "BSSID": "f4:e1:fc:6a:95:50", "ESSID": "lab", "Timestamp": ts_d},
            {"AP-name": "ap-test-01", "BSSID": "f4:e1:fc:6a:95:40", "ESSID": "lab", "Timestamp": ts_c},
            {"AP-name": "ap-test-01", "BSSID": "f4:e1:fc:6a:95:50", "ESSID": "lab", "Timestamp": ts_b},
            {"AP-name": "ap-test-01", "BSSID": "f4:e1:fc:6a:95:40", "ESSID": "lab", "Timestamp": ts_a},
        ]
        o = _analyze_obj(run)
        self.assertEqual(o["diagnosis"]["layers"]["airtime_rf"]["status"], "OK")
        self.assertEqual(o["diagnosis"]["layers"]["access_auth"]["status"], "WARN")
        self.assertIn("乒乓漫游", " ".join(o["diagnosis"]["layers"]["access_auth"]["findings"]))
        self.assertIn("2.4GHz", " ".join(o["diagnosis"]["layers"]["access_auth"]["findings"]))
        # 端到端校验 write_html 渲染漫游 BSSID 频段解码（防 NameError）
        with tempfile.TemporaryDirectory() as td:
            hp = os.path.join(td, "roam.html")
            report.write_html(o, hp)
            with open(hp, encoding="utf-8") as rf:
                htxt = rf.read()
            self.assertIn("f4:e1:fc:6a:95:40 (2.4GHz ch11)", htxt)
            self.assertIn("f4:e1:fc:6a:95:50 (5GHz ch149E)", htxt)

    def test_time_aligned_ping_ps_correlation_microburst_refutation_and_single_dns_warn(self):
        """二次复核回归：分轮时间对齐证实 Power-save 阶跃延迟、反证高微突发轮低 Ping、单快照 1 条 DNS 降为 WARN！"""
        t0 = 1765000000.0
        # 6 轮快照：R0-R2 Power-save(低微突发 5-10%)，R3-R5 Awake(高微突发 45-66%)
        snaps = []
        ps_seq = ["Power-save", "Power-save", "Power-save", "Awake", "Awake", "Awake"]
        mb_seq = ["5 8 10", "5 6 9", "4 5 8", "10 44 45", "12 46 66", "8 40 42"]
        for i in range(6):
            ts = t0 + i * 6.0
            snaps.append({
                "round": i, "ts": ts,
                "radios": {"0": {"kv": {
                    "Channel Busy 1s": "5", "Channel Busy 64s": "6", "Current Noise Floor": "92",
                    "Ch Busy perct @ beacon intvl": mb_seq[i],
                    "CCA percentage of our bss": "6", "CCA percentage of other bss": "4",
                    "CCA percentage of interference": "14" if i == 4 else "2",
                    "Tx Time Data": str(10000 + i * 5000), "Rx Time Data": "10000",
                    "Tx Data Bytes": str(100000 + i * 100000), "Rx Data Bytes": str(50000 + i * 500000),
                    "Channel Changes": "0", "Total Radio Resets": "0",
                }}},
                "client_table": {"rows": [{"mac": "aa:bb:cc:dd:ee:ff", "essid": "lab", "radio": 0,
                                           "bss_chan": "149E", "bss_band": "5GHz", "forwarding_mode": "Tunnel",
                                           "tx_pkts": 100 + i * 20, "rx_pkts": 100 + i * 50,
                                           "tx_retries": 1, "tx_rate": 1200, "rx_rate": 1200,
                                           "ack_snr": 60, "rx_snr": 63, "health_c": 99, "ps_state": ps_seq[i]}]},
                "stations": {"aa:bb:cc:dd:ee:ff": {"kv": {
                    "Tx Data Bytes": str(100000 + i * 100000), "Rx Data Bytes": str(50000 + i * 500000),
                    "Tx Time Data": str(10000 + i * 5000), "Rx Time Data": "10000",
                    "Rx Data Frames": str(100 + i * 50), "Rx Data Frames Retried": "0",
                    "Tx Dropped After Retry": "0",
                    "Tx Data Frames MCS 11": str(100 + i * 20),
                    "Rx Data Frames MCS 11": str(100 + i * 50),
                }}},
            })
        # Ping 样本：PS 轮(0..12s) 延迟 65-110ms；Awake+高微突发轮(18..30s) 延迟 7-10ms！
        ping_samples = [
            {"ts": t0 + 0.5, "ac_ms": 5.0, "client_ms": 74.0},
            {"ts": t0 + 2.5, "ac_ms": 5.0, "client_ms": 110.0},
            {"ts": t0 + 6.5, "ac_ms": 5.0, "client_ms": 88.0},
            {"ts": t0 + 12.5, "ac_ms": 5.0, "client_ms": 68.0},
            {"ts": t0 + 18.5, "ac_ms": 5.0, "client_ms": 8.0},
            {"ts": t0 + 24.5, "ac_ms": 5.0, "client_ms": 7.5},
            {"ts": t0 + 30.0, "ac_ms": 5.0, "client_ms": 9.0},
        ]
        # 单快照 1 条 DNS 未回包（start 无，仅 end 有 -> persisted=0）
        dp_start = {"available": True, "host": "192.0.2.11", "ip": "192.0.2.50",
                    "total_sessions": 67, "deny_count": 0, "deny_samples": [], "nosyn_count": 0, "nosyn_samples": [],
                    "unanswered_count": 0, "dns_unanswered_count": 0, "unanswered_samples": []}
        dp_end = {"available": True, "host": "192.0.2.11", "ip": "192.0.2.50",
                  "total_sessions": 96, "deny_count": 0, "deny_samples": [], "nosyn_count": 0, "nosyn_samples": [],
                  "unanswered_count": 1, "dns_unanswered_count": 1,
                  "unanswered_samples": [{"src": "192.0.2.50", "dst": "172.16.2.26", "prot": "17", "dport": "53", "pkts": 4, "flags": "FCI"}]}
        run = _make_base_run(dp_start=dp_start, dp_end=dp_end, ping_probe={
            "available": True, "ac_host": "192.0.2.10", "victim_ip": "192.0.2.50", "icmp_blocked": False,
            "ac": {"sent": 7, "recv": 7, "loss_pct": 0.0, "min_ms": 4.8, "avg_ms": 5.0, "p95_ms": 5.5, "jitter_ms": 0.3},
            "client": {"sent": 7, "recv": 7, "loss_pct": 0.0, "min_ms": 7.5, "avg_ms": 52.0, "p95_ms": 103.0, "jitter_ms": 38.0, "max_consec_loss": 0},
            "wifi_delta_min_ms": 2.7, "wifi_delta_avg_ms": 47.0, "wifi_delta_p95_ms": 97.5,
            "samples": ping_samples,
        })
        run["snaps"] = snaps
        o = _analyze_obj(run)
        prc = o["ping_round_correlation"]
        self.assertTrue(prc["ps_correlated"])
        self.assertTrue(prc["mb_anti_correlated"])
        # CLIENT_RF 降为 WARN（省电阶跃嫌疑），AIRTIME 反证为 OK，UPSTREAM 取消零回包黑洞噪音后为 OK
        self.assertEqual(o["diagnosis"]["layers"]["client_rf"]["status"], "WARN")
        self.assertEqual(o["diagnosis"]["layers"]["airtime_rf"]["status"], "OK")
        self.assertEqual(o["diagnosis"]["layers"]["upstream_net"]["status"], "OK")
        self.assertIn("时间轴交叉验证", " ".join(o["diagnosis"]["layers"]["client_rf"]["findings"]))
        self.assertIn("反证微突发", " ".join(o["diagnosis"]["layers"]["airtime_rf"]["findings"]))

    def test_realnet_large_cluster_noise_elimination_and_honest_unknown(self):
        """复现 4766 AP 生产大网真实结构（脱敏）：
        1. 106 天 0.023% 历史累计 Cluster/Tunnel 心跳丢包及无关 AP 隧道不误报 POLICY_UPSTREAM；
        2. 10 天前的 YYYY-MM-DD HH:MM:SS ARM 历史不误报"近15分钟"；
        3. radar-logs 仅含 Pruned Intv / 6166-0 计为 0 次雷达；
        4. 受害者 client-stats 0 字节时 CLIENT_RF 诚实降级 UNKNOWN 并提取粗表线索；
        5. 单快照 4 条外网 443 SYN (persisted=0) 仅标 WARN；
        6. 禁用/100%禁Ping 不产生 Nonems 或有线丢包误报。
        """
        t0 = 1765440000.0
        run = _make_base_run()
        for idx, s in enumerate(run["snaps"]):
            s["ts"] = t0 + idx * 6.0
        run["meta"]["started"] = "2026-12-11T16:09:53+08:00"
        run["meta"]["ap_info"] = {"name": "AP-635-Sample", "ip": "192.0.2.236", "type": "635", "group": "dorm"}
        # 1. 106 天历史累计 0.023% 心跳基线 + 其它无关 AP 隧道
        run["meta"]["cluster_health"] = {
            "available": True,
            "members": [{"ip": "192.0.2.10", "role": "Active", "ap_cnt": 1200}],
            "heartbeat_misses": [
                {"peer": "192.0.2.11", "req_sent": 45792000, "current_misses": 10532},  # 0.023%
            ],
            "tunnel_issues": [
                {"dst": "192.0.2.236", "heartbeats": 1500000, "missed": 280, "flags": "T", "down": False},  # 0.018%
                {"dst": "192.0.2.99", "heartbeats": 1000, "missed": 500, "flags": "TO", "down": True},      # 无关 AP
            ],
        }
        # 2. 10 天前的 YYYY-MM-DD HH:MM:SS ARM 历史 + 3. Pruned Intv 假雷达日志
        run["meta"]["ap_arm_history"] = {
            "available": True,
            "raw_head": [
                "2026-12-01 03:12:44  149E  161E  I  12",
                "2026-11-28 02:00:01  161E  149E  N  15",
            ],
            "events": [
                {"ts": "2026-12-01 03:12:44", "old": "149E", "new": "161E", "reason": "I"},
                {"ts": "2026-11-28 02:00:01", "old": "161E", "new": "149E", "reason": "N"},
            ],
        }
        run["meta"]["ap_radar_logs"] = {
            "available": True,
            "events": ["Radar logs:", "Pruned Intv:", "6166-0", "0-0"],
        }
        # 4. 受害者 client-stats 0 字节（空）+ 粗表线索（SNR=24 低于同 AP 邻居中位数 40，单轮 Rx=6Mbps，长眠）
        vmac = run["meta"]["victim_mac"]
        for idx, s in enumerate(run["snaps"]):
            s["stations"] = {}
            s["station_errors"] = {vmac: "empty_response_0_bytes"}
            orig = dict(s["client_table"]["rows"][0])
            s["client_table"] = {"rows": [
                dict(orig, mac=vmac, ack_snr=24, tx_rate=240, rx_rate=(6 if idx == 0 else 240), ps_state="Asleep"),
                dict(orig, mac="11:22:33:44:55:01", ack_snr=42, tx_rate=480, rx_rate=480, ps_state="Awake"),
                dict(orig, mac="11:22:33:44:55:02", ack_snr=40, tx_rate=480, rx_rate=480, ps_state="Awake"),
            ]}
        # 5. 单快照 4 条 Google 443 SYN (persisted=0)
        run["meta"]["client_evidence_start"]["commands"]["datapath_sessions"] = {
            "available": True, "host": "10.10.0.10", "ip": "10.30.50.10",
            "total_sessions": 40, "deny_count": 0, "deny_samples": [], "nosyn_count": 0, "nosyn_samples": [],
            "unanswered_count": 0, "dns_unanswered_count": 0, "unanswered_samples": [],
        }
        run["meta"]["client_evidence_end"]["commands"]["datapath_sessions"] = {
            "available": True, "host": "10.10.0.10", "ip": "10.30.50.10",
            "total_sessions": 44, "deny_count": 0, "deny_samples": [], "nosyn_count": 0, "nosyn_samples": [],
            "unanswered_count": 4, "dns_unanswered_count": 0,
            "unanswered_samples": [
                {"src": "10.30.50.10", "dst": "172.217.160.10", "prot": "6", "dport": "443", "pkts": 3, "flags": "CI"},
                {"src": "10.30.50.10", "dst": "172.217.160.11", "prot": "6", "dport": "443", "pkts": 3, "flags": "CI"},
                {"src": "10.30.50.10", "dst": "172.217.160.12", "prot": "6", "dport": "443", "pkts": 3, "flags": "CI"},
                {"src": "10.30.50.10", "dst": "172.217.160.13", "prot": "6", "dport": "443", "pkts": 3, "flags": "CI"},
            ],
        }
        # 6. 100% 禁 Ping（AC 与终端均为 0 回包，None ms）
        run["meta"]["ping_probe"] = {
            "available": True, "ac_host": "10.10.0.10", "victim_ip": "10.30.50.10", "icmp_blocked": True,
            "ac": {"sent": 20, "recv": 0, "loss_pct": 100.0, "min_ms": None, "avg_ms": None, "p95_ms": None, "jitter_ms": None},
            "client": {"sent": 20, "recv": 0, "loss_pct": 100.0, "min_ms": None, "avg_ms": None, "p95_ms": None, "jitter_ms": None},
            "samples": [],
        }
        o = _analyze_obj(run)
        layers = o["diagnosis"]["layers"]
        # Cluster/Tunnel 历史累计 0.023% 不报警
        self.assertEqual(layers["cluster_policy"]["status"], "OK")
        # 10 天前 ARM 和 Pruned Intv 假雷达不报警
        self.assertEqual(layers["airtime_rf"]["status"], "OK")
        self.assertNotIn("近 15 分钟", " ".join(layers["airtime_rf"]["findings"]))
        self.assertNotIn("雷达", " ".join(layers["airtime_rf"]["findings"]))
        # 0 字节 client-stats 诚实降级 UNKNOWN，且包含粗表线索
        self.assertEqual(layers["client_rf"]["status"], "UNKNOWN")
        rf_txt = " ".join(layers["client_rf"]["findings"] + layers["client_rf"]["missing"])
        self.assertIn("6 Mbps", rf_txt)
        self.assertIn("低 18 dB", rf_txt)
        # 取消上游零回包黑洞噪音后为 OK；且禁 Ping 不报有线丢包
        self.assertEqual(layers["upstream_net"]["status"], "OK")
        self.assertNotIn("Nonems", " ".join(layers["upstream_net"]["findings"]))
        # HTML/Excel 报告不含 Nonems 且不渲染无效 Ping 卡片
        with tempfile.TemporaryDirectory() as td:
            hp = os.path.join(td, "r.html")
            xp = os.path.join(td, "r.xlsx")
            report.write_html(o, hp)
            report.write_excel(o, xp)
            with open(hp, encoding="utf-8") as fh:
                htxt = fh.read()
            self.assertNotIn("Nonems", htxt)
            self.assertNotIn("双路延迟实测", htxt)

    def test_phase1_assoc_mac_guard_identity_profile_and_roaming_chain(self):
        """Phase 1 回归：
        1. ap_association 串台 MAC (非目标终端) 必须被丢弃，能力三态诚实标为 Unknown，绝不标 Unsupported；
        2. MAC 匹配时准确区分 Supported / Unsupported / Unknown + OUI/随机MAC 识别；
        3. trail-info 构建结构化漫游事件链（Source -> Target、频段解码、间隔、绝不伪造中断耗时）。
        """
        t0 = 1765440000.0
        # 场景 A: 串台 MAC 保护 + 随机 MAC 识别
        run_mm = _make_base_run()
        run_mm["meta"]["victim_mac"] = "02:00:00:00:00:59"
        for idx, s in enumerate(run_mm["snaps"]):
            s["ts"] = t0 + idx * 6.0
            s["client_table"]["rows"][0]["mac"] = "02:00:00:00:00:59"
            if "aa:bb:cc:dd:ee:ff" in (s.get("stations") or {}):
                s["stations"]["02:00:00:00:00:59"] = s["stations"].pop("aa:bb:cc:dd:ee:ff")
        run_mm["meta"]["ap_association"] = {
            "available": True, "flags": "WKVw",
            "capabilities": ["WMM", "802.11k", "802.11v(BTM)", "802.11w(PMF)"],
            "operational_phy": {"raw": "5GHz-HE-40-1ss", "nss": 1, "width_mhz": 40},
            "max_capable_phy": {"raw": "5GHz-HE-80-2ss", "nss": 2, "width_mhz": 80},
            "nss_degraded": True,
            "assoc_row": {"mac": "02:00:00:00:00:82", "Flags": "WKVw", "phy": "5GHz-HE-40-1ss", "phy_cap": "5GHz-HE-80-2ss"},
        }
        o_mm = _analyze_obj(run_mm)
        cp_mm = o_mm["client_profile"]
        self.assertTrue(cp_mm["assoc_mac_mismatch"])
        self.assertFalse(cp_mm["assoc_verified"])
        self.assertIn("随机 MAC", cp_mm["vendor"])
        self.assertEqual(cp_mm["dot11k"], "Unknown")
        self.assertEqual(cp_mm["dot11v"], "Unknown")
        self.assertEqual(cp_mm["dot11r"], "Unknown")
        self.assertEqual(cp_mm["dot11w"], "Unknown")
        self.assertFalse(o_mm["capability_audit"]["nss_degraded"])

        # 场景 B: MAC 正确匹配 + 三态能力 + 结构化漫游事件链
        run_ok = _make_base_run()
        vmac = "a4:83:e7:38:37:18"
        run_ok["meta"]["victim_mac"] = vmac
        run_ok["meta"]["started"] = "2026-12-11T16:10:00+08:00"
        for idx, s in enumerate(run_ok["snaps"]):
            s["ts"] = t0 + idx * 6.0
            s["client_table"]["rows"][0]["mac"] = vmac
            if "aa:bb:cc:dd:ee:ff" in (s.get("stations") or {}):
                s["stations"][vmac] = s["stations"].pop("aa:bb:cc:dd:ee:ff")
        run_ok["meta"]["bss_table"] = {
            "00:11:22:33:44:50": {"band": "5GHz", "chan": "149E"},
            "00:11:22:33:44:40": {"band": "2.4GHz", "chan": "6"},
        }
        run_ok["meta"]["ap_association"] = {
            "available": True, "flags": "WKVw",
            "capabilities": ["WMM", "802.11k", "802.11v(BTM)", "802.11w(PMF)"],
            "operational_phy": {"raw": "5GHz-HE-80-2ss", "nss": 2, "width_mhz": 80},
            "max_capable_phy": {"raw": "5GHz-HE-80-2ss", "nss": 2, "width_mhz": 80},
            "nss_degraded": False,
            "assoc_row": {"mac": vmac, "Flags": "WKVw", "phy": "5GHz-HE-80-2ss", "phy_cap": "5GHz-HE-80-2ss"},
        }
        run_ok["meta"]["ap_bss_detail"] = {
            "bss_config": {"available": True, "target_features": ["802.11k", "802.11r(FT)", "802.11w(PMF)"], "target_vap": {}},
        }
        run_ok["meta"]["client_evidence_end"]["commands"]["trail_info"] = {
            "tables": {
                "Mobility Trail": [
                    {"Timestamp": "Dec 11 16:02:00", "AP Name": "AP-635-Sample", "BSSID": "00:11:22:33:44:50"},
                    {"Timestamp": "Dec 11 16:04:00", "AP Name": "AP-635-Sample", "BSSID": "00:11:22:33:44:40"},
                    {"Timestamp": "Dec 11 16:06:00", "AP Name": "AP-635-Sample", "BSSID": "00:11:22:33:44:50"},
                ],
                "Deauth Reason": [],
                "Alerts": [],
            }
        }
        o_ok = _analyze_obj(run_ok)
        cp_ok = o_ok["client_profile"]
        self.assertTrue(cp_ok["assoc_verified"])
        self.assertEqual(cp_ok["vendor"], "Apple")
        self.assertEqual(cp_ok["dot11k"], "Supported")
        self.assertEqual(cp_ok["dot11v"], "Supported")
        self.assertEqual(cp_ok["dot11r"], "Unsupported")
        self.assertEqual(cp_ok["dot11w"], "Supported")

        rc = o_ok["roaming_chain"]
        self.assertTrue(rc["available"])
        self.assertEqual(rc["total_roams"], 2)
        self.assertEqual(rc["events"][0]["source_band"], "5GHz")
        self.assertEqual(rc["events"][0]["target_band"], "2.4GHz")
        self.assertIsNone(rc["events"][0]["roam_duration_ms"])
        self.assertEqual(rc["events"][0]["roam_method"], "完整认证回退 (未协商 11r)")
        self.assertTrue(rc["events"][0]["same_ap_band_switch"])

        with tempfile.TemporaryDirectory() as td:
            hp = os.path.join(td, "p1.html")
            xp = os.path.join(td, "p1.xlsx")
            report.write_html(o_ok, hp)
            report.write_excel(o_ok, xp)
            with open(hp, encoding="utf-8") as fh:
                ht = fh.read()
            self.assertIn("Client Identity Profile", ht)
            self.assertIn("漫游事件链", ht)
            self.assertIn("Supported", ht)
            self.assertIn("Unsupported", ht)

    def test_phase2_client_info_driver_fallback_real_aos813(self):
        """Phase 2 回归（基于真实 AOS 8.13.0.1 show ap debug client-info 输出）：
        1. 精确解析 wl sta_info 驱动输出（MCS/NSS/BW/GI、过滤 0 哨兵逐天线 RSSI/底噪、11k/11v、随机 MAC 穿透 IE OUI 00:17:F2）；
        2. client-stats 为 0 字节时，双快照窗口增量健康 -> 升级为 OK；重传耗尽丢包/高重传 -> 精准捕获 ISSUE！
        """
        raw_start = """
Client Info
-----------
client-mac 02:00:00:00:00:59 at wifi0 aruba000
wl -i aruba000 sta_info 02:00:00:00:00:59
[VER 8] STA 02:00:00:00:00:59:
         chanspec 149/80 (0xe09b)
         idle 25 seconds
         in network 5264 seconds
         state: AUTHENTICATED ASSOCIATED AUTHORIZED
         flags 0x51e13b: BRCM WME PS N_CAP VHT_CAP HE_CAP AMPDU AMSDU
         OMI 0x0271: 80Mhz rx=2ss tx=2ss ER_SU_DISABLE UL_MU_DISABLE
         tx failures: 1
         rx data pkts: 142068
         rx decrypt failures: 0
         per antenna average rssi of rx data frames: -39 -34 0 0
         per antenna noise floor: -92 -92 0 0
         tx total pkts sent: 128021
         tx pkts retries: 1922
         tx pkts retry exhausted: 1
         rx total pkts retried: 2421
smoothed rssi: -34
tx nrate
he mcs 11 Nss 1 Tx Exp 1 bw80 ldpc 2xLTF GI 0.8us auto
rx nrate
he mcs 10 Nss 2 Tx Exp 0 bw80 ldpc 2xLTF GI 1.6us auto
wnm
0x1:  BSS-Transition
VENDOR OUI VALUE[0] 00:17:F2
VENDOR OUI VALUE[1] 00:90:4C
VENDOR OUI VALUE[2] 00:10:18
VENDOR OUI VALUE[3] 00:50:F2
link bandwidth = 80 MHZ
RRM capability = 0x0
"""
        ci_s = collect.parse_client_info_text(raw_start)
        self.assertTrue(ci_s["available"])
        self.assertEqual(ci_s["smoothed_rssi"], -34)
        self.assertEqual(ci_s["per_ant_avg_rssi"], [-39, -34])
        self.assertEqual(ci_s["per_ant_noise_floor"], [-92, -92])
        self.assertEqual(ci_s["tx_nrate"]["mcs"], 11)
        self.assertEqual(ci_s["tx_nrate"]["nss"], 1)
        self.assertEqual(ci_s["rx_nrate"]["mcs"], 10)
        self.assertEqual(ci_s["rx_nrate"]["nss"], 2)
        self.assertTrue(ci_s["wnm_bss_transition"])
        self.assertFalse(ci_s["rrm_supported"])
        self.assertIn("00:17:F2", ci_s["vendor_ouis"])

        # 构造健康窗口增量（client-stats 0 字节，由 client-info 兜底验证 OK）
        ci_e_ok = json.loads(json.dumps(ci_s))
        ci_e_ok["counters"]["tx_total_pkts_sent"] += 400
        ci_e_ok["counters"]["tx_pkts_retries"] += 12
        ci_e_ok["counters"]["rx_data_pkts"] += 300
        ci_e_ok["counters"]["rx_total_pkts_retried"] += 9

        run_ok = _make_base_run()
        vmac = "02:00:00:00:00:59"
        run_ok["meta"]["victim_mac"] = vmac
        run_ok["meta"]["ap_association"] = {"available": False}
        run_ok["meta"]["client_info_start"] = ci_s
        run_ok["meta"]["client_info_end"] = ci_e_ok
        for s in run_ok["snaps"]:
            s["stations"] = {}
            s["client_table"]["rows"][0]["mac"] = vmac
        o_ok = _analyze_obj(run_ok)
        self.assertEqual(o_ok["diagnosis"]["layers"]["client_rf"]["status"], "OK")
        cp = o_ok["client_profile"]
        self.assertIn("Apple", cp["vendor"])
        self.assertIn("随机 MAC 穿透", cp["vendor"])
        self.assertEqual(cp["dot11k"], "Unsupported")
        self.assertEqual(cp["dot11v"], "Supported")
        self.assertEqual(cp["current_nss"], "Tx1/Rx2ss")
        self.assertEqual(cp["current_width"], "80 MHz")

        # 构造劣化窗口增量（高重传 35% + 重传耗尽丢包 +5 -> 驱动层实锤 ISSUE）
        ci_e_bad = json.loads(json.dumps(ci_s))
        ci_e_bad["counters"]["tx_total_pkts_sent"] += 100
        ci_e_bad["counters"]["tx_pkts_retries"] += 35
        ci_e_bad["counters"]["tx_pkts_retry_exhausted"] += 5
        run_bad = json.loads(json.dumps(run_ok))
        run_bad["meta"]["client_info_end"] = ci_e_bad
        o_bad = _analyze_obj(run_bad)
        self.assertEqual(o_bad["diagnosis"]["layers"]["client_rf"]["status"], "ISSUE")
        self.assertEqual(o_bad["diagnosis"]["primary_layer"], "CLIENT_RF")

    def test_server_test_connection_endpoint(self):
        """验证 server.py /api/test-connection（无套接字纯内存调用）：非法 IP 返回 400；正常连接返回逐项 checks 并调用 logout()。"""
        import io
        from unittest import mock
        sys.path.insert(0, os.path.join(ROOT, "app"))
        import server as srv
        srv.TOKEN = "test-tok-410"

        def _invoke(payload_dict):
            raw = json.dumps(payload_dict).encode("utf-8")
            h = srv.Handler.__new__(srv.Handler)
            h.path = "/api/test-connection"
            h.headers = {"X-Token": "test-tok-410", "Content-Length": str(len(raw))}
            h.rfile = io.BytesIO(raw)
            captured = {}
            def _fake_send(code, body, ctype="application/json"):
                captured["code"] = code
                captured["body"] = body
            h._send = _fake_send
            h.do_POST()
            return captured["code"], captured["body"]

        # 1) 非法 IP -> 400
        c1, b1 = _invoke({"hosts": "not-an-ip", "user": "ro", "password": "pw"})
        self.assertEqual(c1, 400)
        self.assertIn("IP 不合法", b1.get("error", ""))

        # 2) Mock ArubaClient 正常连接 -> 200 + 5 项 checks + logout 调用
        fake_cli = mock.MagicMock()
        fake_cli.run.return_value = mock.MagicMock(
            tables={"Cluster Info": [{"Peer IP Address": "10.10.0.11"}, {"Peer IP Address": "10.10.0.12"}]}
        )
        with mock.patch.object(srv.aruba_ro, "ArubaClient", return_value=fake_cli), \
             mock.patch.object(srv.collect_mod, "probe_version",
                               return_value={"ac_model": "Aruba9240", "aos_version": "8.13.0.1"}):
            c2, b2 = _invoke({"hosts": "10.10.0.10", "user": "ro", "password": "pw", "verify_tls": False})
        self.assertEqual(c2, 200)
        self.assertTrue(b2["ok"])
        self.assertEqual(b2["ac_model"], "Aruba9240")
        self.assertEqual(b2["cluster_count"], 3)
        self.assertEqual(len(b2["checks"]), 5)
        fake_cli.logout.assert_called_once()

    def test_ap_eth_unknown_speed_half_duplex_not_false_positive(self):
        """复现 AOS 8.10 eth0=1000/Full (RUNNING) + eth1..4=Unknown/Half (未连接) 绝不误报有线口降速。"""
        class FakeClient(object):
            host = "192.0.2.10"
            def run(self, cmd):
                if "gre-tun-stats" in cmd:
                    return aruba_ro.Result(cmd, b"{}", {"AP GRE Tunnel": []}, 1.0)
                obj = {
                    "Ethernet Duplex/Speed Settings": [
                        {"Iface": "eth0", "Speed (Mbps)": "1000", "Duplex": "Full", "Autoneg": "on"},
                        {"Iface": "eth1", "Speed (Mbps)": "Unknown", "Duplex": "Half", "Autoneg": "on"},
                        {"Iface": "eth2", "Speed (Mbps)": "Unknown", "Duplex": "Half", "Autoneg": "on"},
                        {"Iface": "eth3", "Speed (Mbps)": "Unknown", "Duplex": "Half", "Autoneg": "on"},
                        {"Iface": "eth4", "Speed (Mbps)": "Unknown", "Duplex": "Half", "Autoneg": "on"},
                    ],
                    "ifconfig output for eth0": [
                        {"eth0": "UP BROADCAST RUNNING SLAVE MULTICAST MTU:1500 Metric:1"}
                    ],
                    "ifconfig output for eth1": [
                        {"eth1": "UP BROADCAST PROMISC MULTICAST MTU:1500 Metric:1"}
                    ],
                    "_data": [],
                }
                return aruba_ro.Result(cmd, b"{}", obj, 1.0)

        gs = collect.probe_ap_gre_and_system(FakeClient(), "ap-test-01")
        syss = gs["system"]
        self.assertFalse(syss["low_eth_speed"])
        self.assertEqual(syss["eth_iface"], "eth0")
        self.assertEqual(syss["eth_speed_mbps"], 1000)
        self.assertEqual(syss["eth_duplex"], "Full")
        self.assertEqual(len(syss["eth_ports"]), 5)

        run = _make_base_run(gre_start=gs)
        o = _analyze_obj(run)
        ap_layer = o["diagnosis"]["layers"]["ap_tunnel"]
        self.assertNotEqual(ap_layer["status"], "ISSUE")
        self.assertNotIn("强证据有线口降速", " ".join(ap_layer["findings"]))

    def test_datapath_session_delta_heavy_download_and_reset_guard(self):
        """验证首末 datapath session 五元组增量分析：大下载检出、新增流、以及计数器回退防护。"""
        start_rows = [
            {"Source IP": "198.51.100.10", "Destination IP": "192.0.2.50", "Prot": "6",
             "SPort": "443", "DPort": "50001", "Pkts": "1000", "Bytes": "1000000", "Flags": "F"},
            {"Source IP": "192.0.2.50", "Destination IP": "198.51.100.10", "Prot": "6",
             "SPort": "50001", "DPort": "443", "Pkts": "500", "Bytes": "50000", "Flags": "FC"},
            {"Source IP": "198.51.100.20", "Destination IP": "192.0.2.50", "Prot": "6",
             "SPort": "443", "DPort": "50002", "Pkts": "500", "Bytes": "500000", "Flags": "F"},
        ]
        end_rows = [
            # 下行持续大流量：10秒内增加 20MB (~16Mbps)
            {"Source IP": "198.51.100.10", "Destination IP": "192.0.2.50", "Prot": "6",
             "SPort": "443", "DPort": "50001", "Pkts": "15000", "Bytes": str(1000000 + 20 * 1024 * 1024), "Flags": "F"},
            # 上行 ACK 小流量
            {"Source IP": "192.0.2.50", "Destination IP": "198.51.100.10", "Prot": "6",
             "SPort": "50001", "DPort": "443", "Pkts": "4000", "Bytes": "250000", "Flags": "FC"},
            # 计数器回退（会话重建），应跳过不产生负增量
            {"Source IP": "198.51.100.20", "Destination IP": "192.0.2.50", "Prot": "6",
             "SPort": "443", "DPort": "50002", "Pkts": "10", "Bytes": "1000", "Flags": "F"},
            # 新增下行流
            {"Source IP": "203.0.113.5", "Destination IP": "192.0.2.50", "Prot": "17",
             "SPort": "443", "DPort": "50003", "Pkts": "200", "Bytes": "200000", "Flags": "FI"},
        ]
        dp_s = {"host": "192.0.2.10", "ip": "192.0.2.50", "ts": 1000.0, "available": True}
        dp_s.update(collect.classify_datapath_rows(start_rows, "192.0.2.50"))
        dp_e = {"host": "192.0.2.10", "ip": "192.0.2.50", "ts": 1010.0, "available": True}
        dp_e.update(collect.classify_datapath_rows(end_rows, "192.0.2.50"))

        meta = {
            "client_evidence_start": {"ts": 1000.0, "commands": {"datapath_sessions": dp_s}},
            "client_evidence_end": {"ts": 1010.0, "commands": {"datapath_sessions": dp_e}},
        }
        merged = analyze._merge_datapath_sessions(meta)
        sd = merged["session_delta"]
        self.assertTrue(sd["available"])
        self.assertTrue(sd["heavy_download"])
        self.assertFalse(sd["heavy_upload"])
        self.assertEqual(sd["matched_flows"], 2)
        self.assertEqual(sd["new_flows"], 1)
        self.assertEqual(sd["reset_flows"], 1)
        self.assertGreater(sd["delta_dl_mbps"], 15.0)
        self.assertEqual(sd["top_delta_flows"][0]["src"], "198.51.100.10")
        self.assertEqual(sd["top_delta_flows"][0]["dir"], "dl")

    def test_raw_show_recorder_persists_complete_outputs_and_index(self):
        """验证 RawShowRecorder 自动保存每次 show 原始 JSON 及 index.jsonl。"""
        from unittest import mock
        with tempfile.TemporaryDirectory() as td:
            rec = aruba_ro.RawShowRecorder(td)
            cli = aruba_ro.ArubaClient("192.0.2.10", "admin", "pw", port=4343, raw_recorder=rec)
            cli.token = "tok"
            sample_obj = {"Active AP Table": [{"Name": "ap1"}], "_data": ["line1"]}
            raw_b = json.dumps(sample_obj).encode("utf-8")
            with mock.patch.object(cli, "_exec_with_csrf_policy",
                                   return_value=aruba_ro.Result("show ap active", raw_b, sample_obj, 12.3)):
                cli.run("show ap active")
            with mock.patch.object(cli, "_exec_with_csrf_policy",
                                   side_effect=aruba_ro.EmptyResponse("0 bytes")):
                with self.assertRaises(aruba_ro.EmptyResponse):
                    cli.run("show ap radar-logs")
            with self.assertRaises(aruba_ro.ArubaError):
                cli.run("conf t")

            idx_lines = [json.loads(ln) for ln in open(os.path.join(td, "index.jsonl"), encoding="utf-8")]
            self.assertEqual(len(idx_lines), 3)
            self.assertEqual([x["status"] for x in idx_lines], ["ok", "empty", "blocked"])
            saved_p = os.path.join(td, idx_lines[0]["file"])
            self.assertTrue(os.path.exists(saved_p))
            body = open(saved_p, encoding="utf-8").read()
            self.assertIn("# cmd: show ap active", body)
            self.assertIn("# host: 192.0.2.10", body)
            self.assertIn('"Active AP Table"', body)

    def test_global_datapath_top_clients_incremental(self):
        """验证全局 show datapath session 多轮增量聚合与高流量客户端识别。"""
        base_ts = 2000.0
        # 5 次快照，每次间隔 5s，模拟 client_a 大流量下载，client_b 小流量上传
        samples = []
        for i in range(5):
            samples.append({
                "available": True,
                "ts": base_ts + i * 5.0,
                "total_sessions": 3,
                "flows": [
                    ["198.51.100.1", "192.0.2.60", "6", "443", "51000", 100 + i * 1000, 100000 + i * 8 * 1024 * 1024, "F", "tunnel 31"],
                    ["192.0.2.50", "203.0.113.9", "6", "52000", "443", 50 + i * 100, 50000 + i * 200000, "FC", "tunnel 31"],
                ],
            })
        meta = {
            "ap": "ap-test",
            "victim_mac": "aa:bb:cc:dd:ee:01",
            "client_context": {"ip": "192.0.2.50"},
            "global_user_map": {
                "192.0.2.60": {"mac": "aa:bb:cc:11:22:33", "hostname": "heavy-pc", "ap_name": "ap-test", "essid": "Corp"},
                "192.0.2.50": {"mac": "aa:bb:cc:dd:ee:01", "hostname": "target-mac", "ap_name": "ap-test", "essid": "Corp"},
            },
            "global_datapath_samples": samples,
        }
        gd = analyze._analyze_global_datapath(meta)
        self.assertTrue(gd["available"])
        self.assertEqual(gd["snapshots"], 5)
        self.assertEqual(gd["intervals"], 4)
        self.assertEqual(gd["window_s"], 20.0)
        self.assertEqual(gd["top_clients"][0]["ip"], "192.0.2.60")
        self.assertTrue(gd["top_clients"][0]["high_traffic"])
        self.assertTrue(gd["top_clients"][0]["same_ap"])
        self.assertGreater(gd["top_clients"][0]["avg_dl_mbps"], 12.0)
        self.assertEqual(gd["top_clients"][1]["ip"], "192.0.2.50")
        self.assertTrue(gd["top_clients"][1]["is_target"])

    def test_v412_no_confirmed_root_cause_cci_diff_primary_and_roam_mirror_dedup(self):
        """v4.1.2 回归：NO_CONFIRMED_ROOT_CAUSE 状态、149E/153E 80MHz 同信道块 CCI、以及漫游镜像去重。"""
        # 1) 状态徽标不把短窗 OK 标为绝对“已排除”
        self.assertEqual(analyze._status_badge("OK"), "未见异常")
        # 2) 149E/80MHz 与 153E/80MHz 占用同一 [149,153,157,161] 信道块 -> CCI 而非 ACI
        meta_obss = {
            "ap_info": {"radios": [{"radio": 0, "band": "5GHz", "chan": 149, "chan_raw": "149E", "chan_offset": "E", "width": "80MHz"}]},
            "monitor_ap_list": {"rows": [
                {"bssid": "aa:bb:cc:dd:ee:10", "band": "5GHz", "chan": 153, "chan_raw": "153E", "chan_offset": "E", "width": "80MHz", "essid": "nbr", "ap_type": "interfering", "curr_rssi": 72, "self": False},
            ]},
        }
        cr = analyze._cochannel_band(meta_obss, {"0": {"band": "5GHz", "chan": "149E", "width": "80MHz"}}, band="5GHz")
        self.assertEqual(len(cr["radios"]["0"]["neighbors"]), 1)
        nb = cr["radios"]["0"]["neighbors"][0]
        self.assertEqual(nb["overlap_kind"], "cochannel_diff_primary")
        self.assertFalse(nb["pri_sec_collision"])
        # 3) 漫游同秒正反向镜像记录合并为 1 条
        ce = {
            "start": {
                "trail": {
                    "mobility": [
                        {"ts": "Dec 24 18:18:26", "epoch": 100.0, "ap": "ap-a", "bssid": "aa:aa:aa:aa:aa:01", "band": "5GHz", "chan": "149"},
                        {"ts": "Dec 24 18:18:26", "epoch": 100.0, "ap": "ap-b", "bssid": "bb:bb:bb:bb:bb:02", "band": "5GHz", "chan": "149"},
                        {"ts": "Dec 24 18:18:26", "epoch": 100.0, "ap": "ap-a", "bssid": "aa:aa:aa:aa:aa:01", "band": "5GHz", "chan": "149"},
                    ]
                }
            }
        }
        rc = analyze._build_roaming_chain({}, ce, 0.0, 200.0)
        self.assertEqual(rc["total_roams"], 1)


class RealDatasetsReplayTests(unittest.TestCase):
    def test_replay_all_real_raw_datasets(self):
        candidates = sorted(
            glob.glob(os.path.join(ROOT, "raw", "collect_*.json"))
            + glob.glob(os.path.join(ROOT, "raw", "*", "collect_run.json"))
        )
        if len(candidates) < 2:
            self.skipTest("raw/ 无本地回放数据集, 跳过硬证据回放用例 (仓库未含真实采集数据)")
        replayed = 0
        with tempfile.TemporaryDirectory() as td:
            for p in candidates:
                with open(p, encoding="utf-8") as f:
                    raw = json.load(f)
                if len(raw.get("snaps") or []) < 2:
                    continue
                o = analyze.analyze(p, verbose=False)
                self.assertIn("diagnosis", o)
                self.assertIn("env_info", o)
                if "20261206-221509-dc5b64" in p:
                    self.assertEqual(o["diagnosis"]["primary_layer"], "CLEAN")
                    self.assertEqual(o["diagnosis"]["layers"]["access_auth"]["status"], "OK")
                    self.assertEqual(o["diagnosis"]["layers"]["client_rf"]["status"], "OK")
                    html_p = os.path.join(td, "report.html")
                    xlsx_p = os.path.join(td, "report.xlsx")
                    report.write_html(o, html_p)
                    report.write_excel(o, xlsx_p)
                    self.assertGreater(os.path.getsize(html_p), 5000)
                    self.assertGreater(os.path.getsize(xlsx_p), 5000)
                replayed += 1
        self.assertGreaterEqual(replayed, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
