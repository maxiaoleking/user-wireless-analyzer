#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""v3.1.0 全栈回归测试套件（安全边界 / 射频物理 / 三级证据 / 双路延迟 / 真实采集回放）。"""
import glob
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
for _pd in (
    os.path.join(ROOT, "app", "build", "空口归因.app", "Contents", "Resources", "pydeps"),
    os.path.join(ROOT, "app", "pydeps"),
):
    if os.path.isdir(_pd):
        sys.path.insert(0, _pd)
        break

import aruba_ro  # noqa: E402
import analyze  # noqa: E402
import collect  # noqa: E402
import report  # noqa: E402


def _make_base_run(eirp=22.0, band="5GHz", mcs_source="window_delta",
                   mcs_low_frames=0, mcs_high_frames=100,
                   rx_retry=0, ack_snr=35, cb=5,
                   dp_start=None, dp_end=None, ping_probe=None,
                   l2_only=False, gre_start=None, gre_end=None,
                   cluster_health=None, role_rights=None, events=None):
    t0 = 1765000000.0
    st0 = {
        "Tx Data Bytes": "100000", "Rx Data Bytes": "50000",
        "Tx Time Data": "10000", "Rx Time Data": "5000",
        "Rx Data Frames": "100", "Rx Data Frames Retried": "0",
        "Tx Data Frames MCS 1": "100" if mcs_source == "cumulative" else "0",
        "Tx Data Frames MCS 9": "100",
    }
    st1 = {
        "Tx Data Bytes": "200000", "Rx Data Bytes": "90000",
        "Tx Time Data": "20000", "Rx Time Data": "10000",
        "Rx Data Frames": "200", "Rx Data Frames Retried": str(rx_retry),
        "Tx Data Frames MCS 1": "100" if mcs_source == "cumulative" else str(mcs_low_frames),
        "Tx Data Frames MCS 9": "100" if mcs_source == "cumulative" else str(100 + mcs_high_frames),
    }
    meta = {
        "host": "192.0.2.10", "port": 4343, "ap": "ap-test-01",
        "ap_info": {"name": "ap-test-01", "type": "505", "group": "lab",
                    "radios": [{"radio": 0, "parsed": True, "band": band, "chan": "40E",
                                "eirp": eirp, "max_eirp": 27.0, "clients": 1}]},
        "radios": [0], "rounds": 2, "interval": 6.0, "started": "2026-12-07 10:00:00",
        "victim_mac": "aa:bb:cc:dd:ee:ff",
        "l2_only_dhcp_fault": l2_only,
        "ac_version": {"available": True, "ac_model": "Aruba7008", "aos_version": "8.10.0.16"},
        "aaa_servers": {"available": False, "applicable": False, "out_of_service": []},
        "cluster_health": cluster_health or {"available": True, "l3_only_nodes": [], "failed_vlans": []},
        "role_rights": role_rights or {"available": True, "role": "authenticated", "has_bw_contract": False, "n_rules": 5},
        "ap_gre_system": gre_start or {"gre": {"available": True, "nonzero_drops": {}},
                                       "system": {"available": True, "low_eth_speed": False, "mem_used_pct": 40.0, "load_1m": 0.3}},
        "ap_gre_system_end": gre_end,
        "ap_radar_logs": {"available": True, "count": 0, "rows": [], "lines": []},
        "client_evidence_start": {"commands": {
            "user_mac": {"host": "192.0.2.10", "rows": [{"IP": "192.0.2.50", "Role": "authenticated",
                                                             "Profile": "open_prof", "Essid/Bssid/Phy": "lab/00:11:22:33:44:55/5GHz-HE"}]},
            "datapath_sessions": dp_start or {"available": True, "host": "192.0.2.10", "ip": "192.0.2.50",
                                              "total_sessions": 10, "deny_count": 0, "deny_samples": [],
                                              "nosyn_count": 0, "nosyn_samples": []},
            "trail_info": {"tables": {"Deauth Reason": [], "Mobility Trail": [], "Alerts": [], "Client Trail Info": []}},
            "auth_tracebuf": {"rows": [{"msg": "open system"}]},
            "mgmt_frames": {"rows": []},
        }},
        "client_evidence_end": {"commands": {
            "user_mac": {"host": "192.0.2.10", "rows": [{"IP": "192.0.2.50", "Role": "authenticated",
                                                             "Profile": "open_prof", "Essid/Bssid/Phy": "lab/00:11:22:33:44:55/5GHz-HE"}]},
            "datapath_sessions": dp_end or {"available": True, "host": "192.0.2.10", "ip": "192.0.2.50",
                                            "total_sessions": 12, "deny_count": 0, "deny_samples": [],
                                            "nosyn_count": 0, "nosyn_samples": []},
            "trail_info": {"tables": {"Deauth Reason": [], "Mobility Trail": [], "Alerts": [], "Client Trail Info": []}},
            "auth_tracebuf": {"rows": [{"msg": "open system"}]},
            "mgmt_frames": {"rows": []},
        }},
    }
    if ping_probe is not None:
        meta["ping_probe"] = ping_probe
    if events is not None:
        meta["events"] = events
    snaps = [
        {
            "round": 0, "ts": t0, "iso": "2026-12-07 10:00:00",
            "radios": {"0": {"kv": {"Channel Busy 1s": str(cb), "Channel Busy 64s": str(cb),
                                    "Ch Busy perct @ beacon intvl": "3 4 5 6",
                                    "Tx Time Data": "10000", "Rx Time Data": "5000",
                                    "Tx Data Bytes": "100000", "Rx Data Bytes": "50000",
                                    "Channel Changes": "0", "Total Radio Resets": "0"}}},
            "client_table": {"rows": [{"mac": "aa:bb:cc:dd:ee:ff", "essid": "lab", "radio": 0,
                                       "bss_chan": "40E", "bss_band": band, "tx_pkts": 100, "rx_pkts": 100,
                                       "tx_retries": 1, "tx_rate": 866, "rx_rate": 866,
                                       "ack_snr": ack_snr, "health_c": 95, "ps_state": "Awake"}]},
            "stations": {"aa:bb:cc:dd:ee:ff": {"kv": st0}},
        },
        {
            "round": 1, "ts": t0 + 6.0, "iso": "2026-12-07 10:00:06",
            "radios": {"0": {"kv": {"Channel Busy 1s": str(cb), "Channel Busy 64s": str(cb),
                                    "Ch Busy perct @ beacon intvl": "4 5 6 8",
                                    "Tx Time Data": "20000", "Rx Time Data": "10000",
                                    "Tx Data Bytes": "200000", "Rx Data Bytes": "90000",
                                    "Channel Changes": "0", "Total Radio Resets": "0"}}},
            "client_table": {"rows": [{"mac": "aa:bb:cc:dd:ee:ff", "essid": "lab", "radio": 0,
                                       "bss_chan": "40E", "bss_band": band, "tx_pkts": 200, "rx_pkts": 200,
                                       "tx_retries": 2, "tx_rate": 866, "rx_rate": 866,
                                       "ack_snr": ack_snr, "health_c": 95, "ps_state": "Awake"}]},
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
        o = _analyze_obj(_make_base_run(eirp=23.5, band="2.4GHz"))
        diag = o["diagnosis"]
        self.assertEqual(diag["primary_layer"], "CLEAN")
        self.assertEqual(diag["layers"]["client_rf"]["status"], "OK")
        self.assertIsNone(o["per_radio"]["0"]["external_busy_pct"])
        self.assertIsNotNone(o["radio"]["0"]["channel_busy_1s_p95"])

    def test_cumulative_mcs_never_triggers_alert(self):
        o = _analyze_obj(_make_base_run(mcs_source="cumulative"))
        self.assertEqual(o["diagnosis"]["layers"]["client_rf"]["status"], "OK")
        # window_delta with >=50 frames and >=35% low MCS SHOULD trigger ISSUE
        o2 = _analyze_obj(_make_base_run(mcs_source="window_delta", mcs_low_frames=60, mcs_high_frames=40))
        self.assertEqual(o2["diagnosis"]["layers"]["client_rf"]["status"], "ISSUE")

    def test_l2_only_downgraded_to_warn(self):
        o = _analyze_obj(_make_base_run(l2_only=True))
        self.assertEqual(o["diagnosis"]["layers"]["access_auth"]["status"], "WARN")
        self.assertEqual(o["diagnosis"]["layers"]["access_auth"]["badge"], "疑似异常")
        self.assertEqual(o["diagnosis"]["primary_layer"], "ACCESS")

    def test_datapath_single_vs_persisted_and_warn_layer_mapping(self):
        sample_y = [{"src": "192.0.2.50", "dst": "203.0.113.9", "prot": "6", "dport": "443", "flags": "FYC"}]
        # Single snapshot Y=1 -> WARN & primary_layer == UPSTREAM (NOT CLIENT_RF!)
        o1 = _analyze_obj(_make_base_run(
            dp_start={"available": True, "host": "192.0.2.10", "ip": "192.0.2.50",
                      "total_sessions": 10, "deny_count": 0, "deny_samples": [],
                      "nosyn_count": 1, "nosyn_samples": sample_y},
            dp_end={"available": True, "host": "192.0.2.10", "ip": "192.0.2.50",
                    "total_sessions": 10, "deny_count": 0, "deny_samples": [],
                    "nosyn_count": 0, "nosyn_samples": []},
        ))
        self.assertEqual(o1["diagnosis"]["layers"]["upstream_net"]["status"], "WARN")
        self.assertEqual(o1["diagnosis"]["primary_layer"], "UPSTREAM")

        # Persisted Y in both start & end -> ISSUE
        o2 = _analyze_obj(_make_base_run(
            dp_start={"available": True, "host": "192.0.2.10", "ip": "192.0.2.50",
                      "total_sessions": 10, "deny_count": 0, "deny_samples": [],
                      "nosyn_count": 1, "nosyn_samples": sample_y},
            dp_end={"available": True, "host": "192.0.2.10", "ip": "192.0.2.50",
                    "total_sessions": 10, "deny_count": 0, "deny_samples": [],
                    "nosyn_count": 1, "nosyn_samples": sample_y},
        ))
        self.assertEqual(o2["datapath_summary"]["persisted_nosyn"], 1)
        self.assertEqual(o2["diagnosis"]["layers"]["upstream_net"]["status"], "ISSUE")
        self.assertEqual(o2["diagnosis"]["primary_layer"], "UPSTREAM")

    def test_ping_probe_issue_and_lag_alignment(self):
        t0 = 1765000000.0
        pp = {
            "available": True, "ac_host": "192.0.2.10", "victim_ip": "192.0.2.50",
            "icmp_blocked": False,
            "ac": {"sent": 5, "recv": 5, "loss_pct": 0.0, "avg_ms": 1.2, "p95_ms": 1.8, "jitter_ms": 0.3},
            "client": {"sent": 5, "recv": 5, "loss_pct": 0.0, "avg_ms": 38.0, "p95_ms": 82.0, "jitter_ms": 22.0},
            "wifi_delta_avg_ms": 36.8, "wifi_delta_p95_ms": 80.2,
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

    def test_gre_window_delta_no_historical_false_alarm(self):
        gre_s = {"gre": {"available": True, "nonzero_drops": {"In IP Frags_ap": "5"}},
                 "system": {"available": True, "low_eth_speed": False}}
        gre_e_same = {"gre": {"available": True, "nonzero_drops": {"In IP Frags_ap": "5"}},
                      "system": {"available": True, "low_eth_speed": False}}
        gre_e_inc = {"gre": {"available": True, "nonzero_drops": {"In IP Frags_ap": "9"}},
                     "system": {"available": True, "low_eth_speed": False}}
        o_same = _analyze_obj(_make_base_run(gre_start=gre_s, gre_end=gre_e_same))
        self.assertEqual(o_same["diagnosis"]["layers"]["ap_tunnel"]["status"], "OK")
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
        # 3 dims UNKNOWN (ap_tunnel, cluster_policy, upstream_net) -> CLEAN MEDIUM, not HIGH!
        self.assertEqual(o["diagnosis"]["primary_layer"], "CLEAN")
        self.assertEqual(o["diagnosis"]["confidence"], "MEDIUM")

    def test_leap_year_trail_ts(self):
        ref = 1709337600.0  # 2024-03-02 UTC
        ts = analyze._trail_ts("Feb 29 12:00:00", 2024, ref)
        self.assertIsNotNone(ts)


class RealDatasetsReplayTests(unittest.TestCase):
    def test_replay_all_real_raw_datasets(self):
        candidates = sorted(
            glob.glob(os.path.join(ROOT, "raw", "collect_*.json"))
            + glob.glob(os.path.join(ROOT, "raw", "*", "collect_run.json"))
        )
        if len(candidates) < 2:
            # 公开仓库不含真实采集数据(raw/ 已 gitignore), 无数据集时跳过而非失败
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
                    # Open SSID lab-7005us: must NOT report RADIUS error or EIRP false alarm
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
