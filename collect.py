#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""AP 空口占用与全栈 6 维只读取证采集器（v3.0.0，对齐 Aruba AOS8 官方排障体系）。

新增官方 AOS8 / Laketec AC 侧纯只读探测（均 Opportunistic，单条不支持绝不阻塞）:
  * show datapath session table <IP>   -> 提取 D(ACL丢弃) / Y(No-SYN上游无响应) 铁证
  * show user-table mac <MAC> log      -> 单终端认证 / 4-Way Handshake 流水
  * show aaa server-group summary      -> RADIUS / ClearPass 不可达 (Out-of-Service) 检测
  * show lc-cluster group-membership & vlan-probe status -> Cluster L2 连通性与缺失 VLAN 检测
  * show ap debug client-kickout-logs / radar-logs / gre-tun-stats / system-status
  * show ap remote debug association-failure
  * 全程只读 show 命令, 零配置下发, 不执行 write memory
"""
import argparse
import json
import os
import re
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from aruba_ro import (ArubaClient, ArubaError, EmptyResponse,  # noqa: E402
                      validate_cli_arg)
from locate import norm_mac  # noqa: E402

CLIENT_TABLE_REQUIRED = ["MAC", "Tx_Pkts", "Rx_Pkts", "Tx_Rate", "Rx_Rate"]
CLIENT_TABLE_OPTIONAL = ["Tx_Bytes", "Rx_Bytes", "Tx_Retries",
                         "Last_ACK_SNR", "Last_Rx_SNR", "Client health (C/R)",
                         "Idle time", "ESSID", "BSSID", "PS_State"]
RADIO_STATS_REQUIRED = ["Tx Frames Transmitted", "Rx Frames Received",
                        "Channel Busy 1s"]
STATION_STATS_REQUIRED = ["Tx Data Bytes", "Rx Data Bytes"]
MONITOR_TABLE_REQUIRED = ["bssid", "band/chan/ch-width/ht-type", "ap-type"]

_MONTHS = {m: i + 1 for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}
IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def log(msg):
    print("[%s] %s" % (time.strftime("%H:%M:%S"), msg), flush=True)


def require_cols(rows, cols, ctx):
    if not rows:
        raise ArubaError("%s: 0 行, 无法校验列契约" % ctx)
    have = set(rows[0].keys())
    missing = [c for c in cols if c not in have]
    if missing:
        raise ArubaError("%s: 缺必需列 %s (实际列: %s)" % (
            ctx, missing, sorted(have)))
    return True


def _ghost_filter(rows):
    return [x for x in (rows or [])
            if isinstance(x, dict) and any(v not in (None, "") for v in x.values())]


def _all_rows(res):
    out = []
    for _t in res.tables.values():
        out.extend(_ghost_filter(_t))
    return out


# ---------------------------------------------------------------------------
# Opportunistic AC 只读辅助探测（v3.0.0 全栈补齐，绝不阻塞主流程）
# ---------------------------------------------------------------------------
def _parse_aruba_clock(text):
    if not text:
        return None
    m = re.search(
        r"\b(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2})\s+"
        r"(\d{2}):(\d{2}):(\d{2})(?:\s+[A-Za-z0-9_+-]+)?\s+(\d{4})\b", text)
    if m:
        mon, day, hh, mm, ss, yyyy = m.groups()
        try:
            return time.mktime((int(yyyy), _MONTHS[mon], int(day),
                                int(hh), int(mm), int(ss), 0, 0, -1))
        except (ValueError, OverflowError):
            return None
    m2 = re.search(r"\b(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})\b", text)
    if m2:
        yyyy, mo, day, hh, mm, ss = (int(x) for x in m2.groups())
        try:
            return time.mktime((yyyy, mo, day, hh, mm, ss, 0, 0, -1))
        except (ValueError, OverflowError):
            return None
    return None


def probe_clock(client):
    local_ts = time.time()
    try:
        r = client.run("show clock")
    except ArubaError as e:
        return {"host": client.host, "error": str(e)[:200], "clock_offset_s": 0.0}
    texts = [str(x) for x in (r.legend or []) if x]
    for rows in r.tables.values():
        for row in rows:
            if isinstance(row, dict):
                texts.extend(str(v) for v in row.values() if v)
    raw_text = " ".join(texts).strip()
    ac_epoch = _parse_aruba_clock(raw_text)
    offset = round(ac_epoch - local_ts, 1) if ac_epoch is not None else 0.0
    return {"host": client.host, "raw": raw_text[:200],
            "ac_epoch": ac_epoch, "local_epoch": local_ts,
            "clock_offset_s": offset, "parsed": ac_epoch is not None}


def probe_version(client):
    """采集 AC 型号与 ArubaOS 版本 (用于兼容性核对与报告溯源)。"""
    try:
        r = client.run("show version")
    except ArubaError as e:
        return {"host": client.host, "available": False, "error": str(e)[:160]}
    lines = [str(x).strip() for x in (r.legend or []) if str(x).strip()]
    for rows in r.tables.values():
        for row in rows or []:
            if isinstance(row, dict):
                lines.append(" ".join(str(v) for v in row.values() if v))
    txt = "\n".join(lines)
    model, aos_ver = None, None
    mm = re.search(r"MODEL:\s*([^\s,)]+)", txt, re.I)
    if mm:
        model = mm.group(1).strip()
    vm = re.search(r"Version\s+([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+[^\s,)]*)", txt, re.I)
    if vm:
        aos_ver = vm.group(1).strip()
    return {"host": client.host, "available": True,
            "ac_model": model, "aos_version": aos_ver,
            "raw_head": lines[:5]}


def _ping_once(target_ip, timeout_ms=1000):
    """单次跨平台 ICMP Ping, 返回 RTT(ms) 或 None(超时/失败)。"""
    if not target_ip or not IPV4_RE.match(str(target_ip)):
        return None
    if os.name == "nt":
        cmd = ["ping", "-n", "1", "-w", str(int(timeout_ms)), str(target_ip)]
        kw = {"creationflags": 0x08000000}
    elif sys.platform == "darwin":
        cmd = ["ping", "-c", "1", "-W", str(int(timeout_ms)), str(target_ip)]
        kw = {}
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, int(timeout_ms // 1000))), str(target_ip)]
        kw = {}
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=(timeout_ms / 1000.0) + 1.5, **kw)
    except Exception:
        return None
    if p.returncode != 0:
        return None
    out = p.stdout.decode("utf-8", "replace")
    m = re.search(r"(?:time|时间)[=<]\s*([\d.]+)\s*ms", out, re.I)
    if m:
        try:
            return round(float(m.group(1)), 2)
        except ValueError:
            return None
    if re.search(r"(?:time|时间)<1\s*ms", out, re.I):
        return 0.5
    return None


def _ping_stats(vals):
    sent = len(vals)
    ok = [v for v in vals if v is not None]
    recv = len(ok)
    loss_pct = round((sent - recv) / sent * 100.0, 1) if sent else None
    if not ok:
        return {"sent": sent, "recv": 0, "loss_pct": loss_pct,
                "avg_ms": None, "p95_ms": None, "max_ms": None, "jitter_ms": None}
    s = sorted(ok)
    p95 = s[min(len(s) - 1, max(0, int(round((len(s) - 1) * 0.95))))]
    diffs = [abs(ok[i] - ok[i - 1]) for i in range(1, len(ok))]
    jitter = round(sum(diffs) / len(diffs), 2) if diffs else 0.0
    return {"sent": sent, "recv": recv, "loss_pct": loss_pct,
            "avg_ms": round(sum(ok) / len(ok), 2), "p95_ms": round(p95, 2),
            "max_ms": round(max(ok), 2), "jitter_ms": jitter}


class PingMonitor(object):
    """采样窗口内后台双路 Ping 探针: AC(有线基线) vs 终端 IP(无线端到端延迟/抖动/丢包)。"""
    def __init__(self, ac_host, victim_ip=None, interval=2.0):
        self.ac_host = ac_host if (ac_host and IPV4_RE.match(str(ac_host))) else None
        self.victim_ip = victim_ip if (victim_ip and IPV4_RE.match(str(victim_ip))) else None
        self.interval = max(1.0, float(interval))
        self._stop = threading.Event()
        self._thread = None
        self.samples = []

    def start(self):
        if not self.ac_host and not self.victim_ip:
            return
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self):
        while not self._stop.is_set():
            t0 = time.time()
            ac_ms = _ping_once(self.ac_host) if self.ac_host else None
            cli_ms = _ping_once(self.victim_ip) if self.victim_ip else None
            self.samples.append({
                "ts": round(time.time(), 2),
                "iso": time.strftime("%H:%M:%S"),
                "ac_ms": ac_ms, "client_ms": cli_ms,
            })
            rem = max(0.2, self.interval - (time.time() - t0))
            self._stop.wait(rem)

    def stop(self):
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=3.0)
        return self.summary()

    def summary(self):
        if not self.samples:
            return {"available": False, "ac_host": self.ac_host,
                    "victim_ip": self.victim_ip, "samples": []}
        ac_s = _ping_stats([x["ac_ms"] for x in self.samples]) if self.ac_host else None
        cli_s = _ping_stats([x["client_ms"] for x in self.samples]) if self.victim_ip else None
        icmp_blocked = bool(cli_s and cli_s["sent"] >= 3 and cli_s["recv"] == 0)
        delta_avg, delta_p95 = None, None
        if cli_s and cli_s["avg_ms"] is not None:
            base_avg = (ac_s["avg_ms"] if (ac_s and ac_s["avg_ms"] is not None) else 0.0)
            base_p95 = (ac_s["p95_ms"] if (ac_s and ac_s["p95_ms"] is not None) else 0.0)
            delta_avg = round(max(0.0, cli_s["avg_ms"] - base_avg), 2)
            delta_p95 = round(max(0.0, cli_s["p95_ms"] - base_p95), 2)
        return {
            "available": True, "ac_host": self.ac_host, "victim_ip": self.victim_ip,
            "ac": ac_s, "client": cli_s, "icmp_blocked": icmp_blocked,
            "wifi_delta_avg_ms": delta_avg, "wifi_delta_p95_ms": delta_p95,
            "samples": self.samples[-120:],
        }


def probe_auth_tracebuf(client, mac):
    mac_l = mac.lower()
    mac_nodash = mac_l.replace(":", "")

    def match_row(row):
        s = json.dumps(row, ensure_ascii=False).lower()
        return mac_l in s or mac_nodash in s

    try:
        r = client.run("show auth-tracebuf mac %s" % mac)
        rows = _all_rows(r)
        if rows:
            return {"host": client.host, "rows": rows[:100], "fallback": False, "note": None}
    except EmptyResponse:
        pass
    except ArubaError as e:
        return {"host": client.host, "rows": [], "error": str(e)[:200]}

    try:
        r2 = client.run("show auth-tracebuf")
        all_rows = _all_rows(r2)
        matched = [x for x in all_rows if match_row(x)]
        note = None
        if not all_rows:
            note = "缓冲区为空(无参 show auth-tracebuf 返回 0 条)"
        elif not matched:
            note = "缓冲区共 %d 条记录, 未匹配到 %s" % (len(all_rows), mac_l)
        return {"host": client.host, "rows": matched[:100], "fallback": True,
                "total_scanned": len(all_rows), "note": note}
    except EmptyResponse:
        return {"host": client.host, "rows": [], "fallback": True,
                "note": "带 mac 与无参 show auth-tracebuf 均返回 0 字节"}
    except ArubaError as e:
        return {"host": client.host, "rows": [], "fallback": True, "error": str(e)[:200]}


def probe_user_log(client, mac):
    """Laketec Part 2: show user-table mac <MAC> log (单终端认证/4-Way 流水)。"""
    try:
        r = client.run("show user-table mac %s log" % mac)
    except EmptyResponse:
        return {"host": client.host, "available": False, "rows": [], "note": "0 字节响应"}
    except ArubaError as e:
        return {"host": client.host, "available": False, "rows": [], "error": str(e)[:200]}
    rows = _all_rows(r)
    lines = [str(x).strip() for x in (r.legend or []) if str(x).strip()]
    return {"host": client.host, "available": True, "rows": rows[:60], "lines": lines[:60]}


DP_LINE_RE = re.compile(
    r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+(\d{1,3}(?:\.\d{1,3}){3})\s+"
    r"(\d+)\s+(\d+)\s+(\d+)\s+.*?\s+([A-Za-z0-9]+)\s*$")


def _parse_dp_text_lines(lines, filter_ip=None):
    out = []
    for raw in lines or []:
        line = str(raw).strip()
        m = DP_LINE_RE.match(line)
        if not m:
            continue
        src, dst, prot, sport, dport, flags = m.groups()
        if filter_ip and filter_ip not in (src, dst):
            continue
        out.append({
            "Source IP": src, "Destination IP": dst, "Prot": prot,
            "SPort": sport, "DPort": dport, "Flags": flags,
        })
    return out


def probe_datapath_sessions(client, ip):
    """AOS8 有状态防火墙会话表: 提取 D(ACL拒绝) 与 Y(No-SYN 上游无回包) 铁证(兼容表格与纯文本)。"""
    if not ip or not IPV4_RE.match(ip) or ip == "0.0.0.0":
        return {"available": False, "note": "无有效 IPv4，跳过 datapath session 探测"}
    rows, raw_lines = [], []
    used_cmd = "show datapath session table %s" % ip
    try:
        r = client.run(used_cmd)
        rows = _all_rows(r)
        raw_lines = [str(x).strip() for x in (r.legend or []) if str(x).strip()]
        if not rows and raw_lines:
            rows = _parse_dp_text_lines(raw_lines, filter_ip=ip)
    except ArubaError:
        try:
            used_cmd = "show datapath session"
            r = client.run(used_cmd)
            rows = [x for x in _all_rows(r)
                    if ip in (str(x.get("Source IP") or ""), str(x.get("Destination IP") or ""))]
            raw_lines = [str(x).strip() for x in (r.legend or []) if str(x).strip()]
            if not rows and raw_lines:
                rows = _parse_dp_text_lines(raw_lines, filter_ip=ip)
        except ArubaError as e:
            return {"host": client.host, "ip": ip, "available": False, "error": str(e)[:200]}

    deny_rows, nosyn_rows = [], []
    for x in rows:
        flags = str(x.get("Flags") or x.get("flags") or "").strip()
        flag_set = set(flags)
        compact = {
            "src": x.get("Source IP"), "dst": x.get("Destination IP"),
            "prot": x.get("Prot") or x.get("Proto"),
            "sport": x.get("SPort"), "dport": x.get("DPort"),
            "pkts": x.get("Pkts"), "bytes": x.get("Bytes"), "flags": flags,
        }
        if "D" in flag_set:
            deny_rows.append(compact)
        if "Y" in flag_set:
            nosyn_rows.append(compact)
    out = {
        "host": client.host, "ip": ip, "cmd": used_cmd, "available": True,
        "total_sessions": len(rows),
        "deny_count": len(deny_rows), "deny_samples": deny_rows[:25],
        "nosyn_count": len(nosyn_rows), "nosyn_samples": nosyn_rows[:25],
    }
    if not rows and raw_lines:
        out["raw_sample"] = raw_lines[:8]
    return out


def _is_aaa_row_oos(row):
    """严格检查 AAA 行的值(而非键名): Out-of-service 列非空/非0, 或 State/Status 为 down/dead/oos。"""
    if not isinstance(row, dict):
        return False
    for k, v in row.items():
        if v is None:
            continue
        vs = str(v).strip()
        if not vs or vs.lower() in ("null", "none", "-", "0", "no", "false", "n/a"):
            continue
        kl = str(k).lower()
        if re.search(r"out[- ]?of[- ]?service", kl):
            return True
        if re.search(r"state|status", kl) and re.search(r"out[- ]?of[- ]?service|dead|down|unreach|fail", vs, re.I):
            return True
    return False


def probe_aaa_profile(client, profile_name):
    """查询终端所属 AAA Profile 是否真正绑定 802.1X / MAC-Auth / 外部 RADIUS 服务器组。"""
    if not profile_name:
        return {"available": False, "uses_external_radius": None, "server_groups": []}
    try:
        safe_prof = validate_cli_arg(profile_name, "AAA Profile")
        r = client.run("show aaa profile %s" % safe_prof)
    except EmptyResponse:
        return {"host": client.host, "profile": profile_name, "available": False,
                "uses_external_radius": None, "server_groups": []}
    except ArubaError as e:
        return {"host": client.host, "profile": profile_name, "available": False,
                "uses_external_radius": None, "server_groups": [], "error": str(e)[:160]}
    kv = r.kv()
    rows = _all_rows(r)
    txt = "\n".join(str(x) for x in (r.legend or []) if x)
    if kv:
        txt += "\n" + json.dumps(kv, ensure_ascii=False)
    if rows:
        txt += "\n" + json.dumps(rows, ensure_ascii=False)
    groups = []
    for k, v in kv.items():
        if v in (None, "", "N/A", "None", "disabled", "default"):
            continue
        if re.search(r"server[- ]?group", str(k), re.I):
            vs = str(v).strip()
            if vs:
                groups.append(vs)
    uses_radius = bool(groups or re.search(r"dot1x|802\.1x|mac[- ]?auth", txt, re.I))
    if kv and not groups:
        d1x = str(kv.get("802.1X Authentication Profile") or kv.get("dot1x") or "").strip().lower()
        macp = str(kv.get("MAC Authentication Profile") or kv.get("mac-auth") or "").strip().lower()
        if d1x in ("", "n/a", "none", "disabled") and macp in ("", "n/a", "none", "disabled"):
            uses_radius = False
    return {"host": client.host, "profile": profile_name, "available": True,
            "uses_external_radius": uses_radius, "server_groups": sorted(set(groups))}


def probe_aaa_servers(client, allowed_groups=None):
    """检测 RADIUS / ClearPass 认证服务器组状态（支持按终端绑定组过滤，绝不混入无关组）。"""
    try:
        r = client.run("show aaa server-group summary")
    except EmptyResponse:
        return {"host": client.host, "available": False, "applicable": True, "note": "0 字节响应"}
    except ArubaError as e:
        return {"host": client.host, "available": False, "applicable": True, "error": str(e)[:200]}
    rows = _all_rows(r)
    cleaned_out = 0
    if allowed_groups:
        allow_l = {g.lower() for g in allowed_groups if g}
        kept = [x for x in rows if str(x.get("Name") or "").strip().lower() in allow_l]
        cleaned_out = max(0, len(rows) - len(kept))
        rows = kept
    oos = [x for x in rows if _is_aaa_row_oos(x)]
    return {"host": client.host, "available": True, "applicable": True,
            "total": len(rows), "cleaned_out_count": cleaned_out,
            "out_of_service_count": len(oos), "out_of_service": oos[:20],
            "groups": [x.get("Name") for x in rows if x.get("Name")][:20]}


def probe_cluster_health(client, client_vlan=None):
    """检测 AOS8 Cluster 成员 L2 连通性与 VLAN 探针失败状态（按终端所属 VLAN 清洗）。"""
    out = {"host": client.host, "available": False, "l3_only_nodes": [],
           "failed_vlans": [], "client_vlan": client_vlan, "cleaned_unrelated_vlans": 0}
    try:
        r = client.run("show lc-cluster group-membership")
        rows = _all_rows(r)
        out["available"] = True
        out["membership"] = rows[:20]
        for x in rows:
            txt = json.dumps(x, ensure_ascii=False)
            if re.search(r"L3[- ]?connected", txt, re.I):
                out["l3_only_nodes"].append(x)
    except ArubaError as e:
        out["membership_error"] = str(e)[:160]
    try:
        r2 = client.run("show lc-cluster vlan-probe status")
        rows2 = _all_rows(r2)
        out["available"] = True
        out["vlan_probes"] = rows2[:30]
        for x in rows2:
            txt = json.dumps(x, ensure_ascii=False)
            if re.search(r"fail|down|mismatch", txt, re.I):
                if client_vlan:
                    xv = str(x.get("Vlan") or x.get("VLAN") or x.get("vlan") or "").strip()
                    if xv and xv != str(client_vlan).strip():
                        out["cleaned_unrelated_vlans"] += 1
                        continue
                out["failed_vlans"].append(x)
    except ArubaError as e:
        out["vlan_probe_error"] = str(e)[:160]
    return out


def probe_ap_kickout_logs(client, ap, mac=None):
    """抓取 AP 侧客户端踢出日志 (ClientMatch / 弱信号 / 异常踢出)。"""
    try:
        safe_ap = validate_cli_arg(ap, "AP名称")
        r = client.run("show ap debug client-kickout-logs ap-name %s" % safe_ap)
    except EmptyResponse:
        return {"host": client.host, "available": False, "rows": [], "note": "0 字节响应"}
    except ArubaError as e:
        return {"host": client.host, "available": False, "rows": [], "error": str(e)[:200]}
    rows = _all_rows(r)
    lines = [str(x).strip() for x in (r.legend or []) if str(x).strip()]
    matched = []
    if mac:
        ml = mac.lower()
        matched = [x for x in rows if ml in json.dumps(x, ensure_ascii=False).lower()]
        matched_lines = [l for l in lines if ml in l.lower()]
    else:
        matched_lines = []
    return {"host": client.host, "available": True, "total": len(rows) + len(lines),
            "victim_rows": matched[:20], "victim_lines": matched_lines[:20],
            "recent_rows": rows[:15]}


RADAR_BANNER_RE = re.compile(
    r"^(the\s+latest\s+\d+\s+radar|no\s+radar|radar\s+event\s+log|[-=\s]+$)", re.I)


def probe_ap_radar_logs(client, ap):
    """抓取 AP 侧 DFS 雷达避让日志（过滤空标题行，避免误报）。"""
    try:
        safe_ap = validate_cli_arg(ap, "AP名称")
        r = client.run("show ap debug radar-logs ap-name %s" % safe_ap)
    except EmptyResponse:
        return {"host": client.host, "available": False, "rows": [], "note": "0 字节响应"}
    except ArubaError as e:
        return {"host": client.host, "available": False, "rows": [], "error": str(e)[:200]}
    rows = _all_rows(r)
    lines = [str(x).strip() for x in (r.legend or [])
             if str(x).strip() and not RADAR_BANNER_RE.match(str(x).strip())]
    return {"host": client.host, "available": True, "count": len(rows) + len(lines),
            "rows": rows[:20], "lines": lines[:20]}


def probe_ap_assoc_failures(client, ap, mac=None):
    """抓取 AP 侧 802.11 关联失败原因表。"""
    try:
        safe_ap = validate_cli_arg(ap, "AP名称")
        r = client.run("show ap remote debug association-failure ap-name %s" % safe_ap)
    except EmptyResponse:
        return {"host": client.host, "available": False, "rows": [], "note": "0 字节响应"}
    except ArubaError as e:
        return {"host": client.host, "available": False, "rows": [], "error": str(e)[:200]}
    rows = _all_rows(r)
    matched = ([x for x in rows if mac.lower() in json.dumps(x, ensure_ascii=False).lower()]
               if mac else [])
    return {"host": client.host, "available": True, "total": len(rows),
            "victim_rows": matched[:20], "recent_rows": rows[:15]}


def probe_ap_gre_and_system(client, ap):
    """抓取 AP GRE 隧道丢包/心跳统计与系统状态（CPU 负载/内存占用/有线口协商速率）。"""
    out = {"host": client.host, "gre": {"available": False}, "system": {"available": False}}
    try:
        safe_ap = validate_cli_arg(ap, "AP名称")
        r = client.run("show ap debug gre-tun-stats ap-name %s" % safe_ap)
        kv = r.kv()
        rows = _all_rows(r)
        drops = {}
        for k, v in kv.items():
            if re.search(r"drop|err|fail|bad|invalid|miss", k, re.I):
                try:
                    if int(str(v).replace(",", "")) > 0:
                        drops[k] = v
                except ValueError:
                    pass
        for row in rows:
            rx_h, tx_h = row.get("HBT Rx Seqnum"), row.get("HBT Tx Seqnum")
            if rx_h is not None and tx_h is not None:
                try:
                    if abs(int(str(rx_h)) - int(str(tx_h))) >= 5:
                        drops["HBT_seq_gap_%s" % row.get("Controller IP", "ac")] = "%s/%s" % (rx_h, tx_h)
                except ValueError:
                    pass
            for fk in ("In IP Frags", "Out IP Frags"):
                try:
                    if row.get(fk) and int(str(row[fk])) > 0:
                        drops["%s_%s" % (fk, row.get("MAC", "ap"))] = row[fk]
                except ValueError:
                    pass
        out["gre"] = {"available": True, "kv": kv, "rows": rows[:20], "nonzero_drops": drops}
    except ArubaError as e:
        out["gre"] = {"available": False, "error": str(e)[:160]}
    try:
        r2 = client.run("show ap debug system-status ap-name %s" % ap)
        raw_txt = "\n".join(str(x) for x in (r2.legend or []) if x)
        kv2 = r2.kv()
        low_link = bool(re.search(r"\b(10|100)\s*(Mb/s|Mbps|half)", raw_txt, re.I))
        mem_pct, load_1m = None, None
        mm = re.search(r"Mem:\s*(\d+)K\s+used,\s*(\d+)K\s+free", raw_txt, re.I)
        if mm:
            used_k, free_k = int(mm.group(1)), int(mm.group(2))
            if used_k + free_k > 0:
                mem_pct = round(used_k / (used_k + free_k) * 100.0, 1)
        lm = re.search(r"Load average:\s*([\d.]+)", raw_txt, re.I)
        if lm:
            try:
                load_1m = float(lm.group(1))
            except ValueError:
                pass
        out["system"] = {"available": True, "kv": {k: v for k, v in kv2.items()
                         if re.search(r"cpu|mem|load|eth|speed|duplex|err|drop|uptime|reboot", k, re.I)},
                         "low_eth_speed": low_link, "mem_used_pct": mem_pct,
                         "load_1m": load_1m, "summary_lines": raw_txt.splitlines()[:30]}
    except ArubaError as e:
        out["system"] = {"available": False, "error": str(e)[:160]}
    return out


def probe_blacklist(client, mac=None):
    try:
        r = client.run("show ap blacklist-clients")
    except EmptyResponse:
        return {"host": client.host, "available": False, "blacklisted": False,
                "rows": [], "note": "0 字节响应(当前可能无黑名单项或命令不支持)"}
    except ArubaError as e:
        return {"host": client.host, "available": False, "blacklisted": False,
                "error": str(e)[:200]}
    all_rows = _all_rows(r)
    if not mac:
        return {"host": client.host, "available": True, "total": len(all_rows),
                "rows": all_rows[:50]}
    mac_l = mac.lower()
    hits = [x for x in all_rows
            if mac_l in json.dumps(x, ensure_ascii=False).lower()]
    return {"host": client.host, "available": True, "total": len(all_rows),
            "blacklisted": bool(hits), "rows": hits}


def probe_ap_counters(client, ap):
    try:
        safe_ap = validate_cli_arg(ap, "AP名称")
        r = client.run("show ap debug counters ap-name %s" % safe_ap)
    except EmptyResponse:
        return {"host": client.host, "available": False,
                "note": "0 字节响应(当前 AOS/权限可能不支持)"}
    except ArubaError as e:
        return {"host": client.host, "available": False, "error": str(e)[:200]}
    kv = r.kv()
    if kv:
        keep = {k: v for k, v in kv.items()
                if re.search(r"boot|reset|drop|err|fail|gre|tunnel|keepalive|"
                             r"heartbeat|sapd|stm|cpu|mem|eth|wired|down", k, re.I)}
        return {"host": client.host, "available": True, "kv": keep or kv}
    tables = {k: _ghost_filter(v)[:30] for k, v in r.tables.items()}
    return {"host": client.host, "available": True, "tables": tables}


def _extract_real_bw_hints(raw_lines, rows):
    """精确提取真实生效的带宽限速合约(过滤 Up BW:No Limit / Contract:null)。"""
    bw_hints = []
    for line in raw_lines or []:
        s = str(line).strip()
        if not s:
            continue
        if re.search(r"up\s*bw\s*:\s*no\s+limit.*down\s*bw\s*:\s*no\s+limit", s, re.I):
            continue
        if re.search(r"(up|down)\s*bw\s*:\s*(?!no\s+limit|unlimited|0\b)\S+", s, re.I):
            bw_hints.append(s)
        elif re.search(r"\b\d+\s*(kbps|mbps)\b|throttle", s, re.I):
            bw_hints.append(s)
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        for k, v in row.items():
            if v is None:
                continue
            vs = str(v).strip()
            if not vs or vs.lower() in ("null", "none", "-", "no limit", "unlimited", "0"):
                continue
            if re.search(r"contract|bandwidth|bw|throttle", str(k), re.I):
                bw_hints.append("%s=%s (Service=%s)" % (k, vs, row.get("Service", "?")))
    return bw_hints


def probe_role_rights(client, role):
    if not role:
        return {"available": False, "note": "未获取到终端 Role"}
    try:
        safe_role = validate_cli_arg(role, "Role")
        r = client.run("show rights %s" % safe_role)
    except EmptyResponse:
        return {"host": client.host, "role": role, "available": False,
                "note": "0 字节响应(无权限或命令不支持)"}
    except ArubaError as e:
        return {"host": client.host, "role": role, "available": False,
                "error": str(e)[:200]}
    raw_lines = [str(x) for x in (r.legend or []) if x]
    rows = _all_rows(r)
    bw_hints = _extract_real_bw_hints(raw_lines, rows)
    return {"host": client.host, "role": role, "available": True,
            "has_bw_contract": bool(bw_hints),
            "bw_hints": bw_hints[:10], "n_rules": len(rows)}


# ---------------------------------------------------------------------------
# 解析辅助
# ---------------------------------------------------------------------------
RADIO_CELL_RE = re.compile(
    r"^(?P<mode>[A-Za-z]*):(?P<band>[\d.]+GHz)-(?P<ht>\w+):"
    r"(?P<chan>[^/]+)/(?P<eirp>[\d.]+)/(?P<maxeirp>[\d.]+)/(?P<clients>\d+)$")


def parse_active_ap(row):
    out = {"name": row.get("Name"), "ip": row.get("IP Address"),
           "type": row.get("AP Type"), "group": row.get("Group"),
           "uptime": row.get("Uptime"), "flags": row.get("Flags"), "radios": []}
    for k, v in row.items():
        m = re.match(r"^Radio (\d+) Band Ch/EIRP/MaxEIRP/Clients$", k)
        if not m or not v:
            continue
        cm = RADIO_CELL_RE.match(v.strip())
        if not cm:
            out["radios"].append({"radio": int(m.group(1)), "raw": v, "parsed": False})
            continue
        d = cm.groupdict()
        out["radios"].append({
            "radio": int(m.group(1)), "raw": v, "parsed": True,
            "mode": d["mode"], "band": d["band"], "ht": d["ht"],
            "chan": d["chan"], "eirp": float(d["eirp"]),
            "max_eirp": float(d["maxeirp"]), "clients": int(d["clients"]),
        })
    out["radios"].sort(key=lambda r: r["radio"])
    return out


def to_int(v, default=None):
    if v is None or v == "":
        return default
    try:
        return int(str(v).strip().replace(",", ""))
    except ValueError:
        return default


def parse_health(v):
    if not v:
        return None, None
    m = re.match(r"^\s*(\d+)\s*/\s*(\d+)", str(v))
    if not m:
        return None, None
    return int(m.group(1)), int(m.group(2))


def parse_monitor_row(x):
    bc = (x.get("band/chan/ch-width/ht-type") or "").split("/")
    chan_raw = bc[1] if len(bc) > 1 else ""
    m = re.match(r"^(\d+)([+-]?)$", chan_raw)
    bss_raw = (x.get("bssid") or "").strip()
    return {
        "bssid": bss_raw.replace("(+", "").replace(")", "").strip().lower(),
        "self": bss_raw.endswith("(+)"),
        "essid": x.get("essid"), "ap_type": x.get("ap-type"),
        "band": bc[0] if bc else None,
        "chan_raw": chan_raw,
        "chan": int(m.group(1)) if m else None,
        "chan_offset": m.group(2) if m else "",
        "width": bc[2] if len(bc) > 2 else None,
        "ht": bc[3] if len(bc) > 3 else None,
        "nstas": to_int(x.get("nstas")),
        "avg_rssi": to_int(x.get("avg-rssi")),
        "curr_rssi": to_int(x.get("curr-rssi")),
        "avg_snr": to_int(x.get("avg-snr")),
        "curr_snr": to_int(x.get("curr-snr")),
        "rssi_age_s": to_int(x.get("snr/rssi-age")),
    }


# ---------------------------------------------------------------------------
# 采集器
# ---------------------------------------------------------------------------
class Collector(object):
    def __init__(self, host, user, password, port=None, timeout=30,
                 logger=None, verify_tls=False):
        self.c = ArubaClient(host, user, password, port=port, timeout=timeout,
                             verify_tls=verify_tls)
        self.c.detect_port()
        self.c.login()
        self.host = host
        self.port = self.c.port
        self.verify_tls = bool(verify_tls)
        self.ap_info = None
        self._log = logger or log

    def aps(self):
        r = self.c.run("show ap active")
        rows = r.table("Active AP Table")
        return [parse_active_ap(x) for x in rows]

    def bss_table(self, ap):
        safe_ap = validate_cli_arg(ap, "AP名称")
        r = self.c.run("show ap bss-table ap-name %s" % safe_ap)
        rows = r.table("Aruba AP BSS Table")
        out = {}
        for x in rows:
            bss = (x.get("bss") or "").strip().lower()
            if not bss:
                continue
            ch = None
            raw_ch = x.get("ch/EIRP/max-EIRP") or ""
            if "/" in raw_ch:
                ch = raw_ch.split("/")[0].strip()
            band = None
            bh = x.get("band/ht-mode/bandwidth") or ""
            if "/" in bh:
                band = bh.split("/")[0].strip()
            out[bss] = {"chan": ch, "band": band, "raw": x}
        if not out:
            raise ArubaError("bss-table(%s): 0 条 BSS, 无法做 radio 归属" % ap)
        return out

    def client_table(self, ap):
        safe_ap = validate_cli_arg(ap, "AP名称")
        r = self.c.run("show ap debug client-table ap-name %s" % safe_ap)
        rows = r.rows(drop_null_key="MAC")
        if not rows:
            return {"rows": [], "n_assoc": 0, "legend": r.legend,
                    "elapsed_ms": r.elapsed_ms}
        require_cols(rows, CLIENT_TABLE_REQUIRED, "client-table(%s)" % ap)
        n = None
        for l in r.legend:
            m = re.search(r"Num of associated clients:\s*(\d+)", l or "")
            if m:
                n = int(m.group(1))
        if n is None:
            raise ArubaError("client-table(%s): 图例缺 'Num of associated clients'" % ap)
        out = []
        for x in rows:
            hc, hr = parse_health(x.get("Client health (C/R)"))
            out.append({
                "mac": x.get("MAC"), "essid": x.get("ESSID"),
                "bssid": x.get("BSSID"), "assoc": x.get("Assoc_State"),
                "ps_state": x.get("PS_State"),
                "tx_pkts": to_int(x.get("Tx_Pkts"), 0),
                "rx_pkts": to_int(x.get("Rx_Pkts"), 0),
                "tx_bytes": to_int(x.get("Tx_Bytes")),
                "rx_bytes": to_int(x.get("Rx_Bytes")),
                "tx_retries": to_int(x.get("Tx_Retries"), 0),
                "tx_rate": to_int(x.get("Tx_Rate")),
                "rx_rate": to_int(x.get("Rx_Rate")),
                "ack_snr": to_int(x.get("Last_ACK_SNR")),
                "rx_snr": to_int(x.get("Last_Rx_SNR")),
                "health_c": hc, "health_r": hr,
                "idle": to_int(x.get("Idle time")),
                "tx_ts": x.get("Tx_Timestamp"), "rx_ts": x.get("Rx_Timestamp"),
            })
        if len(out) != n:
            self._log("  WARN client-table 行数 %d != 控制器声明 %d" % (len(out), n))
        return {"rows": out, "n_assoc": n, "legend": r.legend,
                "elapsed_ms": r.elapsed_ms}

    def monitor_ap_list(self, ap):
        safe_ap = validate_cli_arg(ap, "AP名称")
        r = self.c.run("show ap monitor ap-list ap-name %s" % safe_ap)
        rows = [x for x in r.table("Monitored AP Table")
                if (x.get("bssid") or "").strip()]
        if not rows:
            raise ArubaError("monitor ap-list(%s): 0 行" % ap)
        require_cols(rows, MONITOR_TABLE_REQUIRED, "monitor ap-list(%s)" % ap)
        return [parse_monitor_row(x) for x in rows]

    def client_evidence(self, ap, mac, user_host=None, with_user_auth=True, audit_out=None):
        """终端侧全量只读证据: user mac / user log / datapath session / trail-info / auth-tracebuf / mgmt-frames。"""
        safe_ap = validate_cli_arg(ap, "AP名称")
        ev = {"mac": mac, "ts": time.time(),
              "iso": time.strftime("%Y-%m-%d %H:%M:%S"), "commands": {}}
        uc = self.c
        if user_host and user_host != self.host:
            uc = ArubaClient(user_host, self.c.username, self.c.password,
                             timeout=self.c.timeout, verify_tls=self.verify_tls)
            uc.detect_port()
            uc.login()
        try:
            client_ipv4 = None
            if with_user_auth:
                try:
                    r = uc.run("show user mac %s" % mac)
                    rows = _ghost_filter(r.table("Users", required=False))
                    if not rows:
                        for _t in r.tables.values():
                            rows = _ghost_filter(_t)
                            if rows:
                                break
                    for row in rows:
                        ip = (row.get("IP") or "").strip()
                        if IPV4_RE.match(ip) and ip != "0.0.0.0":
                            client_ipv4 = ip
                            break
                    ev["commands"]["user_mac"] = {
                        "host": uc.host, "rows": rows,
                        "note": (None if rows else
                                 "本控制器无该 MAC 用户表项(换 --user-host 到 UAC 查)")}
                except ArubaError as e:
                    ev["commands"]["user_mac"] = {"host": uc.host, "error": str(e)[:200]}
                ev["commands"]["user_log"] = probe_user_log(uc, mac)
                ev["commands"]["auth_tracebuf"] = probe_auth_tracebuf(uc, mac)
                if client_ipv4:
                    ev["commands"]["datapath_sessions"] = probe_datapath_sessions(uc, client_ipv4)
            try:
                r = self.c.run("show ap client trail-info %s" % mac)
                tabs = {}
                for name in ("Client Trail Info", "Deauth Reason",
                             "Mobility Trail", "Alerts"):
                    tabs[name] = _ghost_filter(r.table(name, required=False))
                ev["commands"]["trail_info"] = {"host": self.host, "tables": tabs}
            except ArubaError as e:
                ev["commands"]["trail_info"] = {"host": self.host, "error": str(e)[:200]}
            try:
                r = self.c.run("show ap remote debug mgmt-frames ap-name %s "
                               "client-mac %s" % (ap, mac))
                rows = _ghost_filter(r.table("Traced 802.11 Management Frames",
                                             required=False))
                ev["commands"]["mgmt_frames"] = {
                    "host": self.host, "rows": rows,
                    "note": (None if rows else
                             "0 帧: 管理帧抓包未使能(使能属 MM/Group 配置操作, 只读约束下不做)")}
            except ArubaError as e:
                ev["commands"]["mgmt_frames"] = {"host": self.host, "error": str(e)[:200]}
        finally:
            if uc is not self.c:
                if audit_out is not None:
                    for rec in uc.audit_log:
                        rec.setdefault("stage", "终端证据(UAC)")
                    audit_out.extend(uc.audit_log)
                uc.logout()
        return ev

    def radio_stats(self, ap, radio):
        safe_ap = validate_cli_arg(ap, "AP名称")
        cmd = "show ap debug radio-stats ap-name %s radio %d advanced" % (safe_ap, int(radio))
        r = self.c.run(cmd)
        kv = r.kv()
        miss = [c for c in RADIO_STATS_REQUIRED if c not in kv]
        if miss:
            raise ArubaError("radio-stats(%s,r%s): 缺必需字段 %s" % (ap, radio, miss))
        keep = {}
        for k, v in kv.items():
            if re.search(r"time|byte|busy|frame|retry|retries|snr|noise|reset|"
                         r"channel|eirp|drop|aggr|mcs|nss|bw |wmm|powersave", k, re.I):
                keep[k] = v
        return {"kv": keep, "elapsed_ms": r.elapsed_ms}

    def station_stats(self, mac):
        cmd = "show ap debug client-stats client-mac %s advanced" % mac
        try:
            r = self.c.run(cmd)
        except EmptyResponse as e:
            return {"kv": {}, "error": "empty: %s" % e}
        kv = r.kv()
        miss = [c for c in STATION_STATS_REQUIRED if c not in kv]
        if miss:
            return {"kv": kv, "error": "缺字段 %s" % miss}
        keep = {}
        for k, v in kv.items():
            if re.search(r"time|byte|retry|retries|snr|rate|health|frame|drop|aggr|wmm|powersave|mcs|nss|bw ",
                         k, re.I):
                keep[k] = v
        return {"kv": keep, "elapsed_ms": r.elapsed_ms}

    def round(self, ap, radios, with_station=True, bss=None,
              victim_mac=None, max_stations=0, prev_ct=None):
        t0 = time.time()
        snap = {"ts": time.time(), "iso": time.strftime("%Y-%m-%d %H:%M:%S"),
                "ap": ap, "radios": {}}
        ct = self.client_table(ap)
        if bss:
            chan2radio = {}
            for r in self.ap_info["radios"]:
                if r.get("parsed"):
                    chan2radio[r["chan"]] = r["radio"]
            for row in ct["rows"]:
                b = (row.get("bssid") or "").strip().lower()
                info = bss.get(b)
                row["bss_chan"] = info["chan"] if info else None
                row["bss_band"] = info["band"] if info else None
                row["radio"] = chan2radio.get(row["bss_chan"]) if info else None
        snap["client_table"] = ct
        for rd in radios:
            snap["radios"][str(rd)] = self.radio_stats(ap, rd)
        if with_station:
            target_rows = ct["rows"]
            if max_stations and len(target_rows) > max_stations:
                prev_map = {r["mac"]: r for r in (prev_ct or {}).get("rows", [])}

                def score(r):
                    p = prev_map.get(r["mac"])
                    if p:
                        return max(0, r["tx_pkts"] - p["tx_pkts"]) + max(0, r["rx_pkts"] - p["rx_pkts"])
                    return r["tx_pkts"] + r["rx_pkts"]

                ranked = sorted(target_rows, key=score, reverse=True)
                chosen, seen = [], set()
                if victim_mac:
                    for r in target_rows:
                        if r["mac"] == victim_mac:
                            chosen.append(r)
                            seen.add(r["mac"])
                for r in ranked:
                    if len(chosen) >= max_stations:
                        break
                    if r["mac"] not in seen:
                        chosen.append(r)
                        seen.add(r["mac"])
                target_rows = chosen
                snap["station_focus"] = {"limit": max_stations,
                                         "total_clients": len(ct["rows"]),
                                         "sampled": len(target_rows)}
            snap["stations"] = {}
            for row in target_rows:
                mac = row["mac"]
                snap["stations"][mac] = self.station_stats(mac)
        snap["elapsed_s"] = round(time.time() - t0, 2)
        return snap


# ---------------------------------------------------------------------------
# CLI / App 可调用入口
# ---------------------------------------------------------------------------
def cmd_aps(a):
    col = Collector(a.host, a.user, a.password, port=a.port, timeout=a.timeout,
                    verify_tls=getattr(a, "verify_tls", False))
    log("port=%s" % col.port)
    aps = col.aps()
    print("\n%-24s %-10s %-16s %-8s %s" % ("NAME", "TYPE", "IP", "GROUP", "RADIOS"))
    for ap in aps:
        rr = []
        for r in ap["radios"]:
            if r.get("parsed"):
                rr.append("r%d=%s/%s/clients=%d" % (
                    r["radio"], r["band"], r["chan"], r["clients"]))
            else:
                rr.append("r%d=%s" % (r["radio"], r.get("raw")))
        print("%-24s %-10s %-16s %-8s %s" % (
            ap["name"], ap["type"], ap["ip"], ap["group"], "  ".join(rr)))
    if a.json:
        print(json.dumps(aps, ensure_ascii=False, indent=1))
    col.c.logout()
    return 0


def cmd_probe(a):
    col = Collector(a.host, a.user, a.password, port=a.port, timeout=a.timeout,
                    verify_tls=getattr(a, "verify_tls", False))
    log("port=%s" % col.port)
    aps = {x["name"]: x for x in col.aps()}
    if a.ap not in aps:
        log("AP %r 不在本控制器。可用: %s" % (a.ap, sorted(aps)))
        col.c.logout()
        return 2
    ap = aps[a.ap]
    col.ap_info = ap
    radios = [r["radio"] for r in ap["radios"] if r.get("parsed")]
    bss = col.bss_table(a.ap)
    snap = col.round(a.ap, radios, with_station=not a.no_station, bss=bss)
    snap["ac_clock"] = probe_clock(col.c)
    snap["cluster_health"] = probe_cluster_health(col.c)
    snap["aaa_servers"] = probe_aaa_servers(col.c)
    snap["ap_counters"] = probe_ap_counters(col.c, a.ap)
    snap["ap_gre_system"] = probe_ap_gre_and_system(col.c, a.ap)
    snap["ap_radar_logs"] = probe_ap_radar_logs(col.c, a.ap)
    snap["ap_kickout_logs"] = probe_ap_kickout_logs(col.c, a.ap, a.victim_mac or None)
    snap["ap_assoc_failures"] = probe_ap_assoc_failures(col.c, a.ap, a.victim_mac or None)
    if a.outdir:
        os.makedirs(a.outdir, exist_ok=True)
        fn = os.path.join(a.outdir, "probe_%s.json" % a.tag)
        with open(fn, "w", encoding="utf-8") as f:
            json.dump(snap, f, ensure_ascii=False, indent=1)
        print("-> %s" % fn)
    col.c.logout()
    return 0


def _extract_client_context(ev, victim_mac=None):
    """从首轮终端证据提取正相关上下文: IP/ESSID/Band/Role/AAA Profile/Auth/VLAN。"""
    ctx = {"mac": victim_mac, "ip": None, "essid": None, "bssid": None,
           "phy": None, "band": None, "role": None, "aaa_profile": None,
           "auth_type": None, "vlan": None}
    cmds = (ev or {}).get("commands") or {}
    urows = (cmds.get("user_mac") or {}).get("rows") or []
    for r in urows:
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
        if len(ebp) > 1 and ebp[1].strip() and not ctx["bssid"]:
            ctx["bssid"] = ebp[1].strip().lower()
        if len(ebp) > 2 and ebp[2].strip() and not ctx["phy"]:
            ctx["phy"] = ebp[2].strip()
            ctx["band"] = "5GHz" if "5G" in ctx["phy"] else ("2.4GHz" if "2.4" in ctx["phy"] else None)
    tr_tabs = ((cmds.get("trail_info") or {}).get("tables") or {})
    for cti in (tr_tabs.get("Client Trail Info") or []) + (tr_tabs.get("Mobility Trail") or []):
        if cti.get("VLAN") and not ctx["vlan"]:
            ctx["vlan"] = str(cti.get("VLAN")).strip()
        if cti.get("ESSID") and not ctx["essid"]:
            ctx["essid"] = cti.get("ESSID")
    if not ctx["auth_type"]:
        arows = (cmds.get("auth_tracebuf") or {}).get("rows") or []
        if any("open system" in json.dumps(x, ensure_ascii=False).lower() for x in arows):
            ctx["auth_type"] = "Open"
    return ctx


def summarize_command_audit(audit_list):
    """聚合只读命令审计台账: 多轮循环命令按 (stage, host, cmd模板) 聚合次数与平均耗时。"""
    if not audit_list:
        return []
    groups = {}
    order = []
    for rec in audit_list:
        cmd = rec.get("cmd") or ""
        host = rec.get("host") or "—"
        stage = rec.get("stage") or "采集"
        st = rec.get("status") or "ok"
        if cmd.startswith("show ap debug client-stats client-mac "):
            tmpl = "show ap debug client-stats client-mac <MAC> advanced"
        elif cmd.startswith("show ap debug radio-stats "):
            tmpl = re.sub(r"radio \d+", "radio <N>", cmd)
        else:
            tmpl = cmd
        key = (stage, host, tmpl, st)
        if key not in groups:
            groups[key] = {
                "stage": stage, "host": host, "cmd": tmpl,
                "status": st, "count": 0, "total_ms": 0.0,
                "note": rec.get("note") or "",
            }
            order.append(key)
        g = groups[key]
        g["count"] += 1
        g["total_ms"] += float(rec.get("elapsed_ms") or 0.0)
        if not g["note"] and rec.get("note"):
            g["note"] = rec.get("note")
    out = []
    for k in order:
        g = groups[k]
        out.append({
            "stage": g["stage"], "host": g["host"], "cmd": g["cmd"],
            "status": g["status"], "count": g["count"],
            "avg_ms": round(g["total_ms"] / g["count"], 1) if g["count"] else 0.0,
            "note": g["note"],
        })
    return out


def cmd_collect(a, logger=None, cancel_event=None, events_fn=None, extra_meta=None):
    _log = logger or log
    col = Collector(a.host, a.user, a.password, port=a.port, timeout=a.timeout,
                    logger=_log, verify_tls=getattr(a, "verify_tls", False))
    _log("port=%s" % col.port)
    aps = {x["name"]: x for x in col.aps()}
    if a.ap not in aps:
        _log("AP %r 不在本控制器。可用: %s" % (a.ap, sorted(aps)))
        col.c.logout()
        return 2
    ap = aps[a.ap]
    col.ap_info = ap
    radios = ([int(x) for x in a.radios.split(",")] if a.radios
              else [r["radio"] for r in ap["radios"] if r.get("parsed")])
    bss = col.bss_table(a.ap)
    max_stations = getattr(a, "max_stations", 0) or 0
    _log("AP %s radios=%s bss=%d rounds=%d interval=%.1fs station_stats=%s%s" % (
        a.ap, radios, len(bss), a.rounds, a.interval, not a.no_station,
        (" (focus<=%d)" % max_stations) if max_stations else ""))
    os.makedirs(a.outdir, exist_ok=True)
    extra = dict(extra_meta or {})
    locate_audit = extra.pop("locate_audit", [])
    uac_audit = []
    meta = {"host": a.host, "port": col.port, "ap": a.ap, "ap_info": ap,
            "bss_table": bss, "radios": radios, "rounds": a.rounds,
            "interval": a.interval, "max_stations": max_stations,
            "started": time.strftime("%Y-%m-%d %H:%M:%S")}
    meta.update(extra)

    vmac = norm_mac(a.victim_mac) if a.victim_mac else None
    ctx = {}
    if vmac:
        meta["victim_mac"] = vmac
        _log("指定受害者: %s (先提取终端上下文做正相关清洗)" % vmac)
        meta["blacklist"] = probe_blacklist(col.c, vmac)
        if meta["blacklist"].get("blacklisted"):
            _log("WARN 终端命中黑名单!")
        try:
            ev = col.client_evidence(a.ap, vmac, user_host=a.user_host, audit_out=uac_audit)
            meta["client_evidence_start"] = ev
            ctx = _extract_client_context(ev, vmac)
            meta["client_context"] = ctx
            dp = ev.get("commands", {}).get("datapath_sessions") or {}
            if dp.get("available"):
                _log("datapath session(start): 总会话=%d D(ACL拒)=%d Y(No-SYN)=%d" % (
                    dp.get("total_sessions", 0), dp.get("deny_count", 0), dp.get("nosyn_count", 0)))
            if ctx.get("role"):
                meta["role_rights"] = probe_role_rights(col.c, ctx["role"])
            _log("终端上下文: ESSID=%s Auth=%s Profile=%s VLAN=%s Band=%s" % (
                ctx.get("essid") or "?", ctx.get("auth_type") or "Open/未指定",
                ctx.get("aaa_profile") or "?", ctx.get("vlan") or "?", ctx.get("band") or "?"))
        except ArubaError as e:
            meta["client_evidence_start"] = {"error": str(e)[:200]}
            _log("WARN 终端证据(start)失败: %s" % str(e)[:150])

    meta["ac_clock"] = probe_clock(col.c)
    meta["ac_version"] = probe_version(col.c)
    if meta["ac_version"].get("aos_version"):
        _log("AC 环境: %s / AOS %s" % (
            meta["ac_version"].get("ac_model") or "Aruba AC",
            meta["ac_version"].get("aos_version")))
    meta["cluster_health"] = probe_cluster_health(col.c, client_vlan=ctx.get("vlan"))

    if vmac:
        aaa_prof = ctx.get("aaa_profile")
        prof_res = probe_aaa_profile(col.c, aaa_prof) if aaa_prof else {"available": False, "uses_external_radius": None, "server_groups": []}
        meta["aaa_profile_info"] = prof_res
        auth_s = (ctx.get("auth_type") or "").lower()
        need_radius = False
        if prof_res.get("uses_external_radius") is True or prof_res.get("server_groups"):
            need_radius = True
        elif prof_res.get("uses_external_radius") is None and ("802.1x" in auth_s or "mac" in auth_s or "radius" in auth_s):
            need_radius = True
        if need_radius:
            meta["aaa_servers"] = probe_aaa_servers(col.c, allowed_groups=prof_res.get("server_groups") or None)
        else:
            skip_msg = "终端为 Open/非外部RADIUS接入 (Profile=%s, Auth=%s)，已跳过全局 RADIUS 组检查" % (
                aaa_prof or "—", ctx.get("auth_type") or "Open")
            col.c.record_skip("show aaa server-group summary", skip_msg)
            meta["aaa_servers"] = {"available": False, "applicable": False, "skipped_reason": skip_msg,
                                   "out_of_service_count": 0, "out_of_service": []}
            _log("数据清洗: " + skip_msg)
    else:
        col.c.record_skip("show aaa server-group summary", "纯 AP 空口体检无指定终端，跳过全局 RADIUS 组检查")
        meta["aaa_servers"] = {"available": False, "applicable": False, "skipped_reason": "纯 AP 体检不适用",
                               "out_of_service_count": 0, "out_of_service": []}

    meta["ap_counters"] = probe_ap_counters(col.c, a.ap)
    meta["ap_gre_system"] = probe_ap_gre_and_system(col.c, a.ap)
    meta["ap_radar_logs"] = probe_ap_radar_logs(col.c, a.ap)
    meta["ap_kickout_logs"] = probe_ap_kickout_logs(col.c, a.ap, vmac)
    meta["ap_assoc_failures"] = probe_ap_assoc_failures(col.c, a.ap, vmac)

    if meta["cluster_health"].get("failed_vlans"):
        _log("WARN Cluster 检出 %d 条与终端 VLAN 相关的失败探针!" % len(meta["cluster_health"]["failed_vlans"]))
    if meta["aaa_servers"].get("out_of_service_count"):
        _log("WARN 终端绑定 AAA 组检出 %d 个 Out-of-Service 服务器!" % meta["aaa_servers"]["out_of_service_count"])
    if meta["ap_radar_logs"].get("count"):
        _log("WARN AP 雷达日志检出 %d 条 DFS 事件!" % meta["ap_radar_logs"]["count"])

    try:
        mon = col.monitor_ap_list(a.ap)
        meta["monitor_ap_list"] = {
            "ts": time.time(), "iso": time.strftime("%Y-%m-%d %H:%M:%S"), "rows": mon}
        _log("monitor ap-list: %d BSS (2.4G+5G 同频审查证据)" % len(mon))
    except ArubaError as e:
        meta["monitor_ap_list"] = {"error": str(e)[:200]}
        _log("WARN monitor ap-list 失败: %s" % str(e)[:150])

    ping_mon = None
    if not getattr(a, "no_ping", False):
        ping_mon = PingMonitor(ac_host=a.host, victim_ip=ctx.get("ip"), interval=2.0)
        ping_mon.start()
        _log("双路延迟探针已启动: AC=%s%s" % (
            a.host, (", 终端=%s" % ctx["ip"]) if ctx.get("ip") else " (仅测有线基线)"))

    fn = os.path.join(a.outdir, "collect_%s.json" % a.tag)
    snaps = []
    prev_ct = None
    cancelled = False
    try:
        for i in range(a.rounds):
            if cancel_event and cancel_event.is_set():
                cancelled = True
                _log("收到中止信号，停止后续采样(已采 %d 轮)" % len(snaps))
                break
            t0 = time.time()
            try:
                s = col.round(a.ap, radios, with_station=not a.no_station, bss=bss,
                              victim_mac=vmac, max_stations=max_stations, prev_ct=prev_ct)
            except Exception as e:
                _log("round %d FAIL %s: %s" % (i, type(e).__name__, str(e)[:200]))
                if a.strict:
                    col.c.logout()
                    return 3
                time.sleep(max(0, a.interval - (time.time() - t0)))
                continue
            s["round"] = i
            prev_ct = s["client_table"]
            snaps.append(s)
            n = len(s["client_table"]["rows"])
            _log("round %d/%d  clients=%d  %.1fs" % (i + 1, a.rounds, n, s["elapsed_s"]))
            if events_fn:
                meta["events"] = list(events_fn())
            with open(fn, "w", encoding="utf-8") as f:
                json.dump({"meta": meta, "snaps": snaps}, f, ensure_ascii=False, indent=1)
            if i < a.rounds - 1:
                rem = max(0.0, a.interval - (time.time() - t0))
                if cancel_event:
                    if cancel_event.wait(rem):
                        cancelled = True
                        _log("收到中止信号，停止后续采样(已采 %d 轮)" % len(snaps))
                        break
                else:
                    time.sleep(rem)
    finally:
        if ping_mon is not None:
            meta["ping_probe"] = ping_mon.stop()
            pp = meta["ping_probe"]
            if pp.get("available"):
                cs = pp.get("client") or {}
                acs = pp.get("ac") or {}
                if pp.get("icmp_blocked"):
                    _log("双路延迟探针完成: AC均值=%sms | 终端 %s 禁 Ping(ICMP 无响应)" % (
                        acs.get("avg_ms"), pp.get("victim_ip")))
                elif cs.get("sent"):
                    _log("双路延迟探针完成: AC均值=%sms(丢包%s%%) | 终端均值=%sms P95=%sms 抖动=%sms 丢包=%s%% (无线附加P95=%sms)" % (
                        acs.get("avg_ms"), acs.get("loss_pct"),
                        cs.get("avg_ms"), cs.get("p95_ms"), cs.get("jitter_ms"),
                        cs.get("loss_pct"), pp.get("wifi_delta_p95_ms")))

    meta["cancelled"] = cancelled
    if events_fn:
        meta["events"] = list(events_fn())
    meta["ap_gre_system_end"] = probe_ap_gre_and_system(col.c, a.ap)
    if vmac:
        try:
            meta["client_evidence_end"] = col.client_evidence(
                a.ap, vmac, user_host=a.user_host, audit_out=uac_audit)
            _log("终端证据(end)与 datapath session(end) 已采集")
        except ArubaError as e:
            meta["client_evidence_end"] = {"error": str(e)[:200]}
            _log("WARN 终端证据(end)失败: %s" % str(e)[:150])
    for rec in col.c.audit_log:
        rec.setdefault("stage", "采集(AAC)")
    all_audit = list(locate_audit) + list(col.c.audit_log) + list(uac_audit)
    meta["command_audit"] = all_audit
    meta["command_summary"] = summarize_command_audit(all_audit)
    with open(fn, "w", encoding="utf-8") as f:
        json.dump({"meta": meta, "snaps": snaps}, f, ensure_ascii=False, indent=1)
    _log("done -> %s (%d snaps%s)" % (fn, len(snaps), ", cancelled" if cancelled else ""))
    col.c.logout()
    return 0 if snaps else 3


def main():
    ap = argparse.ArgumentParser(description="AP 空口与全栈 6 维取证采集器(只读)")
    ap.add_argument("--host", required=True)
    ap.add_argument("--user", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--port", type=int, default=None)
    ap.add_argument("--timeout", type=float, default=30.0)
    ap.add_argument("--verify-tls", action="store_true", default=False)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("aps", help="枚举 AP 与 radio")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_aps)

    p = sub.add_parser("probe", help="单轮采集验证")
    p.add_argument("--ap", required=True)
    p.add_argument("--tag", default="probe")
    p.add_argument("--outdir", default="")
    p.add_argument("--no-station", action="store_true")
    p.add_argument("--victim-mac", default="")
    p.add_argument("--user-host", default="")
    p.set_defaults(fn=cmd_probe)

    p = sub.add_parser("collect", help="多轮全量差分采集")
    p.add_argument("--ap", required=True)
    p.add_argument("--radios", default="")
    p.add_argument("--rounds", type=int, default=12)
    p.add_argument("--interval", type=float, default=6.0)
    p.add_argument("--tag", default="run")
    p.add_argument("--outdir", required=True)
    p.add_argument("--no-station", action="store_true")
    p.add_argument("--no-ping", action="store_true")
    p.add_argument("--max-stations", type=int, default=0)
    p.add_argument("--strict", action="store_true")
    p.add_argument("--victim-mac", default="")
    p.add_argument("--user-host", default="")
    p.set_defaults(fn=cmd_collect)

    a = ap.parse_args()
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
