#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""AP 空口占用与 ArubaOS 8 全栈 6 维专家级只读取证采集器（v4.0.1）。

v4.0.0 Aruba ACMX / TAC 专家级升级（100% 只读 `show` 命令，零配置下发，单条不支持自动降级绝不阻塞）:
  * UAC / AAC 双平面持久会话采集: 用户表、Datapath 会话/用户表、ARP、Role 权限、AAA 状态直连 UAC 采集；
    射频、BSS 转发模式(Tunnel/Bridge/Split)、微突发、双向 MCS/NSS/BW、GRE 隧道直连 AAC 采集。
  * Datapath 双向会话取证 (`show datapath session table <IP>`):
    - 精准剥离局域网广播/组播/NetBIOS/mDNS 背景噪音 `D` 与外部入向扫描拦截，聚焦真实出向业务 ACL 阻断；
    - 配对正反向会话包数 (`Fwd Pkts >= 2` 且 `Rev Pkts == 0`) 实锤真正的上游黑洞/DNS 无回包；
    - 识别 `R` (Captive Portal 强制门户重定向)、`B` (带宽限速合约命中)、`DY` (漫游/状态丢失后 TCP 中途丢弃)。
  * 射频与物理层全量计数器:
    - 同时采集上下行 `Tx + Rx MCS 0..13`、Legacy 速率、空间流 `NSS 1..4`、频宽 `20/40/80/160MHz`；
    - 同时采集 `Last_ACK_SNR` 与 `Last_Rx_SNR`（直接量化 20MHz ACK 与宽频上行数据的信噪比落差）；
    - 采集 `PHY/FCS/CRC/PLCP` 错误帧、干扰占比、信标/管理帧/组播帧与同射频 VAP 挂载密度（SSID 膨胀税）。
  * 新增无需 MM 的 AC 本地射频与漫游历史探针:
    - `show ap arm history ap-name <AP>`（无需 MM 即可取证近期自动调频/调功率原因：Radar/Noise/Interference）
    - `show ap client-match history client-mac <MAC>`（取证 ClientMatch 粘滞踢出/频段引导/11v BTM 拒绝）
    - `show ap association client-mac <MAC>`、`show datapath user`、`show arp`
"""
import argparse
import calendar
import datetime
import json
import os
import re
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from aruba_ro import (ArubaClient, ArubaError, EmptyResponse,  # noqa: E402
                      RawShowRecorder, validate_cli_arg)
from locate import norm_mac, FM_MAP  # noqa: E402

CLIENT_TABLE_REQUIRED = ["MAC", "Tx_Pkts", "Rx_Pkts", "Tx_Rate", "Rx_Rate"]
CLIENT_TABLE_OPTIONAL = ["Tx_Bytes", "Rx_Bytes", "Tx_Retries",
                         "Last_ACK_SNR", "Last_Rx_SNR", "Client health (C/R)",
                         "Idle time", "ESSID", "BSSID", "PS_State", "PHY_Type"]
RADIO_STATS_REQUIRED = ["Tx Frames Transmitted", "Rx Frames Received",
                        "Channel Busy 1s"]
STATION_STATS_REQUIRED = ["Tx Data Bytes", "Rx Data Bytes"]
MONITOR_TABLE_REQUIRED = ["bssid", "band/chan/ch-width/ht-type", "ap-type"]

_MONTHS = {m: i + 1 for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}
IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

# 常见局域网 OS 发现/广播噪音端口：被企业 Role ACL 拦截(D)属安全基线常态，绝不能误报为业务故障
NOISE_PORTS = {
    67, 68, 137, 138, 139, 445, 546, 547, 1900, 3702,
    5351, 5353, 5355, 17500, 57621,
}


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


def to_int(v, default=None):
    if v is None or v == "":
        return default
    try:
        return int(str(v).strip().replace(",", ""))
    except ValueError:
        return default


def parse_primary_chan(chan_str):
    """从 Aruba 信道表示法 ('36E', '149+', '100S', '11', '37E') 提取主信道号与频宽后缀。"""
    s = str(chan_str or "").strip()
    m = re.match(r"^(\d+)([EeSs+\-]*)$", s)
    if not m:
        m2 = re.match(r"^(\d+)", s)
        return (int(m2.group(1)) if m2 else None), ""
    return int(m.group(1)), m.group(2).upper()


def infer_width_from_chan_str(chan_str, explicit_bw=None):
    """根据 Aruba 信道后缀 (E=80MHz, S=160MHz, +/-=40MHz) 或显式带宽字段推断 MHz。"""
    if explicit_bw:
        m = re.search(r"(\d+)", str(explicit_bw))
        if m:
            return int(m.group(1))
    _, suf = parse_primary_chan(chan_str)
    if "S" in suf:
        return 160
    if "E" in suf:
        return 80
    if "+" in suf or "-" in suf:
        return 40
    return 20


def _local_utc_offset_s():
    now = time.time()
    lt = datetime.datetime.fromtimestamp(now)
    ut = datetime.datetime.fromtimestamp(now, datetime.timezone.utc).replace(tzinfo=None)
    return round((lt - ut).total_seconds(), 1)


# ---------------------------------------------------------------------------
# Opportunistic AC 只读辅助探测（v4.0.1 全栈补齐，绝不阻塞主流程）
# ---------------------------------------------------------------------------
def _parse_aruba_clock(text):
    """解析 `show clock` 墙钟为与机器时区无关的伪 UTC 秒与本地 mktime 秒。"""
    if not text:
        return None, None
    m = re.search(
        r"\b(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2})\s+"
        r"(\d{2}):(\d{2}):(\d{2})(?:\s+[A-Za-z0-9_+-]+)?\s+(\d{4})\b", text)
    if m:
        mon, day, hh, mm, ss, yyyy = m.groups()
        tup = (int(yyyy), _MONTHS[mon], int(day), int(hh), int(mm), int(ss), 0, 0, -1)
        try:
            return time.mktime(tup), float(calendar.timegm(tup))
        except (ValueError, OverflowError):
            return None, None
    m2 = re.search(r"\b(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})\b", text)
    if m2:
        yyyy, mo, day, hh, mm, ss = (int(x) for x in m2.groups())
        tup = (yyyy, mo, day, hh, mm, ss, 0, 0, -1)
        try:
            return time.mktime(tup), float(calendar.timegm(tup))
        except (ValueError, OverflowError):
            return None, None
    return None, None


def probe_clock(client):
    local_ts = time.time()
    tz_off = _local_utc_offset_s()
    try:
        r = client.run("show clock")
    except ArubaError as e:
        return {"host": client.host, "error": str(e)[:200],
                "clock_offset_s": 0.0, "collector_tz_offset_s": tz_off}
    texts = [str(x) for x in (r.legend or []) if x]
    for rows in r.tables.values():
        for row in rows:
            if isinstance(row, dict):
                texts.extend(str(v) for v in row.values() if v)
    raw_text = " ".join(texts).strip()
    ac_local_epoch, ac_wall_utc = _parse_aruba_clock(raw_text)
    offset = round(ac_local_epoch - local_ts, 1) if ac_local_epoch is not None else 0.0
    # ac_wall_offset_s = AC 墙钟(按 UTC 解释) - 真实 UTC epoch，供跨时区机器离线回放精确对齐！
    wall_offset = round(ac_wall_utc - local_ts, 1) if ac_wall_utc is not None else tz_off
    return {"host": client.host, "raw": raw_text[:200],
            "ac_epoch": ac_local_epoch, "local_epoch": local_ts,
            "clock_offset_s": offset, "ac_wall_offset_s": wall_offset,
            "collector_tz_offset_s": tz_off,
            "parsed": ac_local_epoch is not None}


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
    max_consec_loss, cur_loss = 0, 0
    for v in vals:
        if v is None:
            cur_loss += 1
            if cur_loss > max_consec_loss:
                max_consec_loss = cur_loss
        else:
            cur_loss = 0
    if not ok:
        return {"sent": sent, "recv": 0, "loss_pct": loss_pct,
                "max_consec_loss": max_consec_loss,
                "min_ms": None, "p50_ms": None, "avg_ms": None,
                "p95_ms": None, "max_ms": None, "jitter_ms": None}
    s = sorted(ok)
    p50 = s[len(s) // 2]
    p95 = s[min(len(s) - 1, max(0, int(round((len(s) - 1) * 0.95))))]
    diffs = [abs(ok[i] - ok[i - 1]) for i in range(1, len(ok))]
    jitter = round(sum(diffs) / len(diffs), 2) if diffs else 0.0
    return {"sent": sent, "recv": recv, "loss_pct": loss_pct,
            "max_consec_loss": max_consec_loss,
            "min_ms": round(s[0], 2), "p50_ms": round(p50, 2),
            "avg_ms": round(sum(ok) / len(ok), 2), "p95_ms": round(p95, 2),
            "max_ms": round(s[-1], 2), "jitter_ms": jitter}


def _tcp_rtt_once(target_ip, ports=(445, 135, 3389, 5353, 80, 443), timeout_s=0.35):
    """Windows 防火墙禁 ICMP 时的无特权 TCP SYN 兜底探测：无论收到 SYN-ACK 还是 RST(ECONNREFUSED) 均可得真实 L3 RTT。"""
    import errno
    import socket
    for port in ports:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout_s)
        t0 = time.time()
        try:
            err = s.connect_ex((target_ip, port))
            rtt = round((time.time() - t0) * 1000.0, 2)
            if err == 0 or err in (errno.ECONNREFUSED, 61, 111, 10061):
                return rtt, port
        except Exception:
            pass
        finally:
            try:
                s.close()
            except Exception:
                pass
    return None, None


class PingMonitor(object):
    """采样窗口内后台双路并发 Ping 探针: AC(有线基线) vs 终端 IP(端到端延迟/抖动/突发连丢)。
    当终端禁 ICMP (如 Windows 防火墙) 时自动尝试轻量 TCP SYN/RST 兜底测 RTT。"""

    def __init__(self, ac_host, victim_ip=None, interval=2.0):
        self.ac_host = ac_host if (ac_host and IPV4_RE.match(str(ac_host))) else None
        self.victim_ip = victim_ip if (victim_ip and IPV4_RE.match(str(victim_ip))) else None
        self.interval = max(1.0, float(interval))
        self._stop = threading.Event()
        self._thread = None
        self.samples = []
        self._icmp_consec_miss = 0
        self._tcp_port = None
        self.client_probe_mode = "icmp"

    def start(self):
        if not self.ac_host and not self.victim_ip:
            return
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _probe_client_once(self):
        if self._tcp_port is not None:
            rtt, _ = _tcp_rtt_once(self.victim_ip, ports=(self._tcp_port,), timeout_s=0.8)
            return rtt
        rtt = _ping_once(self.victim_ip)
        if rtt is not None:
            self._icmp_consec_miss = 0
            return rtt
        self._icmp_consec_miss += 1
        # 连续 2 次 ICMP 无响应时探测一次常见 TCP 端口（若对端回 SYN-ACK 或 RST 即切换 TCP RTT 兜底）
        if self._icmp_consec_miss == 2:
            trtt, tport = _tcp_rtt_once(self.victim_ip)
            if trtt is not None:
                self._tcp_port = tport
                self.client_probe_mode = "tcp"
                return trtt
        return None

    def _run(self):
        while not self._stop.is_set():
            t0 = time.time()
            res = {"ac": None, "cli": None}
            t_ac, t_cli = None, None
            if self.ac_host and self.victim_ip:
                # 并发发出两路探测，消除串行超时导致的 1s 采样时间偏移
                t_ac = threading.Thread(target=lambda: res.__setitem__("ac", _ping_once(self.ac_host)), daemon=True)
                t_cli = threading.Thread(target=lambda: res.__setitem__("cli", self._probe_client_once()), daemon=True)
                t_ac.start()
                t_cli.start()
                t_ac.join(timeout=2.6)
                t_cli.join(timeout=2.6)
            elif self.ac_host:
                res["ac"] = _ping_once(self.ac_host)
            elif self.victim_ip:
                res["cli"] = self._probe_client_once()
            self.samples.append({
                "ts": round(time.time(), 2),
                "iso": time.strftime("%H:%M:%S"),
                "ac_ms": res["ac"], "client_ms": res["cli"],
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
        delta_avg, delta_p95, delta_min = None, None, None
        if cli_s and cli_s["avg_ms"] is not None:
            base_avg = (ac_s["avg_ms"] if (ac_s and ac_s["avg_ms"] is not None) else 0.0)
            base_p95 = (ac_s["p95_ms"] if (ac_s and ac_s["p95_ms"] is not None) else 0.0)
            base_min = (ac_s.get("min_ms") if (ac_s and ac_s.get("min_ms") is not None) else 0.0)
            delta_avg = round(max(0.0, cli_s["avg_ms"] - base_avg), 2)
            delta_p95 = round(max(0.0, cli_s["p95_ms"] - base_p95), 2)
            if cli_s.get("min_ms") is not None:
                delta_min = round(max(0.0, cli_s["min_ms"] - base_min), 2)
        return {
            "available": True, "ac_host": self.ac_host, "victim_ip": self.victim_ip,
            "ac": ac_s, "client": cli_s, "icmp_blocked": icmp_blocked,
            "client_probe_mode": self.client_probe_mode,
            "tcp_fallback_port": self._tcp_port,
            "wifi_delta_min_ms": delta_min,
            "wifi_delta_avg_ms": delta_avg, "wifi_delta_p95_ms": delta_p95,
            "samples": self.samples[-150:],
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
        lines = [l for l in r.text_lines() if mac_l in l.lower() or mac_nodash in l.lower()]
        if rows or lines:
            return {"host": client.host, "rows": rows[:100], "lines": lines[:100],
                    "fallback": False, "note": None}
    except EmptyResponse:
        pass
    except ArubaError as e:
        return {"host": client.host, "rows": [], "lines": [], "error": str(e)[:200]}

    try:
        r2 = client.run("show auth-tracebuf")
        all_rows = _all_rows(r2)
        matched = [x for x in all_rows if match_row(x)]
        all_lines = r2.text_lines()
        matched_lines = [l for l in all_lines if mac_l in l.lower() or mac_nodash in l.lower()]
        note = None
        if not all_rows and not all_lines:
            note = "缓冲区为空(无参 show auth-tracebuf 返回 0 条)"
        elif not matched and not matched_lines:
            note = "缓冲区共 %d 条记录, 未匹配到 %s" % (len(all_rows) + len(all_lines), mac_l)
        return {"host": client.host, "rows": matched[:100], "lines": matched_lines[:100],
                "fallback": True, "total_scanned": len(all_rows), "note": note}
    except EmptyResponse:
        return {"host": client.host, "rows": [], "lines": [], "fallback": True,
                "note": "带 mac 与无参 show auth-tracebuf 均返回 0 字节"}
    except ArubaError as e:
        return {"host": client.host, "rows": [], "lines": [], "fallback": True, "error": str(e)[:200]}


def probe_user_log(client, mac):
    """单终端认证 / 4-Way Handshake / Role 变更历史流水: show user-table mac <MAC> log。"""
    try:
        r = client.run("show user-table mac %s log" % mac)
    except EmptyResponse:
        return {"host": client.host, "available": False, "rows": [], "lines": [], "note": "0 字节响应"}
    except ArubaError as e:
        return {"host": client.host, "available": False, "rows": [], "lines": [], "error": str(e)[:200]}
    rows = _all_rows(r)
    lines = r.text_lines()
    return {"host": client.host, "available": True, "rows": rows[:80], "lines": lines[:80]}


# 匹配 AOS8 datapath session 纯文本行（无表头兜底），严格要求 Flags 为纯字母（绝不把末尾数字 CPU ID 误识为 Flags！）
DP_FULL_RE = re.compile(
    r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+(\d{1,3}(?:\.\d{1,3}){3})\s+"
    r"(\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s+\S+\s+\d+\s+\d+\s+"
    r"(?:tunnel\s+\d+|\S+)\s+[0-9a-fA-F]+\s+"
    r"(\d+)\s+(\d+)(?:\s+([A-Za-z]+))?(?:\s+\d+)?\s*$")
DP_SIMPLE_RE = re.compile(
    r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+(\d{1,3}(?:\.\d{1,3}){3})\s+"
    r"(\d+)\s+(\d+)\s+(\d+)\s+.*?\s+([A-Za-z]+)(?:\s+\d+)?\s*$")


def _parse_fixed_width_dp_lines(lines, filter_ip=None):
    """基于 AOS 8.x `---` 分隔行精确列宽切分 `show datapath session table`，
    完美兼容 `tunnel 23` 双词列、十六进制 TAge、空 Flags 列以及 AOS 8.13 新增的末尾 `CPU ID` 列！"""
    raw_list = [str(x) for x in (lines or [])]
    sep_idx = None
    for idx, ln in enumerate(raw_list):
        s = ln.strip()
        if idx >= 1 and s.startswith("-----") and re.match(r"^[\-\s]+$", s):
            hdr = raw_list[idx - 1]
            if "Source IP" in hdr and "Destination IP" in hdr and "Flags" in hdr:
                sep_idx = idx
                break
    if sep_idx is None:
        return None

    hdr_line = raw_list[sep_idx - 1]
    sep_line = raw_list[sep_idx]
    spans = [(m.start(), m.end()) for m in re.finditer(r"-+", sep_line)]
    col_map = {}
    for st, ed in spans:
        cname = hdr_line[st:ed].strip().lower()
        col_map[cname] = (st, ed)

    def _slice(row_s, key_aliases, to_end_if_last=False):
        for ka in key_aliases:
            if ka in col_map:
                st, ed = col_map[ka]
                if st >= len(row_s):
                    return ""
                return (row_s[st:] if to_end_if_last else row_s[st:min(ed, len(row_s))]).strip()
        return ""

    has_cpu_col = any("cpu" in k for k in col_map)
    parsed = []
    for ln in raw_list[sep_idx + 1:]:
        s_trim = ln.strip()
        if not s_trim or not re.match(r"^\d{1,3}\.\d{1,3}\.", s_trim):
            continue
        src = _slice(ln, ("source ip or mac", "source ip"))
        dst = _slice(ln, ("destination ip",))
        if not (IPV4_RE.match(src) and IPV4_RE.match(dst)):
            continue
        if filter_ip and filter_ip not in (src, dst):
            continue
        prot = _slice(ln, ("prot", "proto"))
        sport = _slice(ln, ("sport",))
        dport = _slice(ln, ("dport",))
        cntr = _slice(ln, ("cntr",))
        age = _slice(ln, ("age",))
        tage = _slice(ln, ("tage",))
        dest = _slice(ln, ("destination",))
        pkts = _slice(ln, ("packets", "pkts"))
        bts = _slice(ln, ("bytes",))
        flags = _slice(ln, ("flags",), to_end_if_last=not has_cpu_col)
        # 防御超宽数字右移挤压列边界：Flags 只保留字母标志字符
        flags = re.sub(r"[^A-Za-z]", "", flags)
        parsed.append({
            "Source IP": src, "Destination IP": dst, "Prot": prot,
            "SPort": sport, "DPort": dport, "Cntr": cntr,
            "Age": age, "TAge": tage, "Destination": dest,
            "Pkts": pkts, "Bytes": bts, "Flags": flags,
        })
    return parsed


def _parse_dp_text_lines(lines, filter_ip=None):
    fw = _parse_fixed_width_dp_lines(lines, filter_ip=filter_ip)
    if fw is not None:
        return fw
    out = []
    for raw in lines or []:
        line = str(raw).strip()
        m = DP_FULL_RE.match(line)
        if m:
            src, dst, prot, sport, dport, cntr, pkts, bts, flags = m.groups()
            if filter_ip and filter_ip not in (src, dst):
                continue
            out.append({
                "Source IP": src, "Destination IP": dst, "Prot": prot,
                "SPort": sport, "DPort": dport, "Cntr": cntr,
                "Pkts": pkts, "Bytes": bts,
                "Flags": flags or "",
            })
            continue
        m2 = DP_SIMPLE_RE.match(line)
        if m2:
            src, dst, prot, sport, dport, flags = m2.groups()
            if filter_ip and filter_ip not in (src, dst):
                continue
            out.append({
                "Source IP": src, "Destination IP": dst, "Prot": prot,
                "SPort": sport, "DPort": dport, "Flags": flags,
            })
    return out


def _is_bcast_or_mcast_or_linklocal(ip):
    if not ip or not IPV4_RE.match(ip):
        return False
    parts = [int(x) for x in ip.split(".")]
    if ip == "255.255.255.255" or parts[3] == 255:
        return True
    if 224 <= parts[0] <= 239:
        return True
    if parts[0] == 169 and parts[1] == 254:
        return True
    return False


def _is_background_noise_flow(src, dst, prot, sport, dport):
    """识别局域网广播/组播/mDNS/NetBIOS/SSDP 等背景噪音会话（企业 ACL 默认拦截属常态）。"""
    if _is_bcast_or_mcast_or_linklocal(dst) or _is_bcast_or_mcast_or_linklocal(src):
        return True
    dp = to_int(dport, -1)
    sp = to_int(sport, -1)
    if dp in NOISE_PORTS or sp in NOISE_PORTS:
        return True
    return False


def classify_datapath_rows(rows, client_ip):
    """AOS8 有状态会话表专家级分类:
    1) 剥离广播/组播/NetBIOS/mDNS 背景噪音 D 与外部入向扫描拦截，提取真实出向业务 ACL 阻断 (business_deny);
    2) 配对正反向五元组包数 (Fwd Pkts >= 2 且 Rev Pkts == 0) 提取真正的上游无回包黑洞 (unanswered);
    3) 提取 R (Captive Portal 重定向)、B (带宽合约限速)、Y (TCP No-SYN 中途建流) 与 DY (状态丢失阻断)。
    """
    all_deny, biz_deny, noise_deny, inbound_deny = [], [], [], []
    nosyn_rows, nosyn_drop_rows = [], []
    redirect_rows, bw_rows = [], []
    flow_snapshots = []
    flow_map = {}
    total_dl_bytes, total_ul_bytes = 0, 0
    total_dl_pkts, total_ul_pkts = 0, 0

    for x in rows or []:
        src = str(x.get("Source IP") or x.get("src") or "").strip()
        dst = str(x.get("Destination IP") or x.get("dst") or "").strip()
        prot = str(x.get("Prot") or x.get("Proto") or x.get("prot") or "").strip()
        sport = str(x.get("SPort") or x.get("sport") or "").strip()
        dport = str(x.get("DPort") or x.get("dport") or "").strip()
        pkts = to_int(x.get("Pkts") if x.get("Pkts") is not None else x.get("Packets") if x.get("Packets") is not None else x.get("pkts"))
        bts = to_int(x.get("Bytes") if x.get("Bytes") is not None else x.get("bytes"))
        age = to_int(x.get("Age") if x.get("Age") is not None else x.get("age"))
        tage = str(x.get("TAge") or x.get("tage") or "").strip()
        cntr = str(x.get("Cntr") or x.get("cntr") or "").strip()
        flags = str(x.get("Flags") or x.get("flags") or "").strip()
        flag_set = set(flags)
        is_noise = _is_background_noise_flow(src, dst, prot, sport, dport)
        direction = "other"
        if client_ip:
            if dst == client_ip and src != client_ip:
                direction = "dl"
            elif src == client_ip and dst != client_ip:
                direction = "ul"
        compact = {
            "src": src, "dst": dst, "prot": prot,
            "sport": sport, "dport": dport,
            "pkts": pkts, "bytes": bts, "flags": flags,
            "noise": is_noise, "dir": direction,
        }
        if age is not None:
            compact["age"] = age
        if tage:
            compact["tage"] = tage

        if not is_noise and (pkts is not None or bts is not None):
            flow_snapshots.append(compact)
            p_val = pkts or 0
            b_val = bts or 0
            if direction == "dl":
                total_dl_pkts += p_val
                total_dl_bytes += b_val
            elif direction == "ul":
                total_ul_pkts += p_val
                total_ul_bytes += b_val

        if "R" in flag_set:
            redirect_rows.append(compact)
        # 注意 AOS 8.13 session Flags 中 'B' 代表 Permanent 永久会话，真正的带宽合约命中体现在 Cntr 列非 0/0
        if (cntr and cntr not in ("0/0", "0", "-")) or ("B" in flag_set and not cntr):
            bw_rows.append(compact)
        if "D" in flag_set:
            all_deny.append(compact)
            if "Y" in flag_set:
                nosyn_drop_rows.append(compact)
            if is_noise:
                noise_deny.append(compact)
            elif client_ip and dst == client_ip and src != client_ip and "C" in flag_set:
                # 外部主机主动向终端发起连接被防火墙保护性拦截，并非终端业务受阻
                inbound_deny.append(compact)
            else:
                biz_deny.append(compact)
        if "Y" in flag_set and prot.lower() in ("6", "tcp"):
            nosyn_rows.append(compact)

        # 建立双向五元组索引以核验上游真实回包 (Client <-> Peer)
        if client_ip and (src == client_ip or dst == client_ip) and not is_noise:
            if src == client_ip:
                fkey = (dst, prot, sport, dport)
                entry = flow_map.setdefault(fkey, {"fwd": None, "rev": None})
                entry["fwd"] = compact
            else:
                fkey = (src, prot, dport, sport)
                entry = flow_map.setdefault(fkey, {"fwd": None, "rev": None})
                entry["rev"] = compact

    unanswered, dns_unanswered = [], []
    for (peer_ip, prot, cport, pport), pair in flow_map.items():
        fwd = pair.get("fwd")
        rev = pair.get("rev")
        if not fwd:
            continue
        fflags = set(fwd.get("flags") or "")
        if "D" in fflags or "R" in fflags or "U" in fflags:
            continue
        fpkts = fwd.get("pkts")
        rpkts = rev.get("pkts") if rev else None
        # 当客户端已发出 >=2 个数据包(含重传 SYN / DNS 重试 / 游戏探测)，且存在反向表项但 0 包（或无回包记录且有包计数）
        if fpkts is not None and fpkts >= 2 and (
                (rev is not None and (rpkts or 0) == 0)
                or (rev is None and "C" in fflags and ("F" in fflags or to_int(pport) == 53))):
            rec = dict(fwd)
            rec["rev_pkts"] = rpkts if rpkts is not None else 0
            unanswered.append(rec)
            if to_int(pport) == 53:
                dns_unanswered.append(rec)

    flow_snapshots.sort(key=lambda r: (r.get("bytes") or 0, r.get("pkts") or 0), reverse=True)
    return {
        "total_sessions": len(rows or []),
        "total_dl_bytes": total_dl_bytes,
        "total_ul_bytes": total_ul_bytes,
        "total_dl_pkts": total_dl_pkts,
        "total_ul_pkts": total_ul_pkts,
        "flow_snapshots": flow_snapshots[:200],
        "top_flows": flow_snapshots[:15],
        "deny_count": len(all_deny),
        "deny_samples": (biz_deny + inbound_deny + noise_deny)[:25],
        "business_deny_count": len(biz_deny),
        "business_deny_samples": biz_deny[:25],
        "noise_deny_count": len(noise_deny),
        "inbound_deny_count": len(inbound_deny),
        "nosyn_count": len(nosyn_rows),
        "nosyn_samples": nosyn_rows[:25],
        "nosyn_drop_count": len(nosyn_drop_rows),
        "unanswered_count": len(unanswered),
        "unanswered_samples": unanswered[:25],
        "dns_unanswered_count": len(dns_unanswered),
        "redirect_count": len(redirect_rows),
        "redirect_samples": redirect_rows[:15],
        "bw_policed_count": len(bw_rows),
        "bw_policed_samples": bw_rows[:15],
    }


def probe_global_datapath_sessions(client):
    """采集控制器全局 `show datapath session` 快照（失败时回退 `show datapath session table`）。"""
    rows, raw_lines = [], []
    used_cmd = "show datapath session"
    t0 = time.time()
    try:
        r = client.run(used_cmd)
        rows = _all_rows(r)
        raw_lines = r.text_lines()
        if not rows and raw_lines:
            rows = _parse_dp_text_lines(raw_lines)
    except ArubaError:
        try:
            used_cmd = "show datapath session table"
            r = client.run(used_cmd)
            rows = _all_rows(r)
            raw_lines = r.text_lines()
            if not rows and raw_lines:
                rows = _parse_dp_text_lines(raw_lines)
        except ArubaError as e:
            return {"host": client.host, "cmd": used_cmd, "ts": time.time(),
                    "iso": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "available": False, "error": str(e)[:200], "flows": []}

    elapsed_s = round(time.time() - t0, 2)
    flows = []
    for x in rows or []:
        src = str(x.get("Source IP") or x.get("src") or "").strip()
        dst = str(x.get("Destination IP") or x.get("dst") or "").strip()
        if not (src and dst):
            continue
        prot = str(x.get("Prot") or x.get("Proto") or x.get("prot") or "").strip()
        sport = str(x.get("SPort") or x.get("sport") or "").strip()
        dport = str(x.get("DPort") or x.get("dport") or "").strip()
        if _is_background_noise_flow(src, dst, prot, sport, dport):
            continue
        pkts = to_int(x.get("Pkts") if x.get("Pkts") is not None else x.get("Packets") if x.get("Packets") is not None else x.get("pkts")) or 0
        bts = to_int(x.get("Bytes") if x.get("Bytes") is not None else x.get("bytes")) or 0
        if pkts <= 0 and bts <= 0:
            continue
        flags = str(x.get("Flags") or x.get("flags") or "").strip()
        dest = str(x.get("Destination") or x.get("dest") or "").strip()
        # 紧凑数组节省体积: [src, dst, prot, sport, dport, pkts, bytes, flags, dest]
        flows.append([src, dst, prot, sport, dport, pkts, bts, flags, dest])

    return {
        "host": client.host,
        "cmd": used_cmd,
        "ts": time.time(),
        "iso": time.strftime("%Y-%m-%d %H:%M:%S"),
        "elapsed_s": elapsed_s,
        "available": True,
        "total_sessions": len(rows or []),
        "nonzero_flows": len(flows),
        "flows": flows,
    }


def probe_global_user_map(client):
    """采集控制器 `show user-table` 建立 IP -> 终端上下文映射表，用于全局 session 归因。"""
    umap = {}
    try:
        r = client.run("show user-table")
        for row in _all_rows(r):
            if not isinstance(row, dict):
                continue
            ip = str(row.get("IP") or "").strip()
            mac = norm_mac(row.get("MAC") or "") if row.get("MAC") else ""
            if not ip or not IPV4_RE.match(ip) or ip == "0.0.0.0":
                continue
            essid_raw = str(row.get("Essid/Bssid/Phy") or "").strip()
            essid = essid_raw.split("/")[0] if essid_raw else ""
            umap[ip] = {
                "mac": mac or None,
                "name": str(row.get("Name") or "").strip() or None,
                "hostname": str(row.get("Host Name") or "").strip() or None,
                "ap_name": str(row.get("AP name") or "").strip() or None,
                "essid": essid or None,
                "role": str(row.get("Role") or "").strip() or None,
                "forward_mode": str(row.get("Forward mode") or "").strip() or None,
                "user_type": str(row.get("User Type") or "").strip() or None,
            }
    except ArubaError:
        pass
    return umap


def collect_global_datapath_series(client, rounds=5, interval=5.0,
                                   cancel_event=None, logger=None):
    """执行全局 `show datapath session` 多轮增量采样（默认 5 次，间隔 5s）。"""
    _log = logger or log
    samples = []
    for idx in range(rounds):
        if cancel_event and cancel_event.is_set():
            _log("全局 datapath 采样收到中止信号（已采 %d/%d）" % (len(samples), rounds))
            break
        t0 = time.time()
        snap = probe_global_datapath_sessions(client)
        snap["seq"] = idx + 1
        samples.append(snap)
        if snap.get("available"):
            _log("global datapath(%d/%d): 总会话=%d 活跃流=%d  %.1fs" % (
                idx + 1, rounds, snap.get("total_sessions", 0),
                snap.get("nonzero_flows", 0), snap.get("elapsed_s", 0.0)))
        else:
            _log("WARN global datapath(%d/%d) 失败: %s" % (
                idx + 1, rounds, snap.get("error") or "unknown"))
            break
        if idx < rounds - 1:
            rem = max(0.0, float(interval) - (time.time() - t0))
            if cancel_event:
                if cancel_event.wait(rem):
                    _log("全局 datapath 采样收到中止信号（已采 %d/%d）" % (len(samples), rounds))
                    break
            elif rem > 0:
                time.sleep(rem)
    return samples


def probe_datapath_sessions(client, ip):
    """AOS8 有状态防火墙会话表: 双向回包核验 + 业务/噪音 ACL D 分离 + R/B/Y 标志解码。"""
    if not ip or not IPV4_RE.match(ip) or ip == "0.0.0.0":
        return {"available": False, "note": "无有效 IPv4，跳过 datapath session 探测"}
    rows, raw_lines = [], []
    used_cmd = "show datapath session table %s" % ip
    try:
        r = client.run(used_cmd)
        rows = _all_rows(r)
        raw_lines = r.text_lines()
        if not rows and raw_lines:
            rows = _parse_dp_text_lines(raw_lines, filter_ip=ip)
    except ArubaError:
        try:
            used_cmd = "show datapath session"
            r = client.run(used_cmd)
            rows = [x for x in _all_rows(r)
                    if ip in (str(x.get("Source IP") or ""), str(x.get("Destination IP") or ""))]
            raw_lines = r.text_lines()
            if not rows and raw_lines:
                rows = _parse_dp_text_lines(raw_lines, filter_ip=ip)
        except ArubaError as e:
            return {"host": client.host, "ip": ip, "available": False, "error": str(e)[:200]}

    classified = classify_datapath_rows(rows, ip)
    out = {"host": client.host, "ip": ip, "cmd": used_cmd, "ts": time.time(), "available": True}
    out.update(classified)
    if not rows and raw_lines:
        out["raw_sample"] = raw_lines[:8]
    return out


def probe_datapath_user_and_arp(client, ip=None, mac=None):
    """探测 UAC 数据面用户状态 (`show datapath user`) 与三层 ARP 表项 (`show arp`)。
    兼容 AOS 8.13 `show datapath user table <IP>` 返回 0 字节而 `show datapath user` 返回纯文本表行的行为。"""
    out = {"host": client.host, "dp_user": {"available": False}, "arp": {"available": False}}
    if ip and IPV4_RE.match(ip) and ip != "0.0.0.0":
        dp_rows, dp_lines, dp_err = [], [], None
        for dcmd in ("show datapath user", "show datapath user table"):
            try:
                r = client.run(dcmd)
                dp_rows = [x for x in _all_rows(r)
                           if ip in json.dumps(x, ensure_ascii=False)
                           or (mac and mac.lower() in json.dumps(x, ensure_ascii=False).lower())]
                dp_lines = [l for l in r.text_lines()
                            if ip in l or (mac and mac.lower() in l.lower())]
                parsed_entries = []
                for ln in dp_lines:
                    # 示例: 192.0.2.50  aa:bb:cc:dd:ee:ff  88/ 0/0  0/0  3  10017  0  97/65535  0  ED
                    m_du = re.match(
                        r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F:]{17})\s+"
                        r"(\S+(?:\s*\S+/\S+)?)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\d+)\s+(\S+)\s+\S+\s*([A-Za-z]*)\s*$",
                        ln)
                    if m_du:
                        u_ip, u_mac, u_acl, u_cntr, u_loc, u_tnl, u_age, u_sess, u_flg = m_du.groups()
                        parsed_entries.append({
                            "ip": u_ip, "mac": u_mac.lower(), "acls": u_acl.strip(),
                            "contract": u_cntr, "location": u_loc, "tunnel_id": u_tnl,
                            "age": to_int(u_age), "sessions": u_sess, "flags": u_flg,
                            "ptk_missing": "K" in (u_flg or ""),
                            "inactive": "C" in (u_flg or ""),
                            "l2_enforced": "E" in (u_flg or ""),
                        })
                out["dp_user"] = {
                    "available": True, "cmd": dcmd,
                    "matched": bool(dp_rows or dp_lines),
                    "rows": (parsed_entries or dp_rows)[:10],
                    "lines": dp_lines[:10],
                }
                dp_err = None
                break
            except ArubaError as e:
                dp_err = str(e)[:140]
        if not out["dp_user"].get("available") and dp_err:
            out["dp_user"] = {"available": False, "error": dp_err}
        try:
            ra = client.run("show arp")
            arows = [x for x in _all_rows(ra)
                     if ip in json.dumps(x, ensure_ascii=False)
                     or (mac and mac.lower() in json.dumps(x, ensure_ascii=False).lower())]
            alines = [l for l in ra.text_lines()
                      if ip in l or (mac and mac.lower() in l.lower())]
            out["arp"] = {"available": True, "matched": bool(arows or alines),
                          "rows": arows[:10], "lines": alines[:10]}
        except ArubaError as e:
            out["arp"] = {"available": False, "error": str(e)[:140]}
    return out


def probe_ap_arm_history(client, ap):
    """无需 MM，直接从控制器提取该 AP 的 ARM/AirMatch 本地信道与功率调整历史（含 Radar/Noise/Interference 原因）。
    仅将真实的信道变更（Old Channel != New Channel 且排除 Old=0 开机初始化）归入 channel_events。"""
    try:
        safe_ap = validate_cli_arg(ap, "AP名称", allow_space=True)
        r = client.run("show ap arm history ap-name %s" % safe_ap)
    except EmptyResponse:
        return {"host": client.host, "available": False, "rows": [], "channel_events": [],
                "power_events": [], "note": "0 字节响应"}
    except ArubaError as e:
        return {"host": client.host, "available": False, "rows": [], "channel_events": [],
                "power_events": [], "error": str(e)[:160]}
    rows = _all_rows(r)
    lines = r.text_lines()
    chan_events = []
    power_events = []
    for x in rows:
        if not isinstance(x, dict):
            continue
        old_ch = str(x.get("Old Channel") or x.get("Old Ch") or "").strip()
        new_ch = str(x.get("New Channel") or x.get("New Ch") or "").strip()
        old_pw = str(x.get("Old Power") or "").strip()
        new_pw = str(x.get("New Power") or "").strip()
        reason = str(x.get("Reason") or "").strip()
        # 排除 Old Channel == "0" 或空值（AP 启动初始分配 Random）
        if old_ch and new_ch and old_ch != "0" and old_ch != new_ch:
            chan_events.append(x)
        elif old_pw and new_pw and old_pw != "0" and old_pw != new_pw:
            power_events.append(x)
        elif not old_ch and not new_ch and re.search(r"radar|interfer|noise|err", reason, re.I):
            chan_events.append(x)
    return {"host": client.host, "available": True, "total": len(rows),
            "rows": rows[:25], "channel_events": chan_events[:15],
            "power_events": power_events[:15], "lines": lines[:20]}


def probe_radio_summary(client, ap):
    """轻量单次查询 `show ap radio-summary`，提取目标 AP 各射频的 NF/U/I 与 TD/TM/TC（Data/Mgmt/Ctrl 帧空口占比），
    作为管理帧空口税交叉验证与 radio-stats advanced 键名漂移时的低开销兜底。"""
    try:
        r = client.run("show ap radio-summary")
    except EmptyResponse:
        return {"host": client.host, "available": False, "radios": [], "note": "0 字节响应"}
    except ArubaError as e:
        return {"host": client.host, "available": False, "radios": [], "error": str(e)[:160]}
    ap_l = (ap or "").strip().lower()
    matched = []
    for row in _all_rows(r):
        if not isinstance(row, dict):
            continue
        name = str(row.get("Name") or row.get("AP Name") or "").strip()
        if ap_l and name.lower() != ap_l:
            continue
        band = str(row.get("Band") or "").strip()
        mode = str(row.get("Mode") or "").strip()
        nf_u_i = str(row.get("NF/U/I") or "").strip()
        nf, util, intf = None, None, None
        parts = [p.strip() for p in nf_u_i.split("/")]
        if len(parts) >= 3:
            try:
                nf = -abs(int(parts[0]))
            except ValueError:
                pass
            try:
                util = int(parts[1])
            except ValueError:
                pass
            try:
                intf = int(parts[2])
            except ValueError:
                pass

        def _parse_slots(val):
            out = []
            for p in str(val or "").split("/"):
                p = p.strip()
                if p.isdigit():
                    out.append(int(p))
            return out

        td = _parse_slots(row.get("TD"))
        tm = _parse_slots(row.get("TM"))
        tc = _parse_slots(row.get("TC"))
        matched.append({
            "band": band, "mode": mode, "eirp_max": row.get("EIRP/MaxEIRP"),
            "noise_floor": nf, "util_pct": util, "interference_pct": intf,
            "td_slots": td, "tm_slots": tm, "tc_slots": tc,
            "td_avg": round(sum(td) / len(td), 1) if td else None,
            "tm_avg": round(sum(tm) / len(tm), 1) if tm else None,
            "tc_avg": round(sum(tc) / len(tc), 1) if tc else None,
        })
    return {"host": client.host, "available": bool(matched), "radios": matched}


def probe_client_match_history(client, mac):
    """提取 ClientMatch 对该终端的粘滞引导、频段切换、负载均衡及 802.11v BTM 响应历史。
    兼容 `show ap arm client-match history` 与 `show ap client-match history`，并自动识别 MM 专属指令提示。"""
    if not mac:
        return {"available": False}
    mm_note = None
    for cmd in ("show ap arm client-match history client-mac %s" % mac,
                "show ap client-match history client-mac %s" % mac,
                "show ap debug client-match history client-mac %s" % mac):
        try:
            r = client.run(cmd)
            raw_lines = r.text_lines()
            if any("needs to be executed on mm" in str(l).lower() for l in raw_lines):
                mm_note = "AOS8 受管架构下该命令需在 MM (Mobility Conductor) 执行"
                break
            rows = _all_rows(r)
            lines = [l for l in raw_lines
                     if (mac.lower() in l.lower() or "steer" in l.lower())
                     and "needs to be executed on mm" not in l.lower()]
            return {"host": client.host, "available": True, "cmd": cmd,
                    "rows": rows[:25], "lines": lines[:25]}
        except EmptyResponse:
            continue
        except ArubaError:
            continue
    return {"host": client.host, "available": False, "mm_required": bool(mm_note),
            "note": mm_note, "rows": [], "lines": []}


_ASSOC_FLAG_LABELS = {
    "W": "WMM", "K": "802.11k", "V": "802.11v(BTM)", "R": "802.11r(FT)",
    "w": "802.11w(PMF)", "B": "Band-Steerable", "M": "MU-Beamformee",
    "U": "UL-MU-MIMO", "S": "WPA3-SAE", "O": "OWE", "E": "802.1X-Enterprise",
    "T": "iTWT", "t": "bTWT", "m": "MBO",
}
_BSS_FLAG_LABELS = {
    "K": "802.11k", "r": "802.11r(FT)", "W": "802.11w(PMF)", "3": "WPA3",
    "M": "WPA3-SAE-Transition", "z": "WPA3-CCM128", "Z": "WPA3-CCM128-Transition",
    "O": "OWE-Transition", "E": "OWE", "T": "iTWT", "t": "bTWT", "m": "MBO",
}


def _parse_phy_spec(phy_s):
    """解析 Aruba association `phy` / `phy_cap` (如 '5GHz-VHT-80sgi-2ss' / '5GHz-HE-160-2ss-VM')。"""
    s = str(phy_s or "").strip()
    if not s:
        return {}
    gen = ("Wi-Fi 7(EHT)" if "EHT" in s.upper()
           else "Wi-Fi 6(HE)" if "HE" in s.upper()
           else "Wi-Fi 5(VHT)" if "VHT" in s.upper()
           else "Wi-Fi 4(HT)" if "HT" in s.upper() else "Legacy(a/b/g)")
    m_bw = re.search(r"(?:^|-)(\d{2,3})(?:p80|sgi|MHz|-|$)", s, re.I)
    m_ss = re.search(r"(\d)ss\b", s, re.I)
    return {
        "raw": s,
        "gen": gen,
        "width_mhz": int(m_bw.group(1)) if m_bw else None,
        "nss": int(m_ss.group(1)) if m_ss else None,
    }


def probe_ap_association(client, ap, mac):
    """提取终端 802.11 关联协商详情 (`Association Table` + 信道/客户端瞬时错误率 `Stats`)：
    严格分离 `Association Table` 与 `<MAC>-<BSSID> Stats`，对比 `phy` (当前运行能力) vs `phy_cap` (网卡最大能力)！"""
    if not mac:
        return {"available": False}

    def _build_assoc_result(res):
        arows = _ghost_filter(res.table("Association Table", required=False))
        ml = mac.lower()
        if arows:
            matched = [
                x for x in arows
                if str(x.get("mac") or "").strip().lower() == ml
                or (not x.get("mac") and ml in json.dumps(x, ensure_ascii=False).lower())
            ]
            # 严格校验 MAC 匹配：绝不把同 AP 其他客户端的关联行错挂给目标终端！
            arows = matched
        if not arows:
            for tname, trows in res.tables.items():
                if str(tname).strip().lower().endswith("stats"):
                    continue
                cand = [
                    x for x in _ghost_filter(trows)
                    if str(x.get("mac") or "").strip().lower() == ml
                    or (not x.get("mac") and ml in json.dumps(x, ensure_ascii=False).lower())
                ]
                if cand:
                    arows = cand
                    break
        stats_kv = res.kv()
        if not arows:
            return None
        a0 = arows[0] if arows else {}
        flags_raw = str(a0.get("Flags") or "").strip()
        decoded_flags = [lbl for ch, lbl in _ASSOC_FLAG_LABELS.items() if ch in flags_raw]
        op_phy = _parse_phy_spec(a0.get("phy"))
        cap_phy = _parse_phy_spec(a0.get("phy_cap"))
        nss_degraded = bool(
            op_phy.get("nss") and cap_phy.get("nss") and op_phy["nss"] < cap_phy["nss"]
        )
        return {
            "host": client.host, "available": True,
            "assoc_row": a0,
            "rows": arows[:5],
            "flags": flags_raw,
            "capabilities": decoded_flags,
            "operational_phy": op_phy,
            "max_capable_phy": cap_phy,
            "nss_degraded": nss_degraded,
            "vlan_id": str(a0.get("vlan-id") or "").strip() or None,
            "tunnel_id": a0.get("tunnel-id"),
            "listen_interval": to_int(a0.get("l-int")),
            "num_assoc": to_int(a0.get("num assoc")),
            "band_steer_moves": a0.get("Band steer moves (T/S)"),
            "stats_kv": {k: v for k, v in stats_kv.items() if not str(k).startswith("---")},
            "legend": res.text_lines()[:8],
        }

    try:
        r = client.run("show ap association client-mac %s" % mac)
        parsed = _build_assoc_result(r)
        if parsed:
            return parsed
    except ArubaError:
        pass
    try:
        safe_ap = validate_cli_arg(ap, "AP名称", allow_space=True)
        r2 = client.run("show ap association ap-name %s" % safe_ap)
        parsed2 = _build_assoc_result(r2)
        if parsed2:
            return parsed2
        return {"host": client.host, "available": False, "rows": []}
    except ArubaError as e:
        return {"host": client.host, "available": False, "error": str(e)[:160]}


def parse_client_info_text(raw_text):
    """解析 AOS 8.x `show ap debug client-info client-mac <MAC>`（Broadcom/AP 驱动 `wl sta_info` 输出）：
    严格提取单终端驱动层实时 MCS/NSS/BW/GI、逐天线 RSSI/底噪、累计重传/重传耗尽丢包、11k/11v 及 IE Vendor OUI。"""
    txt = str(raw_text or "")
    if not txt.strip():
        return {"available": False}

    def _m_int(pat):
        m = re.search(pat, txt, re.I)
        return int(m.group(1)) if m else None

    def _m_str(pat):
        m = re.search(pat, txt, re.I)
        return m.group(1).strip() if m else None

    def _parse_nrate(section_key):
        m = re.search(r"^\s*%s\s*\n\s*([^\n]+)" % re.escape(section_key), txt, re.I | re.M)
        if not m:
            return {}
        line = m.group(1).strip()
        out = {"raw": line}
        mm = re.search(r"\b(he|vht|ht|eht)\s+mcs\s+(\d+)", line, re.I)
        if mm:
            out["phy_mode"] = mm.group(1).upper()
            out["mcs"] = int(mm.group(2))
        mn = re.search(r"\bNss\s+(\d+)", line, re.I)
        if mn:
            out["nss"] = int(mn.group(1))
        mb = re.search(r"\bbw(\d+)", line, re.I)
        if mb:
            out["bw_mhz"] = int(mb.group(1))
        mg = re.search(r"\bGI\s+([\d.]+us)", line, re.I)
        if mg:
            out["gi"] = mg.group(1)
        return out

    def _parse_ant_vals(label):
        m = re.search(r"%s\s*:\s*([-\d\s]+)" % re.escape(label), txt, re.I)
        if not m:
            return []
        vals = []
        for tok in m.group(1).split():
            try:
                v = int(tok)
                if v != 0:  # 2x2 AP 未装配的第 3/4 天线链固定为 0，过滤哨兵
                    vals.append(v)
            except ValueError:
                pass
        return vals

    flags_raw = _m_str(r"flags\s+0x[0-9a-f]+\s*:\s*([^\n]+)") or ""
    flags_list = [f.strip() for f in flags_raw.split() if f.strip()]

    omi_line = _m_str(r"OMI\s+0x[0-9a-f]+\s*:\s*([^\n]+)") or ""
    omi = {"raw": omi_line} if omi_line else {}
    if omi_line:
        mw = re.search(r"(\d+)\s*Mhz", omi_line, re.I)
        mr = re.search(r"rx\s*=\s*(\d+)ss", omi_line, re.I)
        mt = re.search(r"tx\s*=\s*(\d+)ss", omi_line, re.I)
        if mw:
            omi["width_mhz"] = int(mw.group(1))
        if mr:
            omi["rx_nss"] = int(mr.group(1))
        if mt:
            omi["tx_nss"] = int(mt.group(1))

    # WNM (802.11v) 与 RRM (802.11k)
    wnm_bss_transition = None
    wm = re.search(r"^\s*wnm\s*\n\s*([^\n]+)", txt, re.I | re.M)
    if wm:
        wline = wm.group(1)
        if re.search(r"BSS-?Transition", wline, re.I):
            wnm_bss_transition = True
        elif re.match(r"^0x0\b", wline.strip(), re.I):
            wnm_bss_transition = False

    rrm_hex = _m_str(r"RRM\s+capability\s*=\s*(0x[0-9a-f]+)")
    rrm_supported = None
    if rrm_hex is not None:
        try:
            rrm_supported = int(rrm_hex, 16) != 0
        except ValueError:
            pass

    vendor_ouis = [
        m.upper() for m in re.findall(r"VENDOR\s+OUI\s+VALUE\[\d+\]\s+([0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2})", txt, re.I)
    ]

    counters = {
        "tx_total_pkts_sent": _m_int(r"tx\s+total\s+pkts\s+sent\s*:\s*(\d+)"),
        "tx_pkts_retries": _m_int(r"tx\s+pkts\s+retries\s*:\s*(\d+)"),
        "tx_pkts_retry_exhausted": _m_int(r"tx\s+pkts\s+retry\s+exhausted\s*:\s*(\d+)"),
        "tx_failures": _m_int(r"tx\s+failures\s*:\s*(\d+)"),
        "rx_data_pkts": _m_int(r"rx\s+data\s+pkts\s*:\s*(\d+)"),
        "rx_total_pkts_retried": _m_int(r"rx\s+total\s+pkts\s+retried\s*:\s*(\d+)"),
        "rx_decrypt_failures": _m_int(r"rx\s+decrypt\s+failures\s*:\s*(\d+)"),
    }

    has_signal = bool(
        _m_int(r"smoothed\s+rssi\s*:\s*(-?\d+)") is not None
        or counters["tx_total_pkts_sent"] is not None
        or flags_list
    )
    if not has_signal:
        return {"available": False}

    return {
        "available": True,
        "ts": time.time(),
        "chanspec": _m_str(r"chanspec\s+([^\n]+)"),
        "idle_s": _m_int(r"idle\s+(\d+)\s+seconds"),
        "in_network_s": _m_int(r"in\s+network\s+(\d+)\s+seconds"),
        "state": _m_str(r"state\s*:\s*([^\n]+)"),
        "flags": flags_list,
        "ps_active": "PS" in flags_list,
        "omi": omi,
        "link_bandwidth_mhz": _m_int(r"link\s+bandwidth\s*=\s*(\d+)\s*MHZ"),
        "smoothed_rssi": _m_int(r"smoothed\s+rssi\s*:\s*(-?\d+)"),
        "per_ant_avg_rssi": _parse_ant_vals("per antenna average rssi of rx data frames"),
        "per_ant_noise_floor": _parse_ant_vals("per antenna noise floor"),
        "tx_nrate": _parse_nrate("tx nrate"),
        "rx_nrate": _parse_nrate("rx nrate"),
        "wnm_bss_transition": wnm_bss_transition,
        "rrm_cap_hex": rrm_hex,
        "rrm_supported": rrm_supported,
        "vendor_ouis": vendor_ouis,
        "counters": counters,
    }


def probe_client_info(client, mac):
    """按需驱动层兜底采集 (`show ap debug client-info client-mac <MAC>`)：
    仅在 client-stats 0 字节或 ap_association 不可用时触发，严格限定单 MAC 作用域。"""
    if not mac:
        return {"available": False}
    try:
        safe_mac = validate_cli_arg(mac, "MAC地址")
        r = client.run("show ap debug client-info client-mac %s" % safe_mac)
    except EmptyResponse:
        return {"host": client.host, "available": False, "note": "0 字节响应"}
    except ArubaError as e:
        return {"host": client.host, "available": False, "error": str(e)[:160]}
    raw_txt = "\n".join(r.text_lines())
    parsed = parse_client_info_text(raw_txt)
    parsed["host"] = client.host
    return parsed


def probe_ap_arm_rf_summary(client, ap):
    """提取 AP 侧 ARM 实时射频质量与信道干扰指数 (`show ap arm rf-summary ap-name <AP>`)：
    包含每个扫描信道的 `cov-idx`、`intf_idx` (干扰指数)、`noise`、`retry`、`phy-err` 与 `util(Qual)`。"""
    try:
        safe_ap = validate_cli_arg(ap, "AP名称", allow_space=True)
        r = client.run("show ap arm rf-summary ap-name %s" % safe_ap)
    except EmptyResponse:
        return {"host": client.host, "available": False, "note": "0 字节响应"}
    except ArubaError as e:
        return {"host": client.host, "available": False, "error": str(e)[:160]}
    ch_rows = _ghost_filter(r.table("Channel Summary", required=False))
    ht_rows = _ghost_filter(r.table("HT/VHT Channel Summary", required=False))
    return {
        "host": client.host, "available": bool(ch_rows or ht_rows),
        "channel_summary": ch_rows[:30],
        "ht_channel_summary": ht_rows[:20],
        "lines": r.text_lines()[:15],
    }


def probe_bss_config_and_stats(client, ap, bssid=None):
    """提取 AP VAP/BSSID 级 802.11k/r/w/WPA3/TWT/WMM/VLAN/MTU 配置 (`show ap debug bss-config`)
    以及目标 BSSID 专属二层帧丢包/重传计数器 (`show ap debug bss-stats bssid <BSSID>`)。"""
    out = {"host": client.host, "bss_config": {"available": False}, "bss_stats": {"available": False}}
    safe_ap = validate_cli_arg(ap, "AP名称", allow_space=True)
    try:
        rc = client.run("show ap debug bss-config ap-name %s" % safe_ap)
        crows = _ghost_filter(rc.table("Aruba AP Config Table", required=False)) or _all_rows(rc)
        target_cfg = None
        bl = (bssid or "").strip().lower()
        for x in crows:
            if bl and str(x.get("bss") or "").strip().lower() == bl:
                target_cfg = x
                break
        if not target_cfg and len(crows) == 1:
            target_cfg = crows[0]
        f_str = str((target_cfg or {}).get("flags") or "").strip()
        dec_flags = [lbl for ch, lbl in _BSS_FLAG_LABELS.items() if ch in f_str and f_str != "-"]
        out["bss_config"] = {
            "available": bool(crows),
            "total_vaps": len(crows),
            "target_bssid": bl or None,
            "target_vap": target_cfg,
            "target_features": dec_flags,
            "all_vaps": crows[:16],
        }
    except ArubaError as e:
        out["bss_config"] = {"available": False, "error": str(e)[:160]}

    if bssid and re.match(r"^[0-9a-fA-F:]{17}$", bssid.strip()):
        try:
            rs = client.run("show ap debug bss-stats bssid %s" % bssid.strip().lower())
            kv = rs.kv()
            keep = {k: v for k, v in kv.items()
                    if re.search(r"drop|retry|retries|err|fail|dmo|assoc|auth|deauth|disassoc|beacon|time|data", k, re.I)
                    and not str(k).startswith("---")}
            out["bss_stats"] = {"available": bool(keep), "bssid": bssid.strip().lower(), "kv": keep}
        except ArubaError as e:
            out["bss_stats"] = {"available": False, "bssid": bssid.strip().lower(), "error": str(e)[:160]}
    return out


def probe_cluster_user_anchor(uac_client, essid, mac, username=None, password=None,
                              port=None, timeout=12, verify_tls=False, audit_out=None):
    """查询 AOS8 Cluster 终端 Bucket 映射与主备用户锚点 (`show aaa cluster essid <ESSID> mac <MAC>`),
    并自动只读核验备机 S-UAC 的 `show user-table standby` 热备同步状态 (User/PTK 计数)！"""
    if not essid or not mac:
        return {"available": False}
    out = {"host": uac_client.host, "available": False, "essid": essid, "mac": mac}
    try:
        safe_ess = validate_cli_arg(essid, "ESSID")
        r = uac_client.run("show aaa cluster essid %s mac %s" % (safe_ess, mac))
        rows = _all_rows(r)
        if rows:
            r0 = rows[0]
            act_uac = str(r0.get("Active UAC") or "").strip() or None
            stb_uac = str(r0.get("Standby UAC") or "").strip() or None
            if stb_uac in ("0.0.0.0", "None", "N/A", "-"):
                stb_uac = None
            out.update({
                "available": True,
                "bucket": to_int(r0.get("BUCKET")),
                "found": str(r0.get("Found") or "").strip().lower() == "yes",
                "active_uac": act_uac,
                "standby_uac": stb_uac,
                "raw_row": r0,
            })
    except ArubaError as e:
        out["error"] = str(e)[:160]
        return out

    stb = out.get("standby_uac")
    if stb and IPV4_RE.match(stb) and stb != uac_client.host and username and password:
        sc = None
        try:
            sc = ArubaClient(stb, username, password, port=port, timeout=timeout, verify_tls=verify_tls)
            sc.detect_port()
            sc.login()
            rs = sc.run("show user-table standby")
            ml = mac.lower()
            srows = [x for x in _all_rows(rs)
                     if ml in json.dumps(x, ensure_ascii=False).lower()]
            ptk_str = (srows[0].get("Counts(User/PTK)") if srows else None)
            out["s_uac_check"] = {
                "host": stb,
                "checked": True,
                "synced": bool(srows),
                "counts_user_ptk": ptk_str,
                "rows": srows[:4],
            }
        except Exception as e:
            out["s_uac_check"] = {"host": stb, "checked": False, "error": str(e)[:140]}
        finally:
            if sc is not None:
                if audit_out is not None:
                    for rec in sc.audit_log:
                        rec.setdefault("stage", "S-UAC热备核验")
                    audit_out.extend(sc.audit_log)
                sc.logout()
    return out


def _is_aaa_row_oos(row):
    """严格检查 AAA 行的值: Out-of-service 列非空/非0, 或 State/Status 为 down/dead/oos。"""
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
            if vs and vs.lower() not in ("internal", "default", "n/a", "none"):
                groups.append(vs)
    uses_radius = bool(groups or re.search(r"dot1x|802\.1x|mac[- ]?auth", txt, re.I))
    if kv and not groups:
        d1x = str(kv.get("802.1X Authentication Profile") or kv.get("dot1x") or "").strip().lower()
        macp = str(kv.get("MAC Authentication Profile") or kv.get("mac-auth") or "").strip().lower()
        if d1x in ("", "n/a", "none", "disabled") and macp in ("", "n/a", "none", "disabled"):
            uses_radius = False
    return {"host": client.host, "profile": profile_name, "available": True,
            "uses_external_radius": uses_radius, "server_groups": sorted(set(groups)),
            "initial_role": kv.get("Initial Role")}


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


def probe_cluster_health(client, client_vlan=None, ap_ip=None, peer_uac_ip=None):
    """检测 AOS8 Cluster 全链路健康度：
    1) `show lc-cluster group-membership` (成员 L2/L3 连接状态)
    2) `show lc-cluster vlan-probe status` (终端业务 VLAN 探针)
    3) `show lc-cluster history` (节点掉线/脑裂事件: HMPD / LMRPD / IDPD / CPDPD)
    4) `show datapath cluster heartbeat counters` (控制器间数据面心跳丢包 MIS / 节点断连 HMPD)
    5) `show datapath tunnel heartbeat` (控制器侧 AP GRE 与跨节点 Cluster 隧道心跳丢包 Missed / O 断连标志)"""
    out = {"host": client.host, "available": False, "l3_only_nodes": [],
           "failed_vlans": [], "client_vlan": client_vlan, "cleaned_unrelated_vlans": 0,
           "history_drops": [], "dp_cluster_heartbeat": [], "dp_tunnel_issues": []}
    try:
        r = client.run("show lc-cluster group-membership")
        rows = _all_rows(r)
        lines = r.text_lines()
        out["available"] = True
        out["membership"] = rows[:20] if rows else lines[:30]
        for x in rows:
            txt = json.dumps(x, ensure_ascii=False)
            if re.search(r"L3[- ]?connected", txt, re.I):
                out["l3_only_nodes"].append(x)
        if not rows:
            for ln in lines:
                if re.search(r"L3[- ]?connected", ln, re.I):
                    out["l3_only_nodes"].append({"line": ln})
    except ArubaError as e:
        out["membership_error"] = str(e)[:160]
    try:
        r2 = client.run("show lc-cluster vlan-probe status")
        rows2 = _all_rows(r2)
        lines2 = r2.text_lines()
        out["available"] = True
        out["vlan_probes"] = rows2[:30] if rows2 else lines2[:30]
        for x in rows2:
            txt = json.dumps(x, ensure_ascii=False)
            if re.search(r"fail|down|mismatch", txt, re.I):
                if client_vlan:
                    xv = str(x.get("Vlan") or x.get("VLAN") or x.get("vlan") or "").strip()
                    if xv and xv != str(client_vlan).strip():
                        out["cleaned_unrelated_vlans"] += 1
                        continue
                out["failed_vlans"].append(x)
        if not rows2:
            for ln in lines2:
                s_ln = ln.strip()
                if not s_ln or re.match(r"^(?:Cluster\s+VLAN|Type\s+IPv4|Vlan\b|[-=\s]+$)", s_ln, re.I):
                    continue
                # AOS 8.13 格式: peer 192.0.2.11 8317 0 1 0 1 1 <VLAN_FAIL> L3 Conn 0/ 1
                m_vp = re.match(
                    r"^(?:peer|self)\s+(\d{1,3}(?:\.\d{1,3}){3})\s+\d+\s+(\d+)\s+\d+\s+(\d+)\s+\d+\s+\d+\s+(\S+)\s+(.*)$",
                    s_ln, re.I)
                if m_vp:
                    p_ip, req_f, ack_f, v_fail, rest_s = m_vp.groups()
                    v_fail_clean = v_fail.strip()
                    if v_fail_clean in ("0", "-", "None", "N/A") and int(req_f) == 0 and int(ack_f) == 0:
                        continue
                    if client_vlan:
                        failed_set = {x.strip() for x in v_fail_clean.split(",") if x.strip()}
                        if str(client_vlan).strip() not in failed_set:
                            out["cleaned_unrelated_vlans"] += 1
                            continue
                    elif v_fail_clean == "1" and int(req_f) == 0 and int(ack_f) == 0 and not out["l3_only_nodes"]:
                        # 默认 VLAN 1 未放行而集群已通过业务 VLAN 达成 L2-Connected 属现网常态，不误报
                        out["cleaned_unrelated_vlans"] += 1
                        continue
                    out["failed_vlans"].append({"peer": p_ip, "vlan_fail": v_fail_clean,
                                                "req_fail": int(req_f), "ack_fail": int(ack_f), "detail": rest_s.strip()})
                    continue
                if re.search(r"\b(?:fail|failed|down|mismatch)\b", s_ln, re.I) and not re.search(r"fail[- ]?count\s*:\s*0\b", s_ln, re.I):
                    if client_vlan and not re.search(r"\b%s\b" % re.escape(str(client_vlan).strip()), s_ln):
                        out["cleaned_unrelated_vlans"] += 1
                        continue
                    out["failed_vlans"].append({"line": s_ln})
    except ArubaError as e:
        out["vlan_probe_error"] = str(e)[:160]

    # 3) Cluster 节点掉线历史审计
    try:
        rh = client.run("show lc-cluster history")
        hlines = rh.text_lines()
        out["history_lines"] = hlines[:25]
        for ln in hlines:
            # 跳过顶部的 LEGEND 说明区（如 'HMPD   - HBT MISS PEER DEAD'），仅匹配带 IP 的真实历史事件行
            if re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", ln):
                if re.search(r"\b(?:DISCONNECTED|ISOLATED|DEAD|HMPD|LMRPD|IDPD|CPDPD|CDPD)\b", ln, re.I):
                    out["history_drops"].append(ln.strip())
    except ArubaError:
        pass

    # 4) 控制器间 Datapath Cluster Heartbeat 计数器 (RES / RSR / MIS / TOTMIS / HMPD)
    try:
        rdc = client.run("show datapath cluster heartbeat counters")
        for ln in rdc.text_lines():
            m_hb = re.match(
                r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*$",
                ln)
            if m_hb:
                p_ip, res_c, rsr_c, mis_c, tot_res, tot_rsr, tot_mis, hmpd_c = m_hb.groups()
                out["dp_cluster_heartbeat"].append({
                    "peer_ip": p_ip,
                    "req_sent": int(res_c), "rsp_rcvd": int(rsr_c),
                    "current_misses": int(mis_c), "total_misses": int(tot_mis),
                    "peer_dead_count": int(hmpd_c),
                })
    except ArubaError:
        pass

    # 5) 控制器侧 Datapath Tunnel Heartbeat (核验本 AP GRE 隧道及跨节点 AAC<->UAC 隧道)
    try:
        rdt = client.run("show datapath tunnel heartbeat")
        tunnels = []
        for ln in rdt.text_lines():
            # 示例: 13  192.0.2.12  192.0.2.5  47  1500  0 0 0 0 0  00:11:22:33:44:55  2678  0  2655  2655  0  0 TES
            m_tn = re.match(
                r"^\s*(\d+)\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(\d{1,3}(?:\.\d{1,3}){3})\s+"
                r"(\d+)\s+(\d+)\s+.*?\s+([0-9a-fA-F:]{17}|\S+)\s+"
                r"(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*([A-Za-z0-9]*)\s*$",
                ln)
            if m_tn:
                tid, tsrc, tdst, tprt, tmtu, tbss, dec, enc, hbts, seqn, miss, ooo, tflg = m_tn.groups()
                # 大集群(4000+ AP)下严格仅保留目标 AP 与目标 UAC 相关隧道，绝不混入全网无关 AP 的历史计数！
                if ap_ip or peer_uac_ip:
                    targets = {x for x in (ap_ip, peer_uac_ip) if x}
                    if tdst not in targets and tsrc not in targets:
                        continue
                rec_t = {
                    "id": int(tid), "src": tsrc, "dst": tdst, "prot": int(tprt),
                    "mtu": int(tmtu), "bssid_or_peer": tbss,
                    "decaps": int(dec), "encaps": int(enc),
                    "heartbeats": int(hbts), "seqnum": int(seqn),
                    "missed": int(miss), "out_of_order": int(ooo),
                    "flags": tflg, "down": "O" in (tflg or ""),
                }
                tunnels.append(rec_t)
                if rec_t["missed"] > 0 or rec_t["down"]:
                    out["dp_tunnel_issues"].append(rec_t)
        out["dp_tunnels"] = tunnels[:20]
    except ArubaError:
        pass
    return out


def probe_ap_kickout_logs(client, ap, mac=None):
    """抓取 AP 侧客户端踢出日志 (ClientMatch / 弱信号 / 异常踢出)。"""
    try:
        safe_ap = validate_cli_arg(ap, "AP名称", allow_space=True)
        r = client.run("show ap debug client-kickout-logs ap-name %s" % safe_ap)
    except EmptyResponse:
        return {"host": client.host, "available": False, "rows": [], "note": "0 字节响应"}
    except ArubaError as e:
        return {"host": client.host, "available": False, "rows": [], "error": str(e)[:200]}
    rows = _all_rows(r)
    lines = r.text_lines()
    matched, matched_lines = [], []
    if mac:
        ml = mac.lower()
        matched = [x for x in rows if ml in json.dumps(x, ensure_ascii=False).lower()]
        matched_lines = [l for l in lines if ml in l.lower()]
    return {"host": client.host, "available": True, "total": len(rows) + len(lines),
            "victim_rows": matched[:20], "victim_lines": matched_lines[:20],
            "recent_rows": rows[:15]}


RADAR_BANNER_RE = re.compile(
    r"^(the\s+latest\s+\d+\s+radar|no\s+radar|radar\s+event\s+log|[-=\s]+$)", re.I)


def probe_ap_radar_logs(client, ap):
    """抓取 AP 侧 DFS 雷达避让日志（过滤空标题行，避免误报）。"""
    try:
        safe_ap = validate_cli_arg(ap, "AP名称", allow_space=True)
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
        safe_ap = validate_cli_arg(ap, "AP名称", allow_space=True)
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


def probe_ap_gre_and_system(client, ap, include_system=True):
    """抓取 AP GRE 隧道丢包/心跳统计与系统状态（CPU 负载/内存占用/有线口协商速率）。"""
    out = {"host": client.host, "gre": {"available": False}, "system": {"available": False}}
    safe_ap = validate_cli_arg(ap, "AP名称", allow_space=True)
    try:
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
    if not include_system:
        return out
    try:
        r2 = client.run("show ap debug system-status ap-name %s" % safe_ap)
        raw_txt = "\n".join(str(x) for x in (r2.legend or []) if x)
        kv2 = r2.kv()
        tabs2 = r2.tables or {}

        # 1) 结构化表：Ethernet Duplex/Speed Settings（优先于文本正则，修复 8.13 low_eth_speed 漏检
        #    以及 AOS 8.10 未连接网口 Speed=Unknown / Duplex=Half 误报降速的噪音）
        iface_running = {}
        for tname, trows in tabs2.items():
            m_ifc = re.match(r"ifconfig\s+output\s+for\s+(\S+)", tname.strip(), re.I)
            if not m_ifc:
                continue
            ifc_name = m_ifc.group(1).strip().lower()
            blob = " ".join(str(v) for row in (trows or []) if isinstance(row, dict)
                            for v in row.values() if v is not None)
            if blob:
                iface_running[ifc_name] = bool(re.search(r"\bRUNNING\b", blob))

        eth_ports = []
        eth_speed_mbps, eth_duplex, eth_iface = None, None, None
        low_link = False
        low_port = None
        for tname, trows in tabs2.items():
            if "ethernet" in tname.lower() and "speed" in tname.lower():
                for row in trows or []:
                    if not isinstance(row, dict):
                        continue
                    sp_raw = str(row.get("Speed (Mbps)") or row.get("Speed") or "").strip()
                    dp_raw = str(row.get("Duplex") or "").strip()
                    ifc = str(row.get("Iface") or row.get("Interface") or "").strip()
                    an_raw = str(row.get("Autoneg") or "").strip()
                    sp_val = int(sp_raw) if sp_raw.isdigit() and int(sp_raw) > 0 else None
                    running = iface_running.get(ifc.lower()) if ifc else None
                    # 仅将已协商出有效速率（>0）且未明确处于非 RUNNING 状态的接口视为有效链路
                    if running is False:
                        is_active = False
                    elif sp_val is not None:
                        is_active = True
                    elif running is True:
                        is_active = True
                    else:
                        is_active = False
                    port_info = {
                        "iface": ifc or None,
                        "speed_mbps": sp_val,
                        "speed_raw": sp_raw or None,
                        "duplex": dp_raw or None,
                        "autoneg": an_raw or None,
                        "running": running,
                        "active": is_active,
                    }
                    eth_ports.append(port_info)
                    if not is_active:
                        continue
                    is_degraded = (sp_val is not None and sp_val <= 100) or bool(dp_raw and "half" in dp_raw.lower())
                    if is_degraded:
                        low_link = True
                        if low_port is None or (
                                sp_val is not None and (low_port["speed_mbps"] is None or sp_val < low_port["speed_mbps"])):
                            low_port = port_info
                    if sp_val is not None and (eth_speed_mbps is None or sp_val < eth_speed_mbps):
                        eth_speed_mbps = sp_val
                        eth_duplex = dp_raw or eth_duplex
                        eth_iface = ifc or eth_iface
        if low_port is not None:
            eth_iface = low_port["iface"] or eth_iface
            eth_speed_mbps = low_port["speed_mbps"] if low_port["speed_mbps"] is not None else eth_speed_mbps
            eth_duplex = low_port["duplex"] or eth_duplex
        if not low_link and eth_speed_mbps is None and not eth_ports:
            low_link = bool(re.search(
                r"(?:speed|eth\d|port|link|duplex)[^\n]{0,40}\b(?:10|100)\s*(?:Mb/s|Mbps)\b|\bhalf[- ]?duplex\b|\b(?:10|100)Mb/s\b",
                raw_txt, re.I))

        # 2) 结构化表：Power Status（识别 802.3af / IPM 受限供电，高密/Wi-Fi6 AP 降链与复位经典根因）
        poe_supply, lldp_power, poe_restricted = None, None, False
        for tname, trows in tabs2.items():
            if "power status" in tname.lower():
                for row in trows or []:
                    if not isinstance(row, dict):
                        continue
                    item = str(row.get("Item") or "").strip().lower()
                    val = str(row.get("Value") or "").strip().lstrip(":").strip()
                    if "power supply" in item:
                        poe_supply = val
                    elif "lldp power" in item:
                        lldp_power = val
                    if re.search(r"poe[- ]?af|restricted|insufficient|ipm", val, re.I):
                        poe_restricted = True

        # 3) 结构化表：MTU Discovery（1500 成功但 1578/1598 失败 => GRE 外层分片风险）
        mtu_rows = []
        mtu_1500_ok, mtu_1578_ok, gre_mtu_frag_risk = None, None, False
        for tname, trows in tabs2.items():
            if "mtu discovery" in tname.lower():
                for row in trows or []:
                    if not isinstance(row, dict):
                        continue
                    ip_v = str(row.get("IP") or "").strip()
                    if not ip_v:
                        continue
                    p1500 = str(row.get("1500:tx/rx") or "").strip()
                    p1578 = str(row.get("1578/1598:tx/rx") or "").strip()
                    mtu_rows.append({"ip": ip_v, "1500": p1500, "1578_1598": p1578})
                    m1 = re.match(r"(\d+)/(\d+)", p1500)
                    if m1 and int(m1.group(1)) > 0:
                        ok1500 = int(m1.group(2)) > 0
                        mtu_1500_ok = ok1500 if mtu_1500_ok is None else (mtu_1500_ok and ok1500)
                    m2 = re.match(r"(\d+)/(\d+)", p1578)
                    if m2 and int(m2.group(1)) > 0:
                        ok1578 = int(m2.group(2)) > 0
                        mtu_1578_ok = ok1578 if mtu_1578_ok is None else (mtu_1578_ok and ok1578)
                        if not ok1578 and (mtu_1500_ok is not False):
                            gre_mtu_frag_risk = True

        # 4) 结构化表：CPU and Memory Usage & Peak CPU Util in the last one hour
        cpu_util_pct, cpu_peak_pct, mem_pct, load_1m = None, None, None, None
        for tname, trows in tabs2.items():
            tl = tname.lower()
            if tl == "cpu and memory usage" and trows:
                first = trows[0] if isinstance(trows[0], dict) else {}
                try:
                    if first.get("CPU Util(%)") is not None:
                        cpu_util_pct = float(str(first["CPU Util(%)"]).strip())
                except ValueError:
                    pass
                try:
                    if first.get("Memory Util(%)") is not None:
                        mem_pct = float(str(first["Memory Util(%)"]).strip())
                except ValueError:
                    pass
            elif "peak cpu util" in tl and trows:
                first = trows[0] if isinstance(trows[0], dict) else {}
                try:
                    if first.get("CPU Util(%)") is not None:
                        cpu_peak_pct = float(str(first["CPU Util(%)"]).strip())
                except ValueError:
                    pass

        if mem_pct is None:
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
        out["system"] = {
            "available": True,
            "kv": {k: v for k, v in kv2.items()
                   if re.search(r"cpu|mem|load|eth|speed|duplex|err|drop|uptime|reboot|poe|power", k, re.I)},
            "low_eth_speed": low_link,
            "eth_iface": eth_iface, "eth_speed_mbps": eth_speed_mbps, "eth_duplex": eth_duplex,
            "eth_ports": eth_ports,
            "poe_supply": poe_supply, "lldp_power": lldp_power, "poe_restricted": poe_restricted,
            "mtu_discovery": mtu_rows[:6], "mtu_1500_ok": mtu_1500_ok,
            "mtu_1578_ok": mtu_1578_ok, "gre_mtu_frag_risk": gre_mtu_frag_risk,
            "cpu_util_pct": cpu_util_pct, "cpu_peak_pct": cpu_peak_pct,
            "mem_used_pct": mem_pct, "load_1m": load_1m,
            "summary_lines": raw_txt.splitlines()[:35],
        }
    except ArubaError as e:
        out["system"] = {"available": False, "error": str(e)[:160]}
    return out


def probe_blacklist(client, mac=None):
    try:
        r = client.run("show ap blacklist-clients")
    except EmptyResponse:
        return {"host": client.host, "available": False, "unknown": True, "blacklisted": None,
                "rows": [], "note": "0 字节响应(当前可能无黑名单项或命令不支持，未核验)"}
    except ArubaError as e:
        return {"host": client.host, "available": False, "unknown": True, "blacklisted": None,
                "error": str(e)[:200]}
    all_rows = _all_rows(r)
    if not mac:
        return {"host": client.host, "available": True, "unknown": False, "total": len(all_rows),
                "rows": all_rows[:50]}
    mac_l = mac.lower()
    hits = [x for x in all_rows
            if mac_l in json.dumps(x, ensure_ascii=False).lower()]
    return {"host": client.host, "available": True, "unknown": False, "total": len(all_rows),
            "blacklisted": bool(hits), "rows": hits}


def probe_ap_counters(client, ap):
    try:
        safe_ap = validate_cli_arg(ap, "AP名称", allow_space=True)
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
    raw_lines = r.text_lines()
    rows = _all_rows(r)
    bw_hints = _extract_real_bw_hints(raw_lines, rows)
    full_txt = "\n".join(raw_lines) + "\n" + json.dumps(rows, ensure_ascii=False)
    has_cp = bool(re.search(r"captive[- ]?portal|web[- ]?auth|http[- ]?redirect|dst-nat\s+808", full_txt, re.I))
    return {"host": client.host, "role": role, "available": True,
            "has_bw_contract": bool(bw_hints),
            "has_captive_portal": has_cp,
            "bw_hints": bw_hints[:10], "n_rules": len(rows)}


# ---------------------------------------------------------------------------
# 解析辅助（兼容 Wi-Fi 4/5/6/6E/7、双 5G / 三频 AP、80/160MHz E/S 信道后缀）
# ---------------------------------------------------------------------------
RADIO_CELL_RE = re.compile(
    r"^(?P<mode>[A-Za-z0-9_-]*):(?P<band>[\d.]+GHz)-(?P<ht>[A-Za-z0-9_.\-]+):"
    r"(?P<chan>[^/]+)/(?P<eirp>-?[\d.]+)/(?P<maxeirp>-?[\d.]+)/(?P<clients>\d+)$")

# 匹配 AOS8 Cluster Role / cluster 列中的真实 Active AAC IP（严格排除 S-AAC=... 备机 IP！）
# 示例: "U (AAC=192.0.2.5)", "U  (AAC=192.0.2.5)", "S (AAC=192.0.2.5)", "A (S-AAC=192.0.2.2)"
_EXPLICIT_AAC_RE = re.compile(r"(?<![A-Za-z0-9_-])AAC\s*=\s*(\d{1,3}(?:\.\d{1,3}){3})")


def extract_cluster_aac(cluster_str, current_host=None):
    """从 `show ap active` (Cluster Role) 或 `show ap bss-table` (cluster) 提取权威 Active AAC IP。"""
    s = str(cluster_str or "").strip()
    if not s:
        return None
    m = _EXPLICIT_AAC_RE.search(s)
    if m:
        ip = m.group(1)
        if IPV4_RE.match(ip) and ip != "0.0.0.0":
            return ip
    # 首字母为 'A' (如 "A (S-AAC=192.0.2.2)" 或 "A") 代表当前查询控制器自身即为 Active AAC
    if re.match(r"^A(?:\b|\s|\()", s) and current_host:
        return current_host
    return None


def parse_active_ap(row, current_host=None):
    c_role = (row.get("Cluster Role") or row.get("cluster") or row.get("cluster-role") or "").strip() or None
    out = {"name": row.get("Name"), "ip": row.get("IP Address"),
           "type": row.get("AP Type"), "group": row.get("Group"),
           "uptime": row.get("Uptime"), "flags": row.get("Flags"),
           "cluster_role": c_role,
           "aac_ip": extract_cluster_aac(c_role, current_host=current_host),
           "radios": []}
    for k, v in row.items():
        m = re.match(r"^Radio (\d+) Band Ch/EIRP/MaxEIRP/Clients$", k)
        if not m or not v:
            continue
        vs = str(v).strip()
        cm = RADIO_CELL_RE.match(vs)
        if not cm:
            out["radios"].append({"radio": int(m.group(1)), "raw": v, "parsed": False})
            continue
        d = cm.groupdict()
        pchan, csuf = parse_primary_chan(d["chan"])
        out["radios"].append({
            "radio": int(m.group(1)), "raw": v, "parsed": True,
            "mode": d["mode"], "band": d["band"], "ht": d["ht"],
            "chan": d["chan"], "primary_chan": pchan, "chan_suffix": csuf,
            "width_mhz": infer_width_from_chan_str(d["chan"]),
            "eirp": float(d["eirp"]),
            "max_eirp": float(d["maxeirp"]), "clients": int(d["clients"]),
        })
    out["radios"].sort(key=lambda r: r["radio"])
    return out


def parse_bss_rows(rows, current_host=None):
    """解析 show ap bss-table: 提取信道、频段、频宽、MTU、ESSID(兼容 ess/essid)、fm 转发模式及 cluster(AAC=...)。"""
    out = {}
    for x in rows or []:
        if not isinstance(x, dict):
            continue
        bss = (x.get("bss") or "").strip().lower()
        if not bss:
            continue
        ch = None
        raw_ch = x.get("ch/EIRP/max-EIRP") or ""
        if "/" in raw_ch:
            ch = raw_ch.split("/")[0].strip()
        elif raw_ch.strip():
            ch = raw_ch.strip()
        band, ht_mode, bw = None, None, None
        bh = x.get("band/ht-mode/bandwidth") or x.get("phy") or ""
        bh_parts = [p.strip() for p in bh.split("/") if p.strip()]
        if bh_parts:
            b0 = bh_parts[0]
            if "6G" in b0.upper():
                band = "6GHz"
            elif "5G" in b0.upper() or b0 == "a":
                band = "5GHz"
            elif "2.4" in b0 or b0 in ("g", "b"):
                band = "2.4GHz"
            else:
                band = b0
        if len(bh_parts) > 1:
            ht_mode = bh_parts[1]
        if len(bh_parts) > 2:
            bw = bh_parts[2]
        fm_raw = (x.get("fm") or x.get("forward-mode") or "").strip().upper()
        fm_code = fm_raw[:1] if fm_raw else None
        pchan, _ = parse_primary_chan(ch)
        c_role = (x.get("cluster") or x.get("cluster-role") or x.get("Cluster Role") or "").strip() or None
        ess_val = (x.get("essid") or x.get("ess") or "").strip() or None
        out[bss] = {
            "chan": ch,
            "primary_chan": pchan,
            "band": band,
            "ht_mode": ht_mode,
            "bandwidth": bw,
            "width_mhz": infer_width_from_chan_str(ch, bw),
            "essid": ess_val,
            "fm": fm_code,
            "forwarding_mode": FM_MAP.get(fm_code, fm_raw or None),
            "cur_cl": to_int(x.get("cur-cl")),
            "mtu": to_int(x.get("mtu")),
            "cluster_role": c_role,
            "aac_ip": extract_cluster_aac(c_role, current_host=current_host),
            "raw": x,
        }
    return out


def parse_health(v):
    if not v:
        return None, None
    m = re.match(r"^\s*(\d+)\s*/\s*(\d+)", str(v))
    if not m:
        return None, None
    return int(m.group(1)), int(m.group(2))


def parse_monitor_row(x):
    bc = (x.get("band/chan/ch-width/ht-type") or "").split("/")
    chan_raw = bc[1].strip() if len(bc) > 1 else ""
    pchan, csuf = parse_primary_chan(chan_raw)
    bss_raw = (x.get("bssid") or "").strip()
    band_raw = bc[0].strip() if bc else None
    if band_raw == "5GHz" or (band_raw and band_raw.startswith("5")):
        band_norm = "5GHz"
    elif band_raw and ("2.4" in band_raw or band_raw.startswith("2")):
        band_norm = "2.4GHz"
    elif band_raw and band_raw.startswith("6"):
        band_norm = "6GHz"
    else:
        band_norm = band_raw
    off = "+" if "+" in csuf else ("-" if "-" in csuf else csuf)
    return {
        "bssid": bss_raw.replace("(+", "").replace(")", "").strip().lower(),
        "self": bss_raw.endswith("(+)"),
        "essid": x.get("essid"), "ap_type": x.get("ap-type"),
        "band": band_norm,
        "chan_raw": chan_raw,
        "chan": pchan,
        "chan_offset": off,
        "width": bc[2].strip() if len(bc) > 2 else None,
        "ht": bc[3].strip() if len(bc) > 3 else None,
        "nstas": to_int(x.get("nstas")),
        "avg_rssi": to_int(x.get("avg-rssi")),
        "curr_rssi": to_int(x.get("curr-rssi")),
        "avg_snr": to_int(x.get("avg-snr")),
        "curr_snr": to_int(x.get("curr-snr")),
        "rssi_age_s": to_int(x.get("snr/rssi-age")),
    }


def _match_bss_to_radio(bss_info, ap_radios):
    """三层回退将 BSSID 精确归属到 Radio 索引: 精确信道串 -> (频段前缀, 主信道号) -> 主信道号。"""
    if not bss_info or not ap_radios:
        return None
    b_chan = bss_info.get("chan")
    b_pchan = bss_info.get("primary_chan")
    if b_pchan is None and b_chan:
        b_pchan, _ = parse_primary_chan(b_chan)
    b_band = (bss_info.get("band") or "")[:3]

    for r in ap_radios:
        if not r.get("parsed"):
            continue
        if b_chan and r.get("chan") == b_chan:
            if not b_band or (r.get("band") or "").startswith(b_band):
                return r["radio"]
    for r in ap_radios:
        if not r.get("parsed"):
            continue
        rp = r.get("primary_chan")
        if rp is None:
            rp, _ = parse_primary_chan(r.get("chan"))
        if b_pchan is not None and rp == b_pchan:
            if not b_band or (r.get("band") or "").startswith(b_band):
                return r["radio"]
    for r in ap_radios:
        if not r.get("parsed"):
            continue
        rp = r.get("primary_chan")
        if rp is None:
            rp, _ = parse_primary_chan(r.get("chan"))
        if b_pchan is not None and rp == b_pchan:
            return r["radio"]
    return None


# ---------------------------------------------------------------------------
# 采集器
# ---------------------------------------------------------------------------
class Collector(object):
    def __init__(self, host, user, password, port=None, timeout=30,
                 logger=None, verify_tls=False, user_host=None, raw_recorder=None):
        self._username = user
        self._password = password
        self._req_port = port
        self._timeout = timeout
        self._rerouted_audit = []
        self._cached_seed_user = None
        self.raw_recorder = raw_recorder
        _ckw = {"verify_tls": verify_tls}
        if raw_recorder is not None:
            _ckw["raw_recorder"] = raw_recorder
        self.c = ArubaClient(host, user, password, port=port, timeout=timeout, **_ckw)
        self.c.detect_port()
        self.c.login()
        self.host = host
        self.port = self.c.port
        self.verify_tls = bool(verify_tls)
        self.ap_info = None
        self._log = logger or log
        self.uac = None
        if user_host and user_host != host:
            try:
                uc = ArubaClient(user_host, user, password, port=port,
                                 timeout=timeout, **_ckw)
                uc.detect_port()
                uc.login()
                self.uac = uc
            except Exception as e:
                self._log("WARN UAC(%s) 独立会话建立失败(%s)，回退使用 AAC 查询" % (user_host, str(e)[:120]))

    @property
    def user_client(self):
        return self.uac or self.c

    def close(self):
        self._password = None
        if self.uac is not None:
            self.uac.logout()
            self.uac = None
        self.c.logout()

    def aps(self):
        r = self.c.run("show ap active")
        rows = r.table("Active AP Table")
        return [parse_active_ap(x, current_host=self.host) for x in rows]

    def ap_by_name(self, ap, _allow_db_redirect=True):
        """单 AP 快速查询：优先尝试 `show ap active ap-name <AP>` (~50ms)，回退全表；
        若当前连接的是零客户端纯备机 S-AAC（active 表为空，但 ap database 显示 Status=Up 且 Switch IP 为主用 AAC），自动跳转主 AAC！"""
        safe_ap = validate_cli_arg(ap, "AP名称", allow_space=True)
        try:
            r = self.c.run("show ap active ap-name %s" % safe_ap)
            for x in r.table("Active AP Table", required=False):
                if x.get("Name") == ap:
                    return parse_active_ap(x, current_host=self.host)
        except ArubaError:
            pass
        for x in self.aps():
            if x.get("name") == ap:
                return x
        if _allow_db_redirect:
            try:
                rdb = self.c.run("show ap database")
                for row in rdb.table("AP Database", required=False):
                    if row.get("Name") != ap:
                        continue
                    st = str(row.get("Status") or "").strip().lower()
                    sw = str(row.get("Switch IP") or "").strip()
                    if st.startswith("up") and IPV4_RE.match(sw) and sw not in ("0.0.0.0", self.host):
                        if self._switch_to_aac(sw, ap, reason_label="S-AAC备机自动跳转主用AAC",
                                               preserve_as_uac=False):
                            return self.ap_info
            except ArubaError:
                pass
        return None

    def bss_table(self, ap):
        safe_ap = validate_cli_arg(ap, "AP名称", allow_space=True)
        r = self.c.run("show ap bss-table ap-name %s" % safe_ap)
        rows = r.table("Aruba AP BSS Table")
        out = parse_bss_rows(rows, current_host=self.host)
        if not out:
            raise ArubaError("bss-table(%s): 0 条 BSS, 无法做 radio 归属" % ap)
        return out

    def _switch_to_aac(self, true_aac, ap, reason_label="Cluster", preserve_as_uac=False):
        """将当前射频面会话平滑迁移至真实 Active AAC，并按需保留原会话为 UAC。"""
        if not true_aac or true_aac == self.host or not IPV4_RE.match(true_aac):
            return False
        self._log("[AAC 自动路由纠偏] 控制器 %s 显示 AP %s 真实射频锚点为 AAC=%s (%s)，正在切换射频采集会话…"
                  % (self.host, ap, true_aac, reason_label))
        _nkw = {"port": self._req_port, "timeout": self._timeout, "verify_tls": self.verify_tls}
        if self.raw_recorder is not None:
            _nkw["raw_recorder"] = self.raw_recorder
        new_c = ArubaClient(true_aac, self._username, self._password, **_nkw)
        new_c.detect_port()
        new_c.login()
        if preserve_as_uac and self.uac is None:
            self.uac = self.c
            self._log("[双平面保持] 原控制器 %s 保留为 UAC(用户面)，新控制器 %s 作为 AAC(射频面)"
                      % (self.uac.host, true_aac))
        else:
            for rec in self.c.audit_log:
                rec.setdefault("stage", "AAC路由纠偏")
            self._rerouted_audit.extend(self.c.audit_log)
            self.c.logout()
        self.c = new_c
        self.host = true_aac
        self.port = new_c.port
        refreshed_ap = self.ap_by_name(ap, _allow_db_redirect=False)
        if refreshed_ap:
            self.ap_info = refreshed_ap
        return True

    def ensure_true_aac(self, ap, bss, preserve_as_uac=False):
        """AAC 自愈纠偏：若当前连接的控制器并非该 AP 的 Active AAC (如 Cluster Role 为 'U (AAC=192.0.2.5)'),
        自动将会话切换至真实 AAC，防止 `show ap debug client-table` 返回 'Please execute in AAC ...' / 0字节响应！"""
        true_aac = (self.ap_info or {}).get("aac_ip")
        c_role = (self.ap_info or {}).get("cluster_role")
        if not true_aac and bss:
            for binfo in bss.values():
                if binfo.get("aac_ip"):
                    true_aac = binfo["aac_ip"]
                    c_role = binfo.get("cluster_role") or c_role
                    break
        if self._switch_to_aac(true_aac, ap, reason_label=c_role or "Cluster",
                               preserve_as_uac=preserve_as_uac):
            bss = self.bss_table(ap)
        return self.ap_info, bss

    def client_table(self, ap, _allow_reroute=True):
        safe_ap = validate_cli_arg(ap, "AP名称", allow_space=True)
        cmd = "show ap debug client-table ap-name %s" % safe_ap
        try:
            r = self.c.run(cmd)
        except EmptyResponse:
            # AOS 8.13 REST API 在非 AAC 节点执行 `show ap debug client-table` 时返回 0 字节响应
            # (对应 CLI 提示: "Please execute the remote command in AAC x.x.x.x for AP ..."):
            # 若采样中途发生 AAC 主备切换，自动重查一次 Active AP 表的最新 AAC 并无缝跳转重试！
            if _allow_reroute:
                latest_ap = self.ap_by_name(ap)
                cand_aac = (latest_ap or {}).get("aac_ip")
                if cand_aac and cand_aac != self.host:
                    if self._switch_to_aac(cand_aac, ap,
                                           reason_label=latest_ap.get("cluster_role") or "运行期AAC切换",
                                           preserve_as_uac=True):
                        return self.client_table(ap, _allow_reroute=False)
            raise
        rows = r.rows(drop_null_key="MAC")
        if not rows:
            # 检查 _data 文本是否包含 "Please execute the remote command in AAC <IP>" 重定向提示
            for ln in r.text_lines():
                m_aac = re.search(r"execute\s+the\s+remote\s+command\s+in\s+AAC\s+(\d{1,3}(?:\.\d{1,3}){3})", ln, re.I)
                if m_aac:
                    hint_ip = m_aac.group(1)
                    if _allow_reroute and hint_ip != self.host:
                        if self._switch_to_aac(hint_ip, ap, reason_label="CLI重定向提示",
                                               preserve_as_uac=True):
                            return self.client_table(ap, _allow_reroute=False)
                    raise ArubaError("控制器 %s 非该 AP 的 Active AAC (%s)" % (self.host, ln.strip()))
            return {"rows": [], "n_assoc": 0, "legend": r.legend,
                    "elapsed_ms": r.elapsed_ms}
        require_cols(rows, CLIENT_TABLE_REQUIRED, "client-table(%s)" % ap)
        n = None
        for l in r.legend:
            m = re.search(r"Num of associated clients:\s*(\d+)", l or "")
            if m:
                n = int(m.group(1))
        if n is None:
            n = len(rows)
        out = []
        for x in rows:
            hc, hr = parse_health(x.get("Client health (C/R)"))
            out.append({
                "mac": (x.get("MAC") or "").strip().lower(),
                "essid": x.get("ESSID"),
                "bssid": (x.get("BSSID") or "").strip().lower() or None,
                "assoc": x.get("Assoc_State"),
                "ps_state": x.get("PS_State"),
                "ps_qlen": to_int(x.get("PS_Qlen")),
                "phy_type": x.get("PHY_Type") or x.get("Phy"),
                "ht_state": x.get("HT_State"),
                "tx_chains": x.get("TX_Chains"),
                "mfp_status": x.get("MFP Status (C,R)"),
                "uapsd": x.get("UAPSD"),
                "twt": x.get("TWT"),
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
        safe_ap = validate_cli_arg(ap, "AP名称", allow_space=True)
        r = self.c.run("show ap monitor ap-list ap-name %s" % safe_ap)
        rows = [x for x in r.table("Monitored AP Table")
                if (x.get("bssid") or "").strip()]
        if not rows:
            raise ArubaError("monitor ap-list(%s): 0 行" % ap)
        require_cols(rows, MONITOR_TABLE_REQUIRED, "monitor ap-list(%s)" % ap)
        return [parse_monitor_row(x) for x in rows]

    def client_evidence(self, ap, mac, user_host=None, with_user_auth=True,
                        audit_out=None, seed_user=None):
        """终端侧全量只读证据: UAC(user mac / user log / datapath session / datapath user / arp / auth-tracebuf)
        + AAC(trail-info / mgmt-frames / association / client-match)。
        兼容 AOS 8.13 REST `show user mac` 省略顶层 Users 表而仅返回 `Association Table` + `... Stats` 的形态！"""
        safe_ap = validate_cli_arg(ap, "AP名称", allow_space=True)
        ev = {"mac": mac, "ts": time.time(),
              "iso": time.strftime("%Y-%m-%d %H:%M:%S"), "commands": {}}
        temp_uc = None
        if self.uac is not None and (not user_host or user_host == self.uac.host):
            uc = self.uac
        elif user_host and user_host != self.host:
            _tkw = {"timeout": self.c.timeout, "verify_tls": self.verify_tls}
            if self.raw_recorder is not None:
                _tkw["raw_recorder"] = self.raw_recorder
            temp_uc = ArubaClient(user_host, self._username, self._password, **_tkw)
            temp_uc.detect_port()
            temp_uc.login()
            uc = temp_uc
        else:
            uc = self.c
        try:
            client_ipv4 = None
            if with_user_auth:
                rows = []
                assoc_rows = []
                uac_stm_kv = {}
                um_err = None
                try:
                    r = uc.run("show user mac %s" % mac)
                    uac_stm_kv = r.kv()
                    assoc_rows = _ghost_filter(r.table("Association Table", required=False))
                    rows = _ghost_filter(r.table("Users", required=False))
                    if not rows:
                        # 严格校验列结构：绝不把 AOS 8.13 `<MAC>-<BSSID> Stats` (Parameter/Value) 误当 Users 行！
                        for tname, _t in r.tables.items():
                            if tname == "Association Table" or tname.strip().endswith("Stats"):
                                continue
                            cand = [x for x in _ghost_filter(_t)
                                    if any(k in x for k in ("IP", "Role", "Profile", "User Type"))]
                            if cand:
                                rows = cand
                                break
                except ArubaError as e:
                    um_err = str(e)[:200]

                ev["commands"]["user_log"] = probe_user_log(uc, mac)

                # 若 AOS 8.13 `show user mac` 未序列化 Users 表，依次从 locate 种子 / user_log / 单次 user-table 补齐！
                if not rows:
                    fallback_u = seed_user or self._cached_seed_user
                    if isinstance(fallback_u, list) and fallback_u:
                        rows = [x for x in fallback_u if isinstance(x, dict)]
                    elif isinstance(fallback_u, dict) and fallback_u:
                        rows = [fallback_u]

                if not rows:
                    # 从 70ms 的 user_log 流水无损提取最新发布的 IPv4 与 Role（如 gsm-ip-user-publish 192.0.2.50）
                    ul_lines = (ev["commands"]["user_log"] or {}).get("lines") or []
                    inferred_ip, inferred_role = None, None
                    for ln in reversed(ul_lines):
                        if not inferred_ip:
                            mip = (re.search(r"gsm-ip-user-publish\s+(\d{1,3}(?:\.\d{1,3}){3})\b", ln)
                                   or re.search(r"\bip[=: ]+(\d{1,3}(?:\.\d{1,3}){3})\b", ln, re.I))
                            if mip and mip.group(1) != "0.0.0.0":
                                inferred_ip = mip.group(1)
                        if not inferred_role:
                            mrl = (re.search(r"Role assigned\s*\*?\s+([^\s,]+)", ln)
                                   or re.search(r"\brole[=: ]+([^\s,]+)", ln, re.I))
                            if mrl:
                                inferred_role = mrl.group(1).strip()
                        if inferred_ip and inferred_role:
                            break
                    if inferred_ip or inferred_role:
                        a0 = assoc_rows[0] if assoc_rows else {}
                        ebp = "/".join([
                            str(a0.get("essid") or ""),
                            str(a0.get("bssid") or ""),
                            str(a0.get("phy") or ""),
                        ]).strip("/") or None
                        synth_u = {"MAC": mac, "IP": inferred_ip, "Role": inferred_role,
                                   "AP name": a0.get("Name") or ap,
                                   "Essid/Bssid/Phy": ebp,
                                   "User Type": "WIRELESS",
                                   "_source": "user-log"}
                        rows = [synth_u]
                        self._cached_seed_user = synth_u
                    else:
                        # 最终兜底：单次查询 user-table 缓存该 MAC 的 L3 用户行
                        try:
                            rut = uc.run("show user-table")
                            ut_hits = [x for x in rut.table("Users", required=False)
                                       if (x.get("MAC") or "").strip().lower() == mac]
                            if ut_hits:
                                rows = ut_hits
                                self._cached_seed_user = ut_hits
                        except ArubaError:
                            pass

                for row in rows:
                    ip = (row.get("IP") or "").strip()
                    if IPV4_RE.match(ip) and ip != "0.0.0.0":
                        client_ipv4 = ip
                        break

                um_rec = {
                    "host": uc.host, "rows": rows,
                    "note": (None if rows else "控制器 %s 无该 MAC L3 用户表项" % uc.host),
                }
                if uac_stm_kv:
                    um_rec["uac_stm_stats"] = uac_stm_kv
                if um_err:
                    um_rec["error"] = um_err
                ev["commands"]["user_mac"] = um_rec

                ev["commands"]["auth_tracebuf"] = probe_auth_tracebuf(uc, mac)
                if uc is not self.c and not (ev["commands"]["auth_tracebuf"].get("rows") or ev["commands"]["auth_tracebuf"].get("lines")):
                    aac_at = probe_auth_tracebuf(self.c, mac)
                    if aac_at.get("rows") or aac_at.get("lines"):
                        ev["commands"]["auth_tracebuf"] = aac_at
                if client_ipv4:
                    ev["commands"]["datapath_sessions"] = probe_datapath_sessions(uc, client_ipv4)
                    ev["commands"]["datapath_user_arp"] = probe_datapath_user_and_arp(uc, client_ipv4, mac)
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
                               "client-mac %s" % (safe_ap, mac))
                rows = _ghost_filter(r.table("Traced 802.11 Management Frames",
                                             required=False))
                ev["commands"]["mgmt_frames"] = {
                    "host": self.host, "rows": rows,
                    "note": (None if rows else
                             "0 帧: 管理帧抓包未使能(使能属 MM/Group 配置操作, 只读约束下不做)")}
            except ArubaError as e:
                ev["commands"]["mgmt_frames"] = {"host": self.host, "error": str(e)[:200]}
        finally:
            if temp_uc is not None:
                if audit_out is not None:
                    for rec in temp_uc.audit_log:
                        rec.setdefault("stage", "终端证据(UAC)")
                    audit_out.extend(temp_uc.audit_log)
                temp_uc.logout()
        return ev

    def radio_stats(self, ap, radio):
        safe_ap = validate_cli_arg(ap, "AP名称", allow_space=True)
        cmd = "show ap debug radio-stats ap-name %s radio %d advanced" % (safe_ap, int(radio))
        r = self.c.run(cmd)
        kv = r.kv()
        miss = [c for c in RADIO_STATS_REQUIRED if c not in kv]
        if miss:
            raise ArubaError("radio-stats(%s,r%s): 缺必需字段 %s" % (ap, radio, miss))
        keep = {}
        for k, v in kv.items():
            if re.search(r"time|byte|busy|frame|retry|retries|snr|noise|reset|"
                         r"channel|eirp|drop|aggr|mcs|nss|\bbw\b|mhz|wmm|powersave|"
                         r"crc|fcs|plcp|phy|err|interfer|cca|nav|beacon|mgmt|bcast|mcast|underrun|"
                         r"anul|reject|rts|cts|missed|buffer",
                         k, re.I):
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
            if re.search(r"time|byte|retry|retries|snr|rate|health|frame|drop|aggr|"
                         r"wmm|powersave|mcs|nss|\bbw\b|mhz|mbps|crc|fcs|err|decrypt|mic|"
                         r"missed|ack|uapsd|eapol|gi\(|refused|antenna",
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
            ap_radios = (self.ap_info or {}).get("radios") or []
            for row in ct["rows"]:
                b = (row.get("bssid") or "").strip().lower()
                info = bss.get(b)
                row["bss_chan"] = info["chan"] if info else None
                row["bss_band"] = info["band"] if info else None
                row["forwarding_mode"] = info.get("forwarding_mode") if info else None
                row["radio"] = _match_bss_to_radio(info, ap_radios) if info else None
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
    try:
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
        return 0
    finally:
        col.close()


def cmd_probe(a):
    col = Collector(a.host, a.user, a.password, port=a.port, timeout=a.timeout,
                    verify_tls=getattr(a, "verify_tls", False),
                    user_host=getattr(a, "user_host", "") or None)
    try:
        log("port=%s" % col.port)
        ap = col.ap_by_name(a.ap)
        if not ap:
            log("AP %r 不在控制器 active 表中。" % a.ap)
            return 2
        col.ap_info = ap
        bss = col.bss_table(a.ap)
        ap, bss = col.ensure_true_aac(a.ap, bss, preserve_as_uac=bool(a.victim_mac))
        radios = [r["radio"] for r in ap["radios"] if r.get("parsed")]
        snap = col.round(a.ap, radios, with_station=not a.no_station, bss=bss)
        snap["ac_clock"] = probe_clock(col.c)
        snap["cluster_health"] = probe_cluster_health(col.c)
        snap["aaa_servers"] = probe_aaa_servers(col.user_client)
        snap["ap_counters"] = probe_ap_counters(col.c, a.ap)
        snap["ap_gre_system"] = probe_ap_gre_and_system(col.c, a.ap)
        snap["ap_radar_logs"] = probe_ap_radar_logs(col.c, a.ap)
        snap["ap_arm_history"] = probe_ap_arm_history(col.c, a.ap)
        snap["ap_kickout_logs"] = probe_ap_kickout_logs(col.c, a.ap, a.victim_mac or None)
        snap["ap_assoc_failures"] = probe_ap_assoc_failures(col.c, a.ap, a.victim_mac or None)
        if a.outdir:
            os.makedirs(a.outdir, exist_ok=True)
            fn = os.path.join(a.outdir, "probe_%s.json" % a.tag)
            with open(fn, "w", encoding="utf-8") as f:
                json.dump(snap, f, ensure_ascii=False, indent=1)
            print("-> %s" % fn)
        return 0
    finally:
        col.close()


def _extract_client_context(ev, victim_mac=None, bss_table=None):
    """从首轮终端证据与 BSS 表提取完整上下文: IP/ESSID/BSSID/Band/ForwardingMode/Role/Profile/Auth/VLAN。"""
    ctx = {"mac": victim_mac, "ip": None, "essid": None, "bssid": None,
           "phy": None, "band": None, "forwarding_mode": None,
           "role": None, "aaa_profile": None, "auth_type": None, "vlan": None}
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
            if "6G" in ctx["phy"]:
                ctx["band"] = "6GHz"
            elif "5G" in ctx["phy"]:
                ctx["band"] = "5GHz"
            elif "2.4" in ctx["phy"]:
                ctx["band"] = "2.4GHz"
    tr_tabs = ((cmds.get("trail_info") or {}).get("tables") or {})
    for cti in (tr_tabs.get("Client Trail Info") or []) + (tr_tabs.get("Mobility Trail") or []):
        if cti.get("VLAN") and not ctx["vlan"]:
            ctx["vlan"] = str(cti.get("VLAN")).strip()
        if cti.get("ESSID") and not ctx["essid"]:
            ctx["essid"] = cti.get("ESSID")
        if cti.get("BSSID") and not ctx["bssid"]:
            ctx["bssid"] = str(cti.get("BSSID")).strip().lower()
    if bss_table:
        binfo = bss_table.get(ctx["bssid"] or "")
        if not binfo and ctx["essid"]:
            binfo = next((v for v in bss_table.values() if v.get("essid") == ctx["essid"]), None)
        if binfo:
            ctx["forwarding_mode"] = binfo.get("forwarding_mode")
            if not ctx["band"] and binfo.get("band"):
                ctx["band"] = binfo.get("band")
            if not ctx["essid"] and binfo.get("essid"):
                ctx["essid"] = binfo.get("essid")
    if not ctx["auth_type"]:
        arows = (cmds.get("auth_tracebuf") or {}).get("rows") or []
        alines = (cmds.get("auth_tracebuf") or {}).get("lines") or []
        atxt = (json.dumps(arows, ensure_ascii=False) + "\n" + "\n".join(alines)).lower()
        if "802.1x" in atxt or "dot1x" in atxt or "eap-" in atxt:
            ctx["auth_type"] = "802.1X"
        elif "wpa3" in atxt or "sae" in atxt:
            ctx["auth_type"] = "WPA3-SAE"
        elif "wpa2" in atxt or "psk" in atxt:
            ctx["auth_type"] = "WPA2-PSK"
        elif "open system" in atxt:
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
    uhost = getattr(a, "user_host", "") or ""
    vmac = norm_mac(a.victim_mac) if a.victim_mac else None
    raw_recorder = None
    raw_dir = None
    if getattr(a, "outdir", ""):
        os.makedirs(a.outdir, exist_ok=True)
        raw_dir = os.path.join(a.outdir, "raw")
        raw_recorder = RawShowRecorder(raw_dir)
    col = Collector(a.host, a.user, a.password, port=a.port, timeout=a.timeout,
                    logger=_log, verify_tls=getattr(a, "verify_tls", False),
                    user_host=uhost or None, raw_recorder=raw_recorder)
    try:
        _log("初始连接 AC=%s:%s%s" % (col.host, col.port, (" | UAC=%s" % col.uac.host) if col.uac else ""))
        ap = col.ap_by_name(a.ap)
        if not ap:
            _log("AP %r 不在控制器 active 表中。" % a.ap)
            return 2
        col.ap_info = ap
        bss = col.bss_table(a.ap)
        # 关键自愈防线：若传入的 host 并非真实 Active AAC（例如 Cluster Role 为 U (AAC=192.0.2.5)），自动切换至真实 AAC！
        ap, bss = col.ensure_true_aac(a.ap, bss, preserve_as_uac=bool(vmac))
        if col.uac is not None and not uhost:
            uhost = col.uac.host
        _log("确认采集平面: AAC=%s:%s (Cluster=%s)%s" % (
            col.host, col.port, ap.get("cluster_role") or "Standalone/Active",
            (" | UAC=%s" % col.uac.host) if col.uac else ""))

        radios = ([int(x) for x in a.radios.split(",")] if a.radios
                  else [r["radio"] for r in ap["radios"] if r.get("parsed")])

        # 统计每个 Radio 上挂载的 VAP(BSSID) 数量，用于检测 SSID Bloat 信标空口税
        vaps_per_radio = {}
        for _b, binfo in bss.items():
            rd_idx = _match_bss_to_radio(binfo, ap.get("radios") or [])
            if rd_idx is not None:
                vaps_per_radio[str(rd_idx)] = vaps_per_radio.get(str(rd_idx), 0) + 1

        max_stations = getattr(a, "max_stations", 0) or 0
        _log("AP %s radios=%s bss=%d (VAPs/radio=%s) rounds=%d interval=%.1fs station_stats=%s%s" % (
            a.ap, radios, len(bss), vaps_per_radio, a.rounds, a.interval, not a.no_station,
            (" (focus<=%d)" % max_stations) if max_stations else ""))
        os.makedirs(a.outdir, exist_ok=True)
        extra = dict(extra_meta or {})
        locate_audit = extra.pop("locate_audit", [])
        seed_user = extra.pop("locate_user", None)
        uac_audit = []
        meta = {"host": col.host, "port": col.port,
                "user_host": col.uac.host if col.uac else col.host,
                "ap": a.ap, "ap_info": ap,
                "bss_table": bss, "vaps_per_radio": vaps_per_radio,
                "radios": radios, "rounds": a.rounds,
                "interval": a.interval, "max_stations": max_stations,
                "raw_dir": "raw" if raw_dir else None,
                "started": time.strftime("%Y-%m-%d %H:%M:%S")}
        meta.update(extra)

        ctx = {}
        if vmac:
            meta["victim_mac"] = vmac
            _log("目标终端: %s (提取 UAC/AAC 双平面上下文与转发模式)" % vmac)
            bl_aac = probe_blacklist(col.c, vmac)
            if col.uac is not None and not bl_aac.get("blacklisted"):
                bl_uac = probe_blacklist(col.uac, vmac)
                if bl_uac.get("blacklisted"):
                    bl_aac = bl_uac
            meta["blacklist"] = bl_aac
            if meta["blacklist"].get("blacklisted"):
                _log("WARN 终端命中黑名单!")
            try:
                ev = col.client_evidence(a.ap, vmac, user_host=uhost,
                                         audit_out=uac_audit, seed_user=seed_user)
                meta["client_evidence_start"] = ev
                ctx = _extract_client_context(ev, vmac, bss_table=bss)
                if meta.get("forwarding_mode") and not ctx.get("forwarding_mode"):
                    ctx["forwarding_mode"] = meta["forwarding_mode"]
                meta["client_context"] = ctx
                dp = ev.get("commands", {}).get("datapath_sessions") or {}
                if dp.get("available"):
                    _log("datapath(start 1/8): 总会话=%d 业务D=%d(噪音D=%d) R重定向=%d Y(No-SYN)=%d" % (
                        dp.get("total_sessions", 0), dp.get("business_deny_count", 0),
                        dp.get("noise_deny_count", 0),
                        dp.get("redirect_count", 0), dp.get("nosyn_count", 0)))
                if ctx.get("role"):
                    meta["role_rights"] = probe_role_rights(col.user_client, ctx["role"])
                meta["ap_association"] = probe_ap_association(col.c, a.ap, vmac)
                # 从 association 表补齐 VLAN / BSSID / ESSID / PHY（解决 trail-info 无 VLAN 时的上下文补全）
                assoc_d = meta["ap_association"] or {}
                if assoc_d.get("vlan_id") and not ctx.get("vlan"):
                    ctx["vlan"] = assoc_d["vlan_id"]
                arow0 = assoc_d.get("assoc_row") or {}
                if arow0.get("bssid") and not ctx.get("bssid"):
                    ctx["bssid"] = str(arow0["bssid"]).strip().lower()
                if arow0.get("essid") and not ctx.get("essid"):
                    ctx["essid"] = str(arow0["essid"]).strip()
                if arow0.get("phy") and not ctx.get("phy"):
                    ctx["phy"] = str(arow0["phy"]).strip()
                meta["client_match_history"] = probe_client_match_history(col.c, vmac)
                if ctx.get("essid"):
                    meta["cluster_user_anchor"] = probe_cluster_user_anchor(
                        col.user_client, ctx["essid"], vmac,
                        username=a.user, password=a.password,
                        port=a.port, timeout=min(a.timeout, 12),
                        verify_tls=col.verify_tls, audit_out=uac_audit)
                    cua = meta["cluster_user_anchor"]
                    if cua.get("available"):
                        su_chk = cua.get("s_uac_check") or {}
                        _log("Cluster 用户锚点: Bucket=%s Active_UAC=%s Standby_UAC=%s%s" % (
                            cua.get("bucket"), cua.get("active_uac"), cua.get("standby_uac") or "无",
                            (" (S-UAC同步=%s, User/PTK=%s)" % (
                                "已就绪" if su_chk.get("synced") else "未同步!",
                                su_chk.get("counts_user_ptk") or "0/0")) if su_chk.get("checked") else ""))
                _log("终端上下文: IP=%s ESSID=%s 转发=%s Auth=%s Role=%s Profile=%s VLAN=%s Band=%s" % (
                    ctx.get("ip") or "无", ctx.get("essid") or "?", ctx.get("forwarding_mode") or "Tunnel",
                    ctx.get("auth_type") or "Open/未指定", ctx.get("role") or "?",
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
        meta["cluster_health"] = probe_cluster_health(
            col.c, client_vlan=ctx.get("vlan"),
            ap_ip=ap.get("ip"), peer_uac_ip=(col.uac.host if col.uac else None))

        if vmac:
            aaa_prof = ctx.get("aaa_profile")
            prof_res = (probe_aaa_profile(col.user_client, aaa_prof)
                        if aaa_prof else {"available": False, "uses_external_radius": None, "server_groups": []})
            meta["aaa_profile_info"] = prof_res
            auth_s = (ctx.get("auth_type") or "").lower()
            need_radius = False
            if prof_res.get("uses_external_radius") is True or prof_res.get("server_groups"):
                need_radius = True
            elif prof_res.get("uses_external_radius") is None and ("802.1x" in auth_s or "mac" in auth_s or "radius" in auth_s):
                need_radius = True
            if need_radius:
                meta["aaa_servers"] = probe_aaa_servers(col.user_client, allowed_groups=prof_res.get("server_groups") or None)
            else:
                skip_msg = "终端为非外部RADIUS接入 (Profile=%s, Auth=%s)，已跳过全局 RADIUS 组检查" % (
                    aaa_prof or "—", ctx.get("auth_type") or "Open/PSK")
                col.user_client.record_skip("show aaa server-group summary", skip_msg)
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
        meta["ap_arm_history"] = probe_ap_arm_history(col.c, a.ap)
        meta["ap_arm_rf_summary"] = probe_ap_arm_rf_summary(col.c, a.ap)
        # 大集群下跳过全网 show ap radio-summary（4000+ AP 单次耗时 ~6s），仅靠目标 AP radio-stats advanced 精准采集
        meta["radio_summary"] = {"available": False, "skipped": True, "radios": []}
        meta["ap_bss_detail"] = probe_bss_config_and_stats(col.c, a.ap, bssid=ctx.get("bssid"))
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
            _log("monitor ap-list: %d BSS (同频/主副重叠信道与邻频干扰审查证据)" % len(mon))
        except ArubaError as e:
            meta["monitor_ap_list"] = {"error": str(e)[:200]}
            _log("WARN monitor ap-list 失败: %s" % str(e)[:150])

        # 按架构规范已取消运维机侧 ICMP 双路 Ping 探测（避免现网禁 Ping 导致 100% 假丢包误报）
        ping_mon = None
        meta["ping_probe"] = {"available": False, "disabled": True,
                              "reason": "ICMP 探测已取消，改由控制器/AP 侧窗口增量射频与会话硬指标定界"}

        fn = os.path.join(a.outdir, "collect_%s.json" % a.tag)
        snaps = []
        prev_ct = None
        cancelled = False
        dp_target_total = 8
        dp_mid_target = max(0, dp_target_total - 2)  # start(1) + mid(6) + end(1) = 8
        dp_mid_samples = []
        dp_client_ip = (ctx.get("ip") or "") if vmac else ""
        dp_enabled = bool(vmac and dp_client_ip and IPV4_RE.match(dp_client_ip)
                          and dp_client_ip != "0.0.0.0" and not meta.get("bridge_mode_l2_only"))
        dp_mid_slots = {}
        if dp_enabled and a.rounds > 0:
            for k_i in range(dp_mid_target):
                r_idx = int((k_i + 1) * a.rounds / (dp_mid_target + 1))
                r_idx = max(0, min(a.rounds - 1, r_idx))
                dp_mid_slots[r_idx] = dp_mid_slots.get(r_idx, 0) + 1
        meta["datapath_samples"] = dp_mid_samples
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
                        return 3
                    time.sleep(max(0, a.interval - (time.time() - t0)))
                    continue
                s["round"] = i
                prev_ct = s["client_table"]
                # 若首轮 client_context 尚未补齐 BSSID/转发模式，从实时 client_table 补齐
                if vmac and not meta.get("client_context", {}).get("forwarding_mode"):
                    vrow = next((r for r in prev_ct.get("rows") or [] if r.get("mac") == vmac), None)
                    if vrow and vrow.get("forwarding_mode"):
                        meta.setdefault("client_context", {})["forwarding_mode"] = vrow["forwarding_mode"]
                snaps.append(s)
                n = len(s["client_table"]["rows"])
                _log("round %d/%d  clients=%d  %.1fs" % (i + 1, a.rounds, n, s["elapsed_s"]))
                # 均匀补采中间态 datapath session（目标总计 8 次：start + 6 mid + end）
                n_mid_here = dp_mid_slots.get(i, 0) if dp_enabled else 0
                for _m_i in range(n_mid_here):
                    if len(dp_mid_samples) >= dp_mid_target:
                        break
                    dp_m = probe_datapath_sessions(col.user_client, dp_client_ip)
                    dp_m["round"] = i
                    dp_m["iso"] = time.strftime("%Y-%m-%d %H:%M:%S")
                    dp_m["sample_seq"] = len(dp_mid_samples) + 2
                    dp_mid_samples.append(dp_m)
                    if dp_m.get("available"):
                        _log("datapath(%d/%d): 总会话=%d 业务D=%d(噪音D=%d) R重定向=%d Y(No-SYN)=%d" % (
                            dp_m["sample_seq"], dp_target_total,
                            dp_m.get("total_sessions", 0), dp_m.get("business_deny_count", 0),
                            dp_m.get("noise_deny_count", 0), dp_m.get("redirect_count", 0),
                            dp_m.get("nosyn_count", 0)))
                # Phase 2 按需驱动层兜底：仅在首轮受害者 client-stats 失败/0字节 或 ap_association 不可用时触发
                if i == 0 and vmac and not meta.get("client_info_start"):
                    v_st = (s.get("stations") or {}).get(vmac)
                    v_stats_empty = not (isinstance(v_st, dict) and v_st.get("kv"))
                    assoc_miss = not (meta.get("ap_association") or {}).get("available")
                    if v_stats_empty or assoc_miss:
                        ci_s = probe_client_info(col.c, vmac)
                        meta["client_info_start"] = ci_s
                        if ci_s.get("available"):
                            _log("驱动层兜底(start): show ap debug client-info 已触发 (RSSI=%s dBm, bw=%sMHz)"
                                 % (ci_s.get("smoothed_rssi"), ci_s.get("link_bandwidth_mhz")))
                        else:
                            _log("驱动层兜底(start): show ap debug client-info 未返回有效数据 (%s)"
                                 % (ci_s.get("note") or ci_s.get("error") or "empty"))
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
                        _log("双路延迟探针完成: AC均值=%sms | 终端 %s ICMP 无响应(禁 Ping 或跨网段隔离/NAT)" % (
                            acs.get("avg_ms"), pp.get("victim_ip")))
                    elif cs.get("sent"):
                        _log("双路延迟探针完成: AC均值=%sms(丢包%s%%) | 终端最低=%sms 均值=%sms P95=%sms 抖动=%sms 丢包=%s%% (附加P95=%sms)" % (
                            acs.get("avg_ms"), acs.get("loss_pct"),
                            cs.get("min_ms"), cs.get("avg_ms"), cs.get("p95_ms"), cs.get("jitter_ms"),
                            cs.get("loss_pct"), pp.get("wifi_delta_p95_ms")))

        meta["cancelled"] = cancelled
        if events_fn:
            meta["events"] = list(events_fn())
        meta["ap_gre_system_end"] = probe_ap_gre_and_system(col.c, a.ap, include_system=False)
        if ctx.get("bssid"):
            meta["ap_bss_detail_end"] = probe_bss_config_and_stats(col.c, a.ap, bssid=ctx.get("bssid"))
        if vmac:
            # Phase 2 按需驱动层兜底(end)：若 start 已触发或全窗口受害者 client-stats 均为空，则补采 end 形成窗口增量
            all_v_stats_empty = snaps and all(
                not (isinstance((sn.get("stations") or {}).get(vmac), dict) and (sn.get("stations") or {}).get(vmac).get("kv"))
                for sn in snaps
            )
            if meta.get("client_info_start") or all_v_stats_empty:
                ci_e = probe_client_info(col.c, vmac)
                meta["client_info_end"] = ci_e
                if ci_e.get("available"):
                    _log("驱动层兜底(end): show ap debug client-info 已采集（窗口增量就绪）")
            try:
                meta["client_evidence_end"] = col.client_evidence(
                    a.ap, vmac, user_host=uhost, audit_out=uac_audit, seed_user=seed_user)
                dp_e = (meta["client_evidence_end"].get("commands") or {}).get("datapath_sessions") or {}
                if dp_e.get("available"):
                    _log("datapath(end %d/8): 总会话=%d 业务D=%d(噪音D=%d) R重定向=%d Y(No-SYN)=%d" % (
                        len(dp_mid_samples) + 2,
                        dp_e.get("total_sessions", 0), dp_e.get("business_deny_count", 0),
                        dp_e.get("noise_deny_count", 0),
                        dp_e.get("redirect_count", 0), dp_e.get("nosyn_count", 0)))
                _log("终端证据(end)与双向 datapath session(end) 已采集")
            except ArubaError as e:
                meta["client_evidence_end"] = {"error": str(e)[:200]}
                _log("WARN 终端证据(end)失败: %s" % str(e)[:150])
        if not cancelled and not meta.get("bridge_mode_l2_only"):
            meta["global_user_map"] = probe_global_user_map(col.user_client)
            meta["global_datapath_samples"] = collect_global_datapath_series(
                col.user_client, rounds=5, interval=5.0,
                cancel_event=cancel_event, logger=_log)
        for rec in col.c.audit_log:
            rec.setdefault("stage", "采集(AAC)")
        if col.uac is not None:
            for rec in col.uac.audit_log:
                rec.setdefault("stage", "终端证据(UAC)")
            uac_audit = list(col.uac.audit_log) + uac_audit
        all_audit = list(locate_audit) + list(col._rerouted_audit) + list(col.c.audit_log) + list(uac_audit)
        meta["command_audit"] = all_audit
        meta["command_summary"] = summarize_command_audit(all_audit)
        if raw_recorder is not None:
            meta["raw_count"] = raw_recorder.count
        with open(fn, "w", encoding="utf-8") as f:
            json.dump({"meta": meta, "snaps": snaps}, f, ensure_ascii=False, indent=1)
        if raw_recorder is not None:
            _log("原始 show 命令已完整保存至: %s (%d 条)" % (raw_dir, raw_recorder.count))
        _log("done -> %s (%d snaps%s)" % (fn, len(snaps), ", cancelled" if cancelled else ""))
        return 0 if snaps else 3
    finally:
        col.close()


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
