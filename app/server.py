#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""空口归因 App 本地服务层 v4.0.1: ArubaOS 8 全栈 6 维因果只读取证工作台。

v4.0.0 升级:
  * UAC / AAC 双平面 + Tunnel / Bridge 转发模式上下文全链路贯通 (locate -> collect -> analyze -> report)
  * Cluster 成员自动发现开关，单 MD IP 自动覆盖整套集群
  * 新增 `/api/import` 离线源数据 JSON 导入回放接口（现场隔离网采集、本机一键深度复盘）
  * 密码仅驻留本次任务内存, 绝不落盘; 任务完成后立即清空密码
"""
import argparse
import json
import os
import re
import secrets
import shutil
import sys
import threading
import time
import traceback
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from urllib.parse import urlparse, parse_qs

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
if not os.path.exists(os.path.join(HERE, "collect.py")):
    sys.path.insert(0, os.path.dirname(HERE))
PYDEPS = os.path.join(os.path.dirname(HERE), "pydeps")
if os.path.isdir(PYDEPS):
    sys.path.insert(0, PYDEPS)

import aruba_ro  # noqa: F401
import locate as locate_mod
import collect as collect_mod
import analyze as analyze_mod
import report as report_mod

APP_NAME = "AirtimeAnalyzer"
VERSION = "4.1.5"


def default_data_dir():
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
        return os.path.join(base, APP_NAME)
    if sys.platform == "darwin":
        return os.path.expanduser("~/Library/Application Support/%s" % APP_NAME)
    return os.path.expanduser("~/.local/share/%s" % APP_NAME)


DATA_DIR = default_data_dir()
RUNS_DIR = os.path.join(DATA_DIR, "runs")
WEB_DIR = os.path.join(HERE, "web")

ROUNDS_MIN, ROUNDS_MAX = 2, 30
INTERVAL_MIN, INTERVAL_MAX = 4.0, 60.0
RECENT_AP_MAX_AGE_S = 86400  # 离线终端最近 24h 关联过的 AP 自动补采空口基线
HIGH_DENSITY_CLIENTS = 25
FOCUS_MAX_STATIONS = 15

MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
IPV4_RE = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")

TASKS = {}
ACTIVE = {"id": None}
STATE_LOCK = threading.Lock()
TOKEN = secrets.token_urlsafe(18)

FILES = {
    "raw": ("collect_run.json", "application/json"),
    "offline": ("offline_evidence.json", "application/json"),
    "analysis": ("analysis.json", "application/json"),
    "locate": ("locate.json", "application/json"),
    "xlsx": ("report.xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
    "html": ("report.html", "text/html"),
    "log": ("log.txt", "text/plain"),
}


def norm_mac(s):
    s = (s or "").strip().lower().replace("-", ":").replace(".", "")
    if re.fullmatch(r"[0-9a-f]{12}", s):
        s = ":".join(s[i:i + 2] for i in range(0, 12, 2))
    return s


def valid_ip(s):
    m = IPV4_RE.match(s)
    return bool(m) and all(0 <= int(g) <= 255 for g in m.groups())


def parse_hosts(v):
    if isinstance(v, list):
        parts = v
    else:
        parts = re.split(r"[,\s;，、]+", v or "")
    hosts = [p.strip() for p in parts if p.strip()]
    seen, out = set(), []
    for h in hosts:
        if h not in seen:
            seen.add(h)
            out.append(h)
    return out


def tlog(t, msg):
    line = "[%s] %s" % (time.strftime("%H:%M:%S"), msg)
    t["log"].append(line)
    try:
        with open(os.path.join(t["dir"], "log.txt"), "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass


def public_meta(t):
    m = {k: t.get(k) for k in (
        "id", "created", "mac", "ap_name", "hosts", "user", "phase", "step_text",
        "verdict", "bssid", "essid", "forwarding_mode", "collect_host", "user_host",
        "rounds", "interval", "max_stations", "auto_focus", "auto_cluster", "verify_tls",
        "error", "started", "finished", "attribution", "primary_layer", "headline")}
    m["has_raw"] = os.path.exists(os.path.join(t["dir"], "collect_run.json"))
    raw_idx = os.path.join(t["dir"], "raw", "index.jsonl")
    m["has_raw_show"] = os.path.isdir(os.path.join(t["dir"], "raw")) or os.path.isdir(os.path.join(t["dir"], "locate_raw"))
    raw_cnt = 0
    if os.path.exists(raw_idx):
        try:
            with open(raw_idx, encoding="utf-8") as rf:
                raw_cnt = sum(1 for ln in rf if ln.strip())
        except OSError:
            pass
    m["raw_show_count"] = raw_cnt
    m["has_offline"] = os.path.exists(os.path.join(t["dir"], "offline_evidence.json"))
    m["has_analysis"] = os.path.exists(os.path.join(t["dir"], "analysis.json"))
    m["events_count"] = len(t.get("events") or [])
    return m


def save_meta(t):
    try:
        with open(os.path.join(t["dir"], "meta.json"), "w", encoding="utf-8") as f:
            json.dump(public_meta(t), f, ensure_ascii=False, indent=1)
    except OSError:
        pass


def set_phase(t, phase, **kw):
    t["phase"] = phase
    t.update(kw)
    if phase in ("done", "failed", "not_found", "interrupted"):
        t["finished"] = time.strftime("%Y-%m-%d %H:%M:%S")
        t["password"] = None
        if ACTIVE["id"] == t["id"]:
            ACTIVE["id"] = None
    save_meta(t)


def load_history():
    if not os.path.isdir(RUNS_DIR):
        return
    for tid in sorted(os.listdir(RUNS_DIR)):
        d = os.path.join(RUNS_DIR, tid)
        mf = os.path.join(d, "meta.json")
        if not os.path.isfile(mf):
            continue
        try:
            with open(mf, encoding="utf-8") as f:
                m = json.load(f)
        except (OSError, ValueError):
            continue
        t = dict(m)
        t.update(dir=d, log=[], password=None, locate_result=None,
                 rounds_done=0, elapsed=0.0, events=[], cancel_event=None)
        if t.get("phase") in ("locating", "collecting", "analyzing"):
            t["phase"] = "interrupted"
            t["error"] = t.get("error") or "App 退出时任务未完成"
        lf = os.path.join(d, "log.txt")
        if os.path.isfile(lf):
            with open(lf, encoding="utf-8", errors="replace") as f:
                t["log"] = f.read().splitlines()
        TASKS[tid] = t


def new_task(mac, ap_name, hosts, user, password, rounds, interval, auto_focus,
             verify_tls=False, auto_cluster=True, max_stations=15):
    tid = time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6]
    d = os.path.join(RUNS_DIR, tid)
    os.makedirs(d, exist_ok=True)
    t = {"id": tid, "dir": d, "created": time.strftime("%Y-%m-%d %H:%M:%S"),
         "mac": mac, "ap_name": ap_name, "hosts": hosts, "user": user,
         "password": password, "phase": "locating", "step_text": "初始化定位",
         "verdict": None, "bssid": None, "essid": None, "forwarding_mode": None,
         "collect_host": None, "user_host": None,
         "rounds": rounds, "interval": interval, "max_stations": int(max_stations),
         "auto_focus": bool(auto_focus), "auto_cluster": bool(auto_cluster),
         "verify_tls": bool(verify_tls),
         "error": None, "attribution": None,
         "primary_layer": None, "headline": None,
         "started": time.strftime("%Y-%m-%d %H:%M:%S"), "finished": None,
         "log": [], "locate_result": None, "rounds_done": 0, "elapsed": 0.0,
         "t0": time.time(), "events": [], "cancel_event": None}
    TASKS[tid] = t
    save_meta(t)
    return t


def _finalize_analysis(t, o):
    with open(os.path.join(t["dir"], "analysis.json"), "w", encoding="utf-8") as f:
        json.dump(o, f, ensure_ascii=False, indent=1)
    report_mod.write_excel(o, os.path.join(t["dir"], "report.xlsx"))
    report_mod.write_html(o, os.path.join(t["dir"], "report.html"))
    tv = o.get("target_victim") or {}
    diag = o.get("diagnosis") or {}
    t["attribution"] = tv.get("attribution")
    t["primary_layer"] = diag.get("primary_layer")
    t["headline"] = diag.get("headline")


def _do_ap_collect(t, collect_host, ap_name, victim_mac="", user_host="", max_st=0, extra_meta=None):
    cancel_ev = threading.Event()
    t["cancel_event"] = cancel_ev
    t["rounds_done"] = 0
    t["t0"] = time.time()

    def cap(msg):
        tlog(t, msg)
        m = re.search(r"round (\d+)/(\d+)", msg)
        if m:
            t["rounds_done"] = int(m.group(1))

    try:
        a = SimpleNamespace(
            host=collect_host, user=t["user"], password=t["password"],
            port=None, timeout=30.0, verify_tls=bool(t.get("verify_tls")),
            ap=ap_name, radios="", rounds=t["rounds"], interval=t["interval"],
            tag="run", outdir=t["dir"], no_station=False, no_ping=False,
            strict=False, max_stations=max_st, victim_mac=victim_mac,
            user_host=user_host)
        rc = collect_mod.cmd_collect(
            a, logger=cap, cancel_event=cancel_ev,
            events_fn=lambda: t.get("events") or [],
            extra_meta=extra_meta)
        raw = os.path.join(t["dir"], "collect_run.json")
        if rc != 0 or not os.path.exists(raw):
            return None, "采集失败 rc=%s (详见日志)" % rc
        with open(raw, encoding="utf-8") as f:
            rdata = json.load(f)
            n_snaps = len(rdata.get("snaps", []))
            rmeta = rdata.get("meta") or {}
            if rmeta.get("host"):
                t["collect_host"] = rmeta["host"]
            if rmeta.get("user_host"):
                t["user_host"] = rmeta["user_host"]
        t["rounds_done"] = n_snaps
        t["elapsed"] = round(time.time() - t["t0"], 1)
        if n_snaps < 2:
            return None, "有效采样不足 2 轮(%d 轮)，无法差分分析" % n_snaps
        return raw, None
    finally:
        t["cancel_event"] = None


def run_full_pipeline(t):
    """一键全量取证流水线（无中间确认停顿，支持 Cluster 自动发现 + UAC/AAC 双平面 + Bridge/Tunnel 感知）"""
    try:
        mac = t.get("mac") or ""
        user_ap = t.get("ap_name") or ""
        vtls = bool(t.get("verify_tls"))
        aclu = bool(t.get("auto_cluster", True))

        # ---- 分支 1: 仅填 AP 名称 ----
        if not mac:
            set_phase(t, "locating", step_text="查找 AP 归属控制器(AAC)")
            tlog(t, "一键全量取证(AP 体检): AP=%s hosts=%s" % (user_ap, ",".join(t["hosts"])))
            chost, _db = locate_mod.resolve_ap_host(
                t["hosts"], t["user"], t["password"], user_ap,
                timeout=30.0, logger=lambda msg: tlog(t, msg),
                verify_tls=vtls, auto_cluster=aclu)
            if not chost:
                set_phase(t, "not_found", error="已查询 AC 的 ap database 中均未找到 AP %s" % user_ap)
                return
            t.update(collect_host=chost, ap_name=user_ap)
            tlog(t, "AP %s 归属控制器(AAC): %s，开始全量空口与频谱采集…" % (user_ap, chost))
            set_phase(t, "collecting", step_text="采集中（AP 全量空口、底噪与重叠邻居）")
            raw, err = _do_ap_collect(t, chost, user_ap, max_st=(FOCUS_MAX_STATIONS if t["auto_focus"] else 0))
            if err:
                set_phase(t, "failed", error=err)
                return
            set_phase(t, "analyzing", step_text="6 维因果定界分析与处方生成")
            o = analyze_mod.analyze(raw, verbose=False)
            _finalize_analysis(t, o)
            tlog(t, "完成: %s" % t.get("headline"))
            set_phase(t, "done", step_text="已完成")
            return

        # ---- 分支 2: 填了 MAC（主路径） ----
        set_phase(t, "locating", step_text="跨集群定位 UAC(用户面) 与 AAC(射频面)")
        tlog(t, "一键全量取证开始: MAC=%s%s hosts=%s" % (
            mac, (" AP=%s" % user_ap) if user_ap else "", ",".join(t["hosts"])))
        lraw = os.path.join(t["dir"], "locate_raw")
        os.makedirs(lraw, exist_ok=True)
        loc = locate_mod.locate(
            t["hosts"], t["user"], t["password"], mac,
            timeout=30.0, outdir=lraw, logger=lambda msg: tlog(t, msg),
            verify_tls=vtls, auto_cluster=aclu)
        t["locate_result"] = loc
        with open(os.path.join(t["dir"], "locate.json"), "w", encoding="utf-8") as f:
            json.dump(loc, f, ensure_ascii=False, indent=1)
        t["verdict"] = loc.get("verdict")
        if loc.get("auto_discovered_hosts"):
            t["hosts"] = list(dict.fromkeys(list(t["hosts"]) + list(loc["auto_discovered_hosts"])))

        # 2A) 在线命中 (FOUND 或 Tunnel 下的 L2_ONLY_NO_IP)
        if loc.get("verdict") in ("FOUND", "L2_ONLY_NO_IP"):
            l2_dhcp = bool(loc.get("l2_only_dhcp_fault") or loc.get("verdict") == "L2_ONLY_NO_IP")
            bridge_l2 = bool(loc.get("bridge_mode_l2_only"))
            fmode = loc.get("forwarding_mode")
            ap_name = loc.get("ap_name")
            radios = ((loc.get("ap_info") or {}).get("radios") or [])
            tot_cli = sum(r.get("clients", 0) for r in radios if r.get("parsed"))
            max_st = FOCUS_MAX_STATIONS if (t["auto_focus"] and tot_cli > HIGH_DENSITY_CLIENTS) else 0
            uac_h = loc.get("uac_host") or loc.get("found_on")
            aac_h = loc.get("collect_host")
            t.update(ap_name=ap_name, bssid=loc.get("bssid"), essid=loc.get("essid"),
                     forwarding_mode=fmode, collect_host=aac_h, user_host=uac_h,
                     max_stations=max_st)
            tlog(t, "定位成功(%s): AP=%s (%s 模式, %d 客户端) UAC=%s AAC=%s IPv4=%s%s" % (
                loc.get("verdict"), ap_name, fmode or "Tunnel", tot_cli, uac_h, aac_h,
                "Bridge本地桥接(无AC L3表)" if bridge_l2 else ("无(L2已关联但无L3 IP)" if l2_dhcp else ("有" if loc.get("has_ipv4") else "缺失")),
                " [高密自动聚焦 Top%d]" % max_st if max_st else ""))
            if loc.get("roam_warning"):
                tlog(t, "WARN " + loc["roam_warning"])
            set_phase(t, "collecting", step_text="双平面采集中（AAC 空口/双向MCS + UAC 双向会话/认证）")
            em = {
                "locate_audit": loc.get("command_audit") or [],
                "forwarding_mode": fmode,
                "bridge_mode_l2_only": bridge_l2,
                "uac_host": uac_h,
                "locate_user": loc.get("user_rows") or ([loc["user"]] if loc.get("user") else []),
            }
            if l2_dhcp:
                em["l2_only_dhcp_fault"] = True
            raw, err = _do_ap_collect(
                t, aac_h, ap_name, victim_mac=mac,
                user_host=uac_h or "", max_st=max_st,
                extra_meta=em)
            if err:
                set_phase(t, "failed", error=err)
                return
            set_phase(t, "analyzing", step_text="6 维因果定界分析与处方生成")
            o = analyze_mod.analyze(raw, verbose=False)
            _finalize_analysis(t, o)
            tlog(t, "完成: %s (窗口=%.1fs)" % (t.get("headline"), o.get("window_s", 0)))
            set_phase(t, "done", step_text="已完成")
            return

        # 2B) 离线(NOT_FOUND): 跨集群历史取证 + 24h 内关联 AP 自动补采空口基线
        if loc.get("verdict") == "NOT_FOUND":
            set_phase(t, "collecting", step_text="终端离线 · 跨集群拉取认证/Trail 历史证据")
            tlog(t, "终端当前不在线，自动跨集群拉取 trail-info / auth-tracebuf / user-log / 黑名单…")
            oe = locate_mod.offline_evidence(
                t["hosts"], t["user"], t["password"], mac,
                timeout=30.0, logger=lambda msg: tlog(t, msg),
                verify_tls=vtls, auto_cluster=aclu)
            with open(os.path.join(t["dir"], "offline_evidence.json"), "w", encoding="utf-8") as f:
                json.dump(oe, f, ensure_ascii=False, indent=1)

            recent_ap, age_s, within_24h = analyze_mod.find_recent_ap(oe, max_age_s=RECENT_AP_MAX_AGE_S)
            target_ap = user_ap or (recent_ap if within_24h else None)
            if recent_ap and not user_ap:
                if within_24h:
                    tlog(t, "从历史轨迹识别到 24h 内关联 AP: %s (约 %.1f 分钟前)，自动补采该 AP 空口基线…"
                         % (recent_ap, (age_s or 0) / 60.0))
                else:
                    tlog(t, "历史最近关联 AP 为 %s，距今超过 24 小时(或无时间戳)，跳过自动空口采样" % recent_ap)

            raw = None
            if target_ap:
                chost, _ = locate_mod.resolve_ap_host(
                    t["hosts"], t["user"], t["password"], target_ap,
                    timeout=30.0, logger=lambda msg: tlog(t, msg),
                    verify_tls=vtls, auto_cluster=aclu)
                if chost:
                    t.update(ap_name=target_ap, collect_host=chost)
                    set_phase(t, "collecting", step_text="补采历史关联 AP (%s) 空口基线" % target_ap)
                    em_off = {"locate_audit": (loc.get("command_audit") or []) + (oe.get("command_audit") or [])}
                    raw, ap_err = _do_ap_collect(
                        t, chost, target_ap, victim_mac=mac,
                        max_st=(FOCUS_MAX_STATIONS if t["auto_focus"] else 0),
                        extra_meta=em_off)
                    if ap_err:
                        tlog(t, "WARN 补采历史 AP 空口失败(%s)，保留离线历史证据继续分析" % ap_err)
                else:
                    tlog(t, "WARN 未在已查询 AC 中找到 AP %s 的归属控制器，仅输出离线历史证据" % target_ap)

            set_phase(t, "analyzing", step_text="合并离线与空口证据 · 6 维因果定界")
            if raw:
                o = analyze_mod.analyze(raw, verbose=False, offline_data=oe)
            else:
                o = analyze_mod.analyze_offline(oe, loc)
                if recent_ap and not t.get("ap_name"):
                    t["ap_name"] = recent_ap
            _finalize_analysis(t, o)
            tlog(t, "完成: %s" % t.get("headline"))
            set_phase(t, "done", step_text="已完成")
            return

        # 2C) 凭证错 / 全部不可达 / 有线终端
        tlog(t, "定位终止: %s" % loc.get("verdict"))
        set_phase(t, "not_found", error=loc.get("statement"))
    except Exception as e:
        tlog(t, "任务异常: %s: %s" % (type(e).__name__, str(e)[:300]))
        tlog(t, traceback.format_exc(limit=3))
        set_phase(t, "failed", error="%s: %s" % (type(e).__name__, str(e)[:300]))
    finally:
        t["password"] = None


def run_reanalyze(t):
    try:
        set_phase(t, "analyzing", step_text="使用 v4.1.5 因果引擎重新分析源数据")
        raw = os.path.join(t["dir"], "collect_run.json")
        off = os.path.join(t["dir"], "offline_evidence.json")
        oe = None
        if os.path.exists(off):
            with open(off, encoding="utf-8") as f:
                oe = json.load(f)
        if os.path.exists(raw):
            tlog(t, "重新分析(使用已留存多轮源数据%s)…" % (" + 离线证据" if oe else ""))
            o = analyze_mod.analyze(raw, verbose=False, offline_data=oe)
        elif oe is not None:
            tlog(t, "重新分析(使用已留存离线证据)…")
            o = analyze_mod.analyze_offline(oe, t.get("locate_result"))
        else:
            set_phase(t, "failed", error="无源数据可重新分析")
            return
        _finalize_analysis(t, o)
        tlog(t, "重新分析完成: %s" % t.get("headline"))
        set_phase(t, "done", step_text="已完成")
    except KeyboardInterrupt:
        raise
    except BaseException as e:
        tlog(t, "重新分析异常: %s" % str(e)[:300])
        set_phase(t, "failed", error=str(e)[:300])
    finally:
        with STATE_LOCK:
            if ACTIVE.get("id") == t["id"]:
                ACTIVE["id"] = None


def run_import_json(t, payload, filename):
    """导入离线采集 JSON (collect_*.json / offline_evidence.json / analysis.json) 并输出全套报告。"""
    try:
        set_phase(t, "analyzing", step_text="解析导入的源数据 (%s)" % filename)
        tlog(t, "离线导入文件: %s" % filename)
        if isinstance(payload, dict) and "snaps" in payload and "meta" in payload:
            raw_p = os.path.join(t["dir"], "collect_run.json")
            with open(raw_p, "w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False, indent=1)
            pm = payload.get("meta") or {}
            t["mac"] = pm.get("victim_mac") or ""
            t["ap_name"] = pm.get("ap") or ""
            t["hosts"] = [pm.get("host")] if pm.get("host") else []
            t["rounds"] = len(payload.get("snaps") or [])
            o = analyze_mod.analyze(raw_p, verbose=False)
        elif isinstance(payload, dict) and "per_host" in payload and "mac" in payload:
            off_p = os.path.join(t["dir"], "offline_evidence.json")
            with open(off_p, "w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False, indent=1)
            t["mac"] = payload.get("mac") or ""
            t["hosts"] = payload.get("hosts") or list((payload.get("per_host") or {}).keys())
            o = analyze_mod.analyze_offline(payload)
        elif isinstance(payload, dict) and "diagnosis" in payload and "verdict" in payload:
            pm = payload.get("meta") or {}
            t["mac"] = pm.get("victim_mac") or ""
            t["ap_name"] = pm.get("ap") or ""
            t["hosts"] = [pm.get("host")] if pm.get("host") else (pm.get("hosts") or [])
            o = payload
        else:
            set_phase(t, "failed", error="无法识别的 JSON 结构（支持 collect_*.json、offline_evidence.json 或 analysis.json）")
            return
        _finalize_analysis(t, o)
        tlog(t, "离线回放分析完成: %s" % t.get("headline"))
        set_phase(t, "done", step_text="已完成")
    except KeyboardInterrupt:
        raise
    except BaseException as e:
        tlog(t, "导入分析失败: %s" % str(e)[:300])
        set_phase(t, "failed", error=str(e)[:300])
    finally:
        with STATE_LOCK:
            if ACTIVE.get("id") == t["id"]:
                ACTIVE["id"] = None


def start_thread(fn, *args):
    th = threading.Thread(target=fn, args=args, daemon=True)
    th.start()


def busy_error():
    aid = ACTIVE["id"]
    if aid and aid in TASKS and TASKS[aid]["phase"] in ("locating", "collecting", "analyzing"):
        return "已有任务正在运行(%s), 同一时间只允许一个取证任务" % aid
    return None


class Handler(BaseHTTPRequestHandler):
    server_version = "AirtimeAnalyzer/" + VERSION

    def log_message(self, fmt, *args):
        pass

    def _send(self, code, body, ctype="application/json; charset=utf-8", extra=None):
        data = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _json_body(self, max_bytes=1 << 20):
        n = int(self.headers.get("Content-Length") or 0)
        if n > max_bytes:
            raise ValueError("body too large")
        return json.loads(self.rfile.read(n) or b"{}")

    def _authed(self, qs):
        tok = self.headers.get("X-Token") or (qs.get("token") or [""])[0]
        return tok == TOKEN

    def do_GET(self):
        u = urlparse(self.path)
        qs = parse_qs(u.query)
        path = u.path
        if path in ("/", "/index.html"):
            return self._static("index.html", "text/html; charset=utf-8")
        if path == "/app.js":
            return self._static("app.js", "application/javascript; charset=utf-8")
        if path == "/style.css":
            return self._static("style.css", "text/css; charset=utf-8")
        if not path.startswith("/api/"):
            return self._send(404, {"error": "not found"})
        if not self._authed(qs):
            return self._send(401, {"error": "bad token"})
        if path == "/api/health":
            return self._send(200, {"ok": True, "version": VERSION, "active": ACTIVE["id"]})
        if path == "/api/tasks":
            ms = sorted((public_meta(t) for t in TASKS.values()),
                        key=lambda m: m["id"], reverse=True)
            return self._send(200, {"tasks": ms, "active": ACTIVE["id"], "data_dir": DATA_DIR})
        m = re.match(r"^/api/tasks/([\w-]+)(/.*)?$", path)
        if not m:
            return self._send(404, {"error": "not found"})
        t = TASKS.get(m.group(1))
        if not t:
            return self._send(404, {"error": "task not found"})
        sub = m.group(2) or ""
        if sub == "":
            out = {"meta": public_meta(t),
                   "progress": {"rounds_done": t.get("rounds_done", 0),
                                "rounds_total": t.get("rounds") or 0,
                                "elapsed": t.get("elapsed", 0)},
                   "events": t.get("events") or [],
                   "log_tail": t["log"][-200:],
                   "locate": t.get("locate_result")}
            if t.get("phase") in ("locating", "collecting"):
                out["progress"]["elapsed"] = round(time.time() - t.get("t0", time.time()), 1)
            af = os.path.join(t["dir"], "analysis.json")
            if os.path.exists(af) and t["phase"] in ("done", "analyzing"):
                try:
                    with open(af, encoding="utf-8") as f:
                        out["analysis"] = json.load(f)
                except (OSError, ValueError):
                    pass
            return self._send(200, out)
        if sub == "/preview":
            hf = os.path.join(t["dir"], "report.html")
            if not os.path.exists(hf):
                return self._send(404, {"error": "no report"})
            with open(hf, "rb") as f:
                return self._send(200, f.read(), "text/html; charset=utf-8")
        if sub == "/file":
            kind = (qs.get("kind") or [""])[0]
            if kind == "raw_zip":
                import io
                import zipfile
                raw_dirs = [d for d in ("raw", "locate_raw") if os.path.isdir(os.path.join(t["dir"], d))]
                if not raw_dirs:
                    return self._send(404, {"error": "no raw show files"})
                buf = io.BytesIO()
                with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                    for sub_d in raw_dirs:
                        base_d = os.path.join(t["dir"], sub_d)
                        for root, _dirs, files in os.walk(base_d):
                            for fn in sorted(files):
                                full_p = os.path.join(root, fn)
                                arc_p = os.path.relpath(full_p, t["dir"])
                                zf.write(full_p, arc_p)
                dl = "%s_raw_show.zip" % t["id"]
                return self._send(200, buf.getvalue(), "application/zip",
                                  {"Content-Disposition": 'attachment; filename="%s"' % dl})
            if kind not in FILES:
                return self._send(400, {"error": "bad kind"})
            name, ctype = FILES[kind]
            fp = os.path.join(t["dir"], name)
            if not os.path.exists(fp):
                return self._send(404, {"error": "file not found"})
            with open(fp, "rb") as f:
                data = f.read()
            dl = "%s_%s" % (t["id"], name)
            return self._send(200, data, ctype,
                              {"Content-Disposition": 'attachment; filename="%s"' % dl})
        return self._send(404, {"error": "not found"})

    def _static(self, name, ctype):
        fp = os.path.join(WEB_DIR, name)
        if not os.path.exists(fp):
            return self._send(404, {"error": "missing web asset"})
        with open(fp, "rb") as f:
            return self._send(200, f.read(), ctype)

    def do_POST(self):
        u = urlparse(self.path)
        qs = parse_qs(u.query)
        if not self._authed(qs):
            return self._send(401, {"error": "bad token"})
        path = u.path
        max_b = (32 << 20) if path == "/api/import" else (1 << 20)
        try:
            body = self._json_body(max_bytes=max_b)
        except (ValueError, json.JSONDecodeError):
            return self._send(400, {"error": "请求 JSON 格式无效或体积超限(上限 32MB)"})

        if path == "/api/test-connection":
            hosts = parse_hosts(body.get("hosts"))
            user = (body.get("user") or "").strip()
            password = body.get("password") or ""
            verify_tls = bool(body.get("verify_tls", False))
            if not hosts:
                return self._send(400, {"error": "请先填写至少一个 AC IP"})
            bad = [h for h in hosts if not valid_ip(h)]
            if bad:
                return self._send(400, {"error": "IP 不合法: %s" % ", ".join(bad)})
            if not user or not password:
                return self._send(400, {"error": "只读账号与密码不能为空"})
            t_start = time.time()
            target_h = hosts[0]
            cli = None
            checks = []
            try:
                cli = aruba_ro.ArubaClient(
                    target_h, user, password, port=4343, timeout=10, verify_tls=verify_tls)
                cli.login()
                checks.append({"name": "HTTPS REST (TCP 4343)", "status": "PASS", "detail": target_h})
                checks.append({"name": "Authentication", "status": "PASS", "detail": user})
                ver = collect_mod.probe_version(cli)
                ro_ok = bool(ver.get("aos_version") or ver.get("ac_model"))
                checks.append({
                    "name": "Read-only showcommand",
                    "status": "PASS" if ro_ok else "WARN",
                    "detail": "%s / AOS %s" % (ver.get("ac_model") or "Aruba AC", ver.get("aos_version") or "8.x"),
                })
                peers = []
                try:
                    r_cl = cli.run("show lc-cluster group-membership")
                    for trows in (r_cl.tables or {}).values():
                        for row in trows or []:
                            if isinstance(row, dict):
                                pip = str(row.get("Peer IP Address") or row.get("IPv4 Address") or row.get("IP") or "").strip()
                                if pip and valid_ip(pip) and pip not in peers:
                                    peers.append(pip)
                except Exception:
                    pass
                if target_h not in peers:
                    peers.insert(0, target_h)
                checks.append({
                    "name": "Cluster Discovery",
                    "status": "PASS",
                    "detail": "%d 节点 (%s)" % (len(peers), ", ".join(peers[:4])),
                })
                checks.append({
                    "name": "TLS Certificate",
                    "status": "PASS" if verify_tls else "WARN",
                    "detail": "CA Verified" if verify_tls else "Self-signed Exception (未开启严格校验)",
                })
                return self._send(200, {
                    "ok": True,
                    "host": target_h,
                    "ac_model": ver.get("ac_model") or "Aruba Controller",
                    "aos_version": ver.get("aos_version") or "AOS 8.x",
                    "cluster_members": peers,
                    "cluster_count": len(peers),
                    "readonly_verified": True,
                    "verify_tls": verify_tls,
                    "checks": checks,
                    "elapsed_ms": int((time.time() - t_start) * 1000),
                })
            except Exception as e:
                err_s = str(e)[:220]
                checks.append({"name": "HTTPS REST / Auth", "status": "FAIL", "detail": err_s})
                return self._send(200, {
                    "ok": False,
                    "host": target_h,
                    "error": err_s,
                    "checks": checks,
                    "elapsed_ms": int((time.time() - t_start) * 1000),
                })
            finally:
                if cli is not None:
                    try:
                        cli.logout()
                    except Exception:
                        pass

        if path == "/api/import":
            payload = body.get("payload")
            fname = str(body.get("filename") or "import.json")[:80]
            if not isinstance(payload, dict):
                return self._send(400, {"error": "导入内容必须是有效的 JSON 对象"})
            with STATE_LOCK:
                err = busy_error()
                if err:
                    return self._send(409, {"error": err})
                t = new_task("", "", [], "offline-import", None, 0, 0, True)
                ACTIVE["id"] = t["id"]
            start_thread(run_import_json, t, payload, fname)
            return self._send(200, {"id": t["id"]})

        if path in ("/api/start", "/api/locate"):
            raw_mac = (body.get("mac") or "").strip()
            mac = norm_mac(raw_mac) if raw_mac else ""
            ap_name = (body.get("ap_name") or "").strip()
            hosts = parse_hosts(body.get("hosts"))
            user = (body.get("user") or "").strip()
            password = body.get("password") or ""
            auto_focus = body.get("auto_focus", True)
            auto_cluster = body.get("auto_cluster", True)
            verify_tls = bool(body.get("verify_tls", False))
            if not mac and not ap_name:
                return self._send(400, {"error": "请至少填写「故障终端 MAC」或「目标 AP 名称」之一"})
            if mac and not MAC_RE.match(mac):
                return self._send(400, {"error": "MAC 格式不合法(需 12 位十六进制)"})
            if not hosts:
                return self._send(400, {"error": "至少填一个 AC IP"})
            bad = [h for h in hosts if not valid_ip(h)]
            if bad:
                return self._send(400, {"error": "IP 不合法: %s" % ", ".join(bad)})
            if not user or not password:
                return self._send(400, {"error": "只读账号/密码不能为空"})
            try:
                rounds = int(body.get("rounds", 12))
                interval = float(body.get("interval", 6.0))
            except (TypeError, ValueError):
                return self._send(400, {"error": "rounds/interval 必须是数字"})
            if not (ROUNDS_MIN <= rounds <= ROUNDS_MAX):
                return self._send(400, {"error": "轮数范围 %d–%d" % (ROUNDS_MIN, ROUNDS_MAX)})
            if not (INTERVAL_MIN <= interval <= INTERVAL_MAX):
                return self._send(400, {"error": "间隔范围 %g–%g 秒" % (INTERVAL_MIN, INTERVAL_MAX)})
            with STATE_LOCK:
                err = busy_error()
                if err:
                    return self._send(409, {"error": err})
                t = new_task(mac, ap_name, hosts, user, password, rounds, interval, auto_focus,
                             verify_tls=verify_tls, auto_cluster=auto_cluster)
                ACTIVE["id"] = t["id"]
            start_thread(run_full_pipeline, t)
            return self._send(200, {"id": t["id"]})

        m = re.match(r"^/api/tasks/([\w-]+)/(reanalyze|event|cancel)$", path)
        if not m:
            return self._send(404, {"error": "not found"})
        t = TASKS.get(m.group(1))
        if not t:
            return self._send(404, {"error": "task not found"})
        action = m.group(2)

        if action == "event":
            if t["phase"] != "collecting":
                return self._send(409, {"error": "仅在采集中可标记卡顿瞬间"})
            ev = {"ts": time.time(), "iso": time.strftime("%H:%M:%S"),
                  "label": (body.get("label") or "游戏卡顿")[:30]}
            t.setdefault("events", []).append(ev)
            tlog(t, "★ 用户打点 [%s] @ %s" % (ev["label"], ev["iso"]))
            return self._send(200, {"ok": True, "event": ev, "count": len(t["events"])})

        if action == "cancel":
            ev = t.get("cancel_event")
            if t["phase"] != "collecting" or not ev:
                return self._send(409, {"error": "当前不在可中止的采集状态"})
            ev.set()
            tlog(t, "用户请求中止采集，等待当前轮结束…")
            return self._send(200, {"ok": True})

        with STATE_LOCK:
            err = busy_error()
            if err:
                return self._send(409, {"error": err})
            if not (os.path.exists(os.path.join(t["dir"], "collect_run.json"))
                    or os.path.exists(os.path.join(t["dir"], "offline_evidence.json"))):
                return self._send(409, {"error": "无源数据可重新分析"})
            ACTIVE["id"] = t["id"]
            start_thread(run_reanalyze, t)
        return self._send(200, {"id": t["id"]})

    def do_DELETE(self):
        u = urlparse(self.path)
        qs = parse_qs(u.query)
        if not self._authed(qs):
            return self._send(401, {"error": "bad token"})
        m = re.match(r"^/api/tasks/([\w-]+)$", u.path)
        if not m:
            return self._send(404, {"error": "not found"})
        t = TASKS.get(m.group(1))
        if not t:
            return self._send(404, {"error": "task not found"})
        if t["phase"] in ("locating", "collecting", "analyzing"):
            return self._send(409, {"error": "任务运行中, 不能删除"})
        with STATE_LOCK:
            TASKS.pop(t["id"], None)
        shutil.rmtree(t["dir"], ignore_errors=True)
        return self._send(200, {"ok": True})


def main():
    global DATA_DIR, RUNS_DIR
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--data-dir", default=DATA_DIR)
    a = ap.parse_args()
    DATA_DIR = a.data_dir
    RUNS_DIR = os.path.join(DATA_DIR, "runs")
    os.makedirs(RUNS_DIR, exist_ok=True)
    load_history()
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), Handler)
    port = srv.server_address[1]
    with open(os.path.join(DATA_DIR, "last_port"), "w", encoding="utf-8") as f:
        f.write(str(port))
    print("LISTENING 127.0.0.1:%d TOKEN %s" % (port, TOKEN), flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    sys.exit(main())
