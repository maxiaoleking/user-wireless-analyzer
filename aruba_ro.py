#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ArubaOS 8.x REST 只读客户端与会话复用池（v4.0.1，通用，不硬编码任何设备常量）。

实测铁律（Aruba7008 / 72xx / 90xx / VMC · AOS 8.6–8.12 LSR）:
  * 管理 REST 在 4343; 443 只是 Apache 302 跳转 -> 必须端口自适应
  * login 强制 form-encoded; 返回 UIDARUBA + X-CSRF-Token + SESSION Cookie
  * showcommand 返回 **结构化 JSON**: {<表名>: [ {列:值} ], "_meta": [列名], "_data": [图例/文本行]}
    —— 仅按 "_data" 解析会漏表体, 仅按表体解析会漏纯文本命令 -> 双轨提取
  * 部分命令返回 **0 字节空响应** (如未使能特性 / 空表变体) -> 显式抛 EmptyResponse
  * 命令里的 `| include ...` 管道被 REST 忽略, 返回全量 -> 代码级拦截管道并统一客户端过滤
  * 长周期采样若遇 UIDARUBA 会话超时 (HTTP 401/403), 自动单次重登续期, 避免整轮采集中断
仅使用标准库。代码级强制 `^show\\s+` 只读白名单, 零配置下发, 绝不执行 write memory。
"""
import html
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar

# 内网 AC 地址必须绕过环境变量代理
for _k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY",
           "all_proxy", "ALL_PROXY"):
    os.environ.pop(_k, None)

_SSL_CTX = ssl.create_default_context()
_SSL_CTX.check_hostname = False
_SSL_CTX.verify_mode = ssl.CERT_NONE

_SSL_CTX_STRICT = ssl.create_default_context()

DEFAULT_PORTS = (4343, 443)

_SHOW_CMD_RE = re.compile(r'^show\s+(?:[^\s;|&`\$\r\n<>\'"]+|"[^;|&`\$\r\n<>\'"]+")(?:\s+(?:[^\s;|&`\$\r\n<>\'"]+|"[^;|&`\$\r\n<>\'"]+"))*$', re.UNICODE)
_CLI_ARG_RE = re.compile(r"^[\w.:/@\-\(\)\[\]+]+$", re.UNICODE)
_CLI_ARG_SPACE_RE = re.compile(r"^[\w.:/@\-\(\)\[\]+ ]+$", re.UNICODE)
_FORBIDDEN_CHARS = (";", "|", "&", "\n", "\r", "`", "$", ">", "<", "\"", "'")
_FORBIDDEN_CMD_CHARS = (";", "|", "&", "\n", "\r", "`", "$", ">", "<", "'")
_AUTH_ERR_RE = re.compile(
    r"auth|unauth|login|session|token|csrf|uidaruba|expired|invalid\s+cred|permission|forbidden|401|403",
    re.I,
)


def validate_readonly_cmd(command):
    """代码级只读白名单校验: 仅放行单条 show 命令, 禁止配置命令与任何注入字符。
    允许 UTF-8 字符及成对双引号包裹的含空格参数（如 AP 名称）。"""
    if not isinstance(command, str):
        raise ArubaError("命令类型非法: %r" % (type(command),))
    cmd = command.strip()
    if not cmd:
        raise ArubaError("空命令被拒绝")
    for ch in _FORBIDDEN_CMD_CHARS:
        if ch in cmd:
            raise ArubaError("只读安全拦截: 命令含禁止字符 %r -> %s" % (ch, cmd[:80]))
    if not _SHOW_CMD_RE.match(cmd):
        raise ArubaError("只读安全拦截: 仅允许 `show <参数>` 只读命令 -> %s" % cmd[:80])
    return cmd


def validate_cli_arg(value, label="参数", allow_space=False):
    """校验拼接进 show 命令的动态参数 (AP名/Role/Profile/MAC/IP)。
    放行 UTF-8（如中文）与括号；阻断注入字符。allow_space=True 时含空格参数自动以 ArubaOS 合法双引号包裹。"""
    if not isinstance(value, str) or not value.strip():
        raise ArubaError("%s 不能为空" % label)
    v = value.strip()
    for ch in _FORBIDDEN_CHARS:
        if ch in v:
            raise ArubaError("%s 含非法字符 %r: %r" % (label, ch, v[:60]))
    if allow_space and " " in v:
        if not _CLI_ARG_SPACE_RE.match(v):
            raise ArubaError("%s 格式非法: %r" % (label, v[:60]))
        return '"%s"' % v
    if not _CLI_ARG_RE.match(v):
        raise ArubaError("%s 格式非法(含不允许的字符或空格): %r" % (label, v[:60]))
    return v


class ArubaError(RuntimeError):
    pass


class ArubaAuthError(ArubaError):
    pass


class ArubaCommandError(ArubaError):
    """控制器返回非认证类命令执行错误（如语法不支持、参数无效或 HTTP 4xx/5xx 非 401/403）。"""


class EmptyResponse(ArubaError):
    """0 字节响应: 命令不被支持 / 无数据。绝不当作"空表成功"。"""


class Result(object):
    """showcommand 的结构化返回。"""

    def __init__(self, command, raw_bytes, obj, elapsed_ms):
        self.command = command
        self.raw_bytes = raw_bytes
        self.obj = obj or {}
        self.elapsed_ms = elapsed_ms

    @property
    def tables(self):
        """{表名: [行dict]}，排除 _meta/_data/_global_result 等内部键。"""
        return {k: v for k, v in self.obj.items()
                if not k.startswith("_") and isinstance(v, list)}

    @property
    def meta(self):
        """{表名: [列名]}"""
        out = {}
        for k in self.obj.keys():
            if k.startswith("_"):
                continue
            out[k] = self.obj.get("_meta") if len(self.tables) == 1 else None
        return out

    def table(self, name=None, required=True):
        """取唯一表(或按名取)。required=True 时缺表抛错, 不静默返回 []。"""
        t = self.tables
        if name is not None:
            if name not in t:
                if required:
                    raise ArubaError("响应无表 %r, 实际: %s" % (name, list(t)))
                return []
            return t[name]
        if not t:
            if required:
                raise ArubaError("响应无任何表: keys=%s" % list(self.obj))
            return []
        if len(t) > 1:
            raise ArubaError("响应含多表 %s, 必须按名指定" % list(t))
        return list(t.values())[0]

    def table_name(self):
        t = self.tables
        return list(t)[0] if len(t) == 1 else None

    @property
    def legend(self):
        return self.obj.get("_data") or []

    def text_lines(self):
        """提取所有可读文本行（_data 图例 + 单列文本表行，自动解码 AOS8.13 &#32;/&#39; HTML 实体）。"""
        lines = [html.unescape(str(x)).strip() for x in self.legend if x is not None and html.unescape(str(x)).strip()]
        for rows in self.tables.values():
            if not isinstance(rows, list):
                continue
            for r in rows:
                if isinstance(r, str) and r.strip():
                    lines.append(html.unescape(r).strip())
                elif isinstance(r, dict) and len(r) == 1:
                    val = list(r.values())[0]
                    if val not in (None, ""):
                        lines.append(html.unescape(str(val)).strip())
        return lines

    def kv(self):
        """合并所有 Parameter/Value 型表 -> {Parameter: Value}

        AOS8 radio-stats / client-stats 会返回多张 Parameter/Value 表(如 'RADIO Stats' +
        'ANUL RADIO Stats'), 按名取会漏且跨版本表名不稳定 -> 统一合并。
        同名 Parameter 保留首次出现值。
        """
        out = {}
        for _name, rows in self.tables.items():
            if not isinstance(rows, list):
                continue
            for r in rows:
                if not isinstance(r, dict):
                    continue
                p = r.get("Parameter")
                if p is None or p == "":
                    continue
                ps = str(p).strip()
                if ps not in out:
                    out[ps] = r.get("Value")
        return out

    def rows(self, drop_null_key=None):
        """过滤全 null 幽灵行 (AOS8 空表会塞一行全 null)。"""
        rows = self.table()
        out = []
        for r in rows:
            if not isinstance(r, dict):
                continue
            vals = [v for v in r.values() if v not in (None, "")]
            if not vals:
                continue
            if drop_null_key and r.get(drop_null_key) in (None, ""):
                continue
            out.append(r)
        return out

    def __repr__(self):
        return "<Result %s tables=%s %.0fms>" % (
            self.command, {k: len(v) for k, v in self.tables.items()},
            self.elapsed_ms)


class RawShowRecorder(object):
    """线程安全的只读 show 命令原始响应落盘记录器：
    将每次执行的完整 JSON 响应写入 <raw_dir>/NNNN_<host>_<cmd>.json，
    并在 <raw_dir>/index.jsonl 中追加完整索引（含 ok/empty/error/blocked）。"""

    def __init__(self, raw_dir):
        import threading
        self.raw_dir = raw_dir
        self._lock = threading.Lock()
        self._seq = 0
        self.count = 0
        os.makedirs(self.raw_dir, exist_ok=True)
        self.index_path = os.path.join(self.raw_dir, "index.jsonl")

    @staticmethod
    def _safe_slug(text, max_len=80):
        s = re.sub(r"[^A-Za-z0-9._-]+", "_", str(text or "").strip())
        s = re.sub(r"_+", "_", s).strip("._-")
        if not s:
            s = "cmd"
        return s[:max_len]

    def record(self, host, command, res=None, status="ok", note="", elapsed_ms=None):
        with self._lock:
            self._seq += 1
            seq = self._seq
            fname = None
            n_bytes = len(res.raw_bytes) if (res is not None and getattr(res, "raw_bytes", None) is not None) else 0
            ms = round(float(res.elapsed_ms if (res is not None and elapsed_ms is None) else (elapsed_ms or 0.0)), 1)
            if res is not None:
                fname = "%04d_%s_%s.json" % (
                    seq,
                    self._safe_slug(host, 32),
                    self._safe_slug(command, 80),
                )
                fpath = os.path.join(self.raw_dir, fname)
                save_raw(fpath, res, extra=[
                    "host: %s" % host,
                    "seq: %d" % seq,
                    "status: %s" % status,
                ])
            entry = {
                "seq": seq,
                "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
                "host": host,
                "cmd": command,
                "status": status,
                "bytes": n_bytes,
                "elapsed_ms": ms,
                "file": fname,
                "note": note or "",
            }
            with open(self.index_path, "a", encoding="utf-8") as idx_f:
                idx_f.write(json.dumps(entry, ensure_ascii=False) + "\n")
            self.count = seq
            return fname


class ArubaClient(object):
    def __init__(self, host, username, password, port=None, timeout=30,
                 use_csrf=None, candidates=DEFAULT_PORTS, verify_tls=False,
                 raw_recorder=None):
        """use_csrf: None=auto(先带 CSRF, 失败降级), True=强制, False=不带;
        verify_tls: 默认 False(兼容企业内网自签名 AC 证书), True 时启用严格证书校验;
        raw_recorder: 可选 RawShowRecorder 实例，自动保存每次 show 命令原始响应。"""
        self.host = host
        self.username = username
        self.password = password
        self.timeout = timeout
        self.port = port
        self.candidates = tuple(candidates)
        self.verify_tls = bool(verify_tls)
        self.token = None
        self.csrf = None
        self.cookie = None
        self.use_csrf = use_csrf
        self.audit_log = []
        self.raw_recorder = raw_recorder
        self._build_opener()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.logout()
        return False

    def _build_opener(self):
        ssl_ctx = _SSL_CTX_STRICT if self.verify_tls else _SSL_CTX
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=ssl_ctx),
            urllib.request.HTTPCookieProcessor(CookieJar()),
        )

    @property
    def base(self):
        h = "[%s]" % self.host if (":" in str(self.host) and not str(self.host).startswith("[")) else self.host
        return "https://%s:%s" % (h, self.port)

    # -- 端口探测 -----------------------------------------------------------
    def _probe_port(self, port):
        h = "[%s]" % self.host if (":" in str(self.host) and not str(self.host).startswith("[")) else self.host
        url = "https://%s:%s/" % (h, port)
        req = urllib.request.Request(url, method="GET",
                                     headers={"User-Agent": "aruba-6d-forensics/4.0"})
        try:
            with self.opener.open(req, timeout=min(self.timeout, 10)) as r:
                return True, r.headers.get("Location")
        except urllib.error.HTTPError as e:
            return True, e.headers.get("Location")
        except Exception:
            return False, None

    def detect_port(self):
        if self.port:
            return self.port, "explicit"
        # 优先直探 4343 (AOS8 标准 REST 端口, 省去一次 443 Apache 探测 RTT)
        for p in self.candidates:
            ok, loc = self._probe_port(p)
            if ok:
                if loc:
                    m = re.search(r":(\d+)/", loc)
                    if m and int(m.group(1)) != p:
                        self.port = int(m.group(1))
                        return self.port, "redirect-from-%s" % p
                self.port = p
                return p, "probe"
        raise ArubaError("所有候选端口均不可达: %s" % (self.candidates,))

    # -- 登录 ---------------------------------------------------------------
    def login(self):
        if not self.port:
            self.detect_port()
        url = self.base + "/v1/api/login"
        body = urllib.parse.urlencode(
            {"username": self.username, "password": self.password}
        ).encode("utf-8")
        req = urllib.request.Request(url, data=body, method="POST", headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
            "User-Agent": "aruba-6d-forensics/4.0",
        })
        try:
            with self.opener.open(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8", "replace")
                set_cookies = resp.headers.get_all("Set-Cookie") or []
        except urllib.error.HTTPError as e:
            raise ArubaAuthError("login HTTP %s: %s" % (
                e.code, e.read().decode("utf-8", "replace")[:300]))
        try:
            data = json.loads(raw)
        except ValueError:
            raise ArubaAuthError("login 响应非 JSON: %s" % raw[:300])
        g = data.get("_global_result", {})
        if str(g.get("status", "1")) not in ("0", "0.0"):
            raise ArubaAuthError("login 失败: %s" % g.get("status_str", raw[:300]))
        self.token = g.get("UIDARUBA")
        self.csrf = g.get("X-CSRF-Token")
        sess = None
        for c in set_cookies:
            m = re.match(r"\s*SESSION=([^;]+)", c, re.I)
            if m:
                sess = m.group(1)
        self.cookie = "SESSION=%s" % (sess or self.token)
        return {"UIDARUBA": self.token, "X-CSRF-Token": self.csrf,
                "session_cookie": bool(sess), "status_str": g.get("status_str", "")}

    # -- 执行 show 命令 -----------------------------------------------------
    def _run_once(self, command, with_csrf):
        params = {"command": command, "UIDARUBA": self.token or ""}
        if with_csrf and self.csrf:
            params["csrf_token"] = self.csrf
        url = "%s/v1/configuration/showcommand?%s" % (
            self.base, urllib.parse.urlencode(params))
        headers = {"Cookie": self.cookie or "", "Accept": "application/json",
                   "User-Agent": "aruba-6d-forensics/4.0"}
        if with_csrf and self.csrf:
            headers["X-CSRF-Token"] = self.csrf
        req = urllib.request.Request(url, headers=headers, method="GET")
        t0 = time.time()
        try:
            with self.opener.open(req, timeout=self.timeout) as resp:
                code = resp.getcode()
                b = resp.read()
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", "replace")[:300]
            msg = "HTTP %s: %s" % (e.code, body)
            if e.code in (401, 403):
                raise ArubaAuthError(msg)
            raise ArubaCommandError(msg)
        ms = (time.time() - t0) * 1000
        if code != 200:
            msg = "HTTP %s: %s" % (code, b[:300])
            if code in (401, 403):
                raise ArubaAuthError(msg)
            raise ArubaCommandError(msg)
        if not b.strip():
            raise EmptyResponse("0 字节响应: %s" % command)
        try:
            obj = json.loads(b.decode("utf-8", "replace"))
        except ValueError:
            raise ArubaError("响应非 JSON: %s" % b[:300])
        if "_global_result" in obj and "Error" in obj.get("_global_result", {}):
            err_txt = str(obj["_global_result"])[:400]
            if _AUTH_ERR_RE.search(err_txt):
                raise ArubaAuthError(err_txt)
            raise ArubaCommandError(err_txt)
        if "Error" in obj:
            raise ArubaCommandError(str(obj["Error"])[:400])
        return Result(command, b, obj, ms)

    def _exec_with_csrf_policy(self, command):
        if self.use_csrf is False:
            return self._run_once(command, False)
        try:
            return self._run_once(command, True)
        except ArubaAuthError:
            if self.use_csrf is True or not self.csrf:
                raise
            r = self._run_once(command, False)
            self.use_csrf = False
            return r

    def record_skip(self, command, reason):
        self.audit_log.append({
            "ts": time.strftime("%H:%M:%S"), "host": self.host, "port": self.port,
            "cmd": command, "status": "skipped", "elapsed_ms": 0.0, "note": reason,
        })

    def _record_raw(self, command, res=None, status="ok", note="", elapsed_ms=None):
        if self.raw_recorder is None:
            return
        try:
            self.raw_recorder.record(self.host, command, res=res, status=status,
                                     note=note, elapsed_ms=elapsed_ms)
        except Exception:
            pass

    def run(self, command):
        try:
            command = validate_readonly_cmd(command)
        except ArubaError as e:
            self.audit_log.append({
                "ts": time.strftime("%H:%M:%S"), "host": self.host, "port": self.port,
                "cmd": str(command)[:120], "status": "blocked", "elapsed_ms": 0.0,
                "note": str(e)[:120],
            })
            self._record_raw(str(command)[:120], res=None, status="blocked",
                             note=str(e)[:200], elapsed_ms=0.0)
            raise
        if not self.token:
            raise ArubaError("尚未 login")
        t0 = time.time()
        try:
            try:
                r = self._exec_with_csrf_policy(command)
            except ArubaAuthError:
                # 会话过期自动续期重试一次（长采样窗口抗抖动）
                if not self.password:
                    raise
                self._build_opener()
                self.login()
                r = self._exec_with_csrf_policy(command)
            self.audit_log.append({
                "ts": time.strftime("%H:%M:%S"), "host": self.host, "port": self.port,
                "cmd": command, "status": "ok", "elapsed_ms": round(r.elapsed_ms, 1),
                "tables": {k: len(v) for k, v in r.tables.items()},
            })
            self._record_raw(command, res=r, status="ok", elapsed_ms=r.elapsed_ms)
            return r
        except EmptyResponse:
            ms = round((time.time() - t0) * 1000, 1)
            self.audit_log.append({
                "ts": time.strftime("%H:%M:%S"), "host": self.host, "port": self.port,
                "cmd": command, "status": "empty", "elapsed_ms": ms,
                "note": "0 字节响应",
            })
            self._record_raw(command, res=None, status="empty", note="0 字节响应", elapsed_ms=ms)
            raise
        except Exception as e:
            ms = round((time.time() - t0) * 1000, 1)
            self.audit_log.append({
                "ts": time.strftime("%H:%M:%S"), "host": self.host, "port": self.port,
                "cmd": command, "status": "error", "elapsed_ms": ms,
                "note": str(e)[:120],
            })
            self._record_raw(command, res=None, status="error", note=str(e)[:200], elapsed_ms=ms)
            raise

    def clear_secret(self):
        self.password = None

    def logout(self):
        try:
            if self.token and self.port:
                qs = urllib.parse.urlencode({"UIDARUBA": self.token or "",
                                             "csrf_token": self.csrf or ""})
                self.opener.open("%s/v1/api/logout?%s" % (self.base, qs),
                                 timeout=8).close()
        except Exception:
            pass
        finally:
            self.token = None
            self.clear_secret()


class ArubaSessionPool(object):
    """多 AC (Cluster UAC + AAC) 会话复用池：避免同一控制器重复 login/logout 消耗管理会话配额。"""

    def __init__(self, username, password, port=None, timeout=30, verify_tls=False):
        self.username = username
        self.password = password
        self.port = port
        self.timeout = timeout
        self.verify_tls = bool(verify_tls)
        self._clients = {}
        self._errors = {}
        self.audit_log = []

    def get(self, host, stage=None):
        if host in self._clients:
            return self._clients[host]
        if host in self._errors:
            raise self._errors[host]
        c = ArubaClient(host, self.username, self.password, port=self.port,
                        timeout=self.timeout, verify_tls=self.verify_tls)
        try:
            c.detect_port()
            c.login()
        except Exception as e:
            self._errors[host] = e
            raise
        self._clients[host] = c
        return c

    def flush_audit(self, host, stage):
        c = self._clients.get(host)
        if not c:
            return
        for rec in c.audit_log:
            rec.setdefault("stage", stage)
        self.audit_log.extend(c.audit_log)
        c.audit_log = []

    def close_all(self, default_stage="查询"):
        for host, c in list(self._clients.items()):
            for rec in c.audit_log:
                rec.setdefault("stage", default_stage)
            self.audit_log.extend(c.audit_log)
            c.audit_log = []
            c.logout()
        self._clients.clear()
        self.password = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close_all()
        return False


def save_raw(path, res, extra=None):
    with open(path, "w", encoding="utf-8") as f:
        f.write("# cmd: %s\n" % res.command)
        f.write("# ts: %s\n" % time.strftime("%Y-%m-%d %H:%M:%S"))
        f.write("# bytes: %d  elapsed_ms: %.0f\n" % (len(res.raw_bytes), res.elapsed_ms))
        for h in (extra or []):
            f.write("# %s\n" % h)
        f.write(json.dumps(res.obj, ensure_ascii=False, indent=1))
    return path


def main():
    import argparse
    ap = argparse.ArgumentParser(description="ArubaOS 只读探测")
    ap.add_argument("--host", required=True)
    ap.add_argument("--user", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--port", type=int, default=None)
    ap.add_argument("--cmd", action="append", default=[])
    ap.add_argument("--outdir", default=".")
    ap.add_argument("--tag", default="probe")
    ap.add_argument("--csrf", choices=["auto", "on", "off"], default="auto")
    ap.add_argument("--timeout", type=float, default=30.0)
    ap.add_argument("--verify-tls", action="store_true", default=False,
                    help="启用严格 HTTPS 证书校验(默认关闭以兼容内网自签名 AC 证书)")
    ap.add_argument("--head", type=int, default=6)
    args = ap.parse_args()

    use_csrf = {"auto": None, "on": True, "off": False}[args.csrf]
    c = ArubaClient(args.host, args.user, args.password, port=args.port,
                    timeout=args.timeout, use_csrf=use_csrf,
                    verify_tls=args.verify_tls)
    try:
        port, how = c.detect_port()
        print("[port] %s (%s)" % (port, how))
        li = c.login()
        print("[login] ok  CSRF=%s  SESSION=%s  %s" % (
            "present" if li["X-CSRF-Token"] else "ABSENT",
            "yes" if li["session_cookie"] else "no", li["status_str"]))
        rc = 0
        for i, cmd in enumerate(args.cmd):
            try:
                r = c.run(cmd)
            except Exception as e:
                print("[%02d] FAIL %-60s %s: %s" % (i, cmd, type(e).__name__, str(e)[:150]))
                rc = 2
                continue
            fn = "%s/%s_%02d.json" % (args.outdir, args.tag, i)
            save_raw(fn, r)
            print("[%02d] ok   %-60s tables=%s -> %s" % (
                i, cmd, {k: len(v) for k, v in r.tables.items()}, fn))
            for _k, v in r.tables.items():
                for row in v[:args.head]:
                    print("       | %s" % json.dumps(row, ensure_ascii=False)[:180])
        return rc
    finally:
        c.logout()


if __name__ == "__main__":
    sys.exit(main())
