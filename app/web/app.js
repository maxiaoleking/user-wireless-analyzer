"use strict";
window.__APP_LOADED = true;
const TOKEN = new URLSearchParams(location.search).get("token") || "";
const $ = (s, r = document) => r.querySelector(s);
const main = $("#main");
let pollTimer = null, curTask = null, curView = "new", curTab = "airtime";

const PHASE_TXT = {
  locating: "双平面定位中", located: "待采集", collecting: "6 维双平面采集中", analyzing: "6 维因果定界中",
  done: "已完成", failed: "失败", not_found: "未定位", interrupted: "已中断",
};
const LAYER_TXT = {
  ACCESS: "1. 接入与认证", CLIENT_RF: "2. 终端射频与延迟", AIRTIME: "3. 空口与微突发",
  AP_TUNNEL: "4. AP 硬件与隧道", POLICY_UPSTREAM: "5. Cluster 与策略",
  UPSTREAM: "6. 上游网络定界", CLEAN: "无线 6 维正常", INSUFFICIENT_DATA: "证据不足",
};
const STATUS_SYM = {
  ISSUE: "FAIL · 强证据", WARN: "WARNING · 疑似异常", OK: "PASS · 已排除", UNKNOWN: "UNKNOWN · 证据缺失",
};
const STRAT_PRESETS = {
  fast: { label: "快速取证", rounds: 6, interval: 5, tag: "", desc: "采样窗口 30s · 预计总耗时 45–60s，适合初步快速定界。" },
  standard: { label: "标准取证", rounds: 12, interval: 6, tag: "推荐", desc: "采样窗口 72s · 预计总耗时 85–105s，6 维因果定界默认策略。" },
  deep: { label: "深度取证", rounds: 20, interval: 6, tag: "专项 · >90s", desc: "采样窗口 120s · 预计总耗时 135–165s，适合偶发微突发与间歇性故障。" },
};
let curStrat = "standard";
let lastConnTest = null;
const _savedHosts = (() => { try { return localStorage.getItem("aa_hosts") || ""; } catch (e) { return ""; } })();
const _savedUser = (() => { try { return localStorage.getItem("aa_user") || ""; } catch (e) { return ""; } })();
let connPassMem = "";
let connHostsMem = _savedHosts;
let connUserMem = _savedUser;

function esc(s) {
  return String(s == null ? "" : s).replace(/[&<>"']/g, c =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
function toast(msg, err) {
  const t = $("#toast"); t.textContent = msg; t.className = "show" + (err ? " err" : "");
  clearTimeout(t._h); t._h = setTimeout(() => t.className = "", 3400);
}
async function api(path, opt = {}) {
  const r = await fetch(path, {
    ...opt,
    headers: { "X-Token": TOKEN, "Content-Type": "application/json", ...(opt.headers || {}) },
  });
  let d = null; try { d = await r.json(); } catch (e) {}
  if (!r.ok) throw new Error((d && d.error) || ("HTTP " + r.status));
  return d;
}
function fmtMbps(v) { return v == null ? "n/a" : (v >= 1 ? v.toFixed(2) : v.toFixed(3)) + " Mbps"; }
function badge(phase) { return `<span class="badge b-${phase}">${PHASE_TXT[phase] || phase}</span>`; }
function stopPoll() { if (pollTimer) { clearInterval(pollTimer); pollTimer = null; } }

function setNav(view) {
  document.querySelectorAll(".nav-btn").forEach(b =>
    b.classList.toggle("active", b.dataset.view === view));
}
function go(view, taskId) {
  stopPoll(); curView = view; curTask = taskId || null; setNav(view);
  if (view === "new") renderNew();
  else if (view === "offline") renderOffline();
  else if (view === "history") renderHistory();
  else if (view === "task") loadTask(taskId);
}
document.querySelectorAll(".nav-btn").forEach(b =>
  b.addEventListener("click", () => go(b.dataset.view)));

/* ---------- 新建无线取证工作台（Wireless Client Forensics Workbench） ---------- */
function renderNew() {
  const hostList = (connHostsMem || "").split(/[\s,;]+/).filter(Boolean);
  const needExpandConn = !hostList.length || !connUserMem || !connPassMem;
  const sp = STRAT_PRESETS[curStrat] || STRAT_PRESETS.standard;

  main.innerHTML = `<div class="wrap">
    <div class="page-head">
      <div>
        <h1>Wireless Client Forensics</h1>
        <div class="sub">针对单个 Aruba 无线客户端，自动发现 Cluster（UAC / AAC / AP）、收集只读无线证据并完成六维根因分析。</div>
      </div>
      <div class="head-pills">
        <span class="head-pill ro">READ-ONLY</span>
        <span class="head-pill">ARUBA AOS 8</span>
      </div>
    </div>

    <div class="wb-grid">
      <div>
        <div class="card">
          <h2>故障终端入口 <span class="opt-tag">MAC 自动定位</span></h2>
          <div class="field" style="margin-bottom:4px">
            <label>故障终端 MAC Address</label>
            <input type="text" id="f-mac" class="hero-mac-input" placeholder="例如：AA:BB:CC:DD:EE:FF" autocomplete="off" spellcheck="false">
            <div class="mac-msg" id="mac-msg"></div>
            <div class="hint" style="margin-top:2px">支持 <code>:</code> / <code>-</code> / <code>.</code> 或 12 位十六进制。系统自动定位当前关联 AP、UAC 与 AAC；若终端已离线则自动拉取历史轨迹。</div>
          </div>
          <div class="auto-meta">
            <div class="auto-meta-item"><div class="k">AP Name</div><div class="v" id="auto-ap-lbl">自动发现</div></div>
            <div class="auto-meta-item"><div class="k">Controller</div><div class="v" id="auto-cl-lbl">${lastConnTest && lastConnTest.ok ? `Cluster 已识别 (${lastConnTest.cluster_count} 节点)` : "Cluster 自动识别"}</div></div>
          </div>
          <div class="coll-head" id="toggle-adv-target">
            <span class="t">高级目标约束（仅自动定位失败或纯 AP 体检时展开）</span>
            <span class="opt-tag">可选 ▾</span>
          </div>
          <div class="coll-body" id="adv-target-body">
            <div class="field" style="margin-bottom:0">
              <label>指定 AP 名称（可选）</label>
              <input type="text" id="f-ap" placeholder="留空由 MAC 自动定位；纯 AP 空口体检时填写" autocomplete="off" spellcheck="false">
            </div>
          </div>
        </div>

        <div class="card">
          <h2>Diagnostic Coverage <span class="mut" style="font-size:12.5px;font-weight:400">本次取证将自动检查以下 6 个方向（完成后动态展示 PASS / WARNING / FAIL / UNKNOWN）</span></h2>
          <div class="cov-grid">
            <div class="cov-item"><div class="cov-top"><span class="cov-title">1. Authentication</span><span class="cov-num">01</span></div>
              <div class="cov-sub">802.1X / 4-Way / Portal / 黑名单 / 漫游轨迹</div></div>
            <div class="cov-item"><div class="cov-top"><span class="cov-title">2. RF &amp; PHY</span><span class="cov-num">02</span></div>
              <div class="cov-sub">双向 Tx/Rx MCS / 双 SNR / 驱动层 client-info 兜底</div></div>
            <div class="cov-item"><div class="cov-top"><span class="cov-title">3. Airtime &amp; Microburst</span><span class="cov-num">03</span></div>
              <div class="cov-sub">100ms 微突发 / 硬件 CCA 三分法 / 80MHz 退避</div></div>
            <div class="cov-item"><div class="cov-top"><span class="cov-title">4. AP Datapath</span><span class="cov-num">04</span></div>
              <div class="cov-sub">GRE 窗口增量 / 网口速率 / PoE 供电 / MTU</div></div>
            <div class="cov-item"><div class="cov-top"><span class="cov-title">5. Cluster &amp; Policy</span><span class="cov-num">05</span></div>
              <div class="cov-sub">UAC/AAC 锚点 / 剥离噪音 D / Role 限速</div></div>
            <div class="cov-item"><div class="cov-top"><span class="cov-title">6. Traffic Path</span><span class="cov-num">06</span></div>
              <div class="cov-sub">双向五元组持续零回包黑洞 (DNS / 业务出口)</div></div>
          </div>
        </div>
      </div>

      <div>
        <div class="card">
          <h2 style="justify-content:space-between"><span>Aruba Controller Connection</span><span class="ok-tag">只读模式</span></h2>
          <div class="kv-row"><span class="k">Cluster 节点</span><span class="v" id="conn-cl-sum">${lastConnTest && lastConnTest.ok ? `${lastConnTest.cluster_count} 个节点 (${esc(lastConnTest.aos_version)})` : (hostList.length ? `已填 ${hostList.length} 个 IP（自动发现）` : "未配置")}</span></div>
          <div class="kv-row"><span class="k">连接通道</span><span class="v">HTTPS REST API (TCP 4343) · 无 SSH</span></div>
          <div class="kv-row"><span class="k">命令权限</span><span class="v">showcommand 白名单 · 零配置写入</span></div>
          <div class="kv-row"><span class="k">连接凭证</span><span class="v"><span class="ok-tag">仅驻留本次任务内存</span></span></div>
          <div id="test-conn-box">${lastConnTest ? renderTestConnBox(lastConnTest) : ""}</div>
          <button class="conn-btn" id="btn-toggle-conn" type="button">${needExpandConn ? "收起连接配置 ▴" : "展开连接配置 ▾"}</button>
          <div class="coll-body ${needExpandConn ? "open" : ""}" id="conn-body">
            <div class="field">
              <label>AC IP 地址（填单台 MD 即可自动发现全 Cluster）</label>
              <textarea id="f-hosts" placeholder="10.0.0.1（多套独立 AC 可逗号或换行分隔）" style="min-height:52px" spellcheck="false">${esc(connHostsMem)}</textarea>
            </div>
            <div class="row">
              <div class="field"><label>只读账号</label>
                <input type="text" id="f-user" placeholder="readonly" value="${esc(connUserMem)}" autocomplete="off"></div>
              <div class="field"><label>密码</label>
                <div class="pw-wrap"><input type="password" id="f-pass" value="${esc(connPassMem)}" autocomplete="new-password">
                <button class="pw-toggle" id="pw-toggle" type="button">显示</button></div></div>
            </div>
            <div class="actions" style="margin-top:0">
              <button class="btn ghost sm" id="btn-test-conn" type="button">Test Connection（3 秒连接测试）</button>
            </div>
            <div class="hint" style="margin-top:8px">密码绝不写入磁盘，任务结束后立即清空；代码级强制只读 <code>show</code> 白名单。</div>
          </div>
        </div>

        <div class="card">
          <h2>Sampling Strategy（采样策略）</h2>
          <div class="strat-list" id="strat-list">
            ${Object.entries(STRAT_PRESETS).map(([k, v]) => `
              <div class="strat-opt ${curStrat === k ? "active" : ""}" data-strat="${k}">
                <div><div class="st-t">${v.label} ${v.tag ? `<span class="${k === "standard" ? "ok-tag" : "warn-tag"}" style="margin-left:6px">${v.tag}</span>` : ""}</div>
                  <div class="st-d">${v.desc}</div></div>
                <div class="st-m">${v.rounds} 轮 × ${v.interval}s</div>
              </div>`).join("")}
          </div>
          <div class="coll-head" id="toggle-adv-samp">
            <span class="t">高级采样参数与集群选项</span>
            <span class="opt-tag" id="adv-samp-tag">${sp.rounds} 轮 / ${sp.interval}s ▾</span>
          </div>
          <div class="coll-body" id="adv-samp-body">
            <div class="row">
              <div class="field"><label>采样轮数 (2–30)</label>
                <input type="number" id="f-rounds" value="${sp.rounds}" min="2" max="30"></div>
              <div class="field"><label>采样间隔 (4–60s)</label>
                <input type="number" id="f-interval" value="${sp.interval}" min="4" max="60" step="1"></div>
            </div>
            <label class="chk"><input type="checkbox" id="f-autocluster" checked> Cluster 全节点自动发现 (show lc-cluster)</label>
            <label class="chk" style="margin-top:6px"><input type="checkbox" id="f-autofocus" checked> High-Density AP Protection（仅采目标 AP 射频基线与受害者高优指标，不扫描全网客户端）</label>
            <label class="chk" style="margin-top:6px"><input type="checkbox" id="f-verify-tls"> 严格校验 AC HTTPS CA 证书（关闭表示显式接受内网自签名证书例外）</label>
          </div>
        </div>
      </div>
    </div>

    <div class="cta-card">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;margin-bottom:14px">
        <div>
          <div style="font-size:16px;font-weight:750;color:var(--txt)">Ready to Diagnose</div>
          <div class="mut" style="font-size:13px;margin-top:2px" id="est"></div>
        </div>
        <div class="cta-summary" id="cta-summary"></div>
      </div>
      <div class="mut" id="locate-status" style="margin-bottom:8px;font-size:13px"></div>
      <button class="cta-btn" id="btn-start" type="button">
        <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/></svg>
        开始无线故障取证
      </button>
      <div class="cta-trust">
        <span style="color:var(--ok-txt);font-weight:600">● Read-only · No Configuration Changes · On-demand Collection</span>
        <span>单终端按需取证 · 支持离线 JSON 复盘</span>
      </div>
    </div>
  </div>`;

  const est = () => {
    const r = +$("#f-rounds").value || 12, iv = +$("#f-interval").value || 6;
    const win = Math.round(r * iv);
    const macVal = ($("#f-mac") ? $("#f-mac").value : "").trim();
    const apVal = ($("#f-ap") ? $("#f-ap").value : "").trim();
    const targetTxt = macVal ? "1 Client MAC" : (apVal ? `AP ${apVal}` : "待填 MAC");
    $("#adv-samp-tag").textContent = `${r} 轮 / ${iv}s ▾`;
    $("#est").textContent = `采样窗口 ${win}s · 预计总耗时 ${win + 15}–${win + 35}s（含 Cluster 发现、定位、CLI 采样、按需驱动兜底与 6 维分析）。`;
    const cs = $("#cta-summary");
    if (cs) {
      cs.innerHTML = `<span class="cta-stat"><span class="k">Target</span><span class="v">${esc(targetTxt)}</span></span>
        <span class="cta-stat"><span class="k">Diagnostics</span><span class="v">6 Dimensions</span></span>
        <span class="cta-stat"><span class="k">Window / Total</span><span class="v">${win}s / ${win + 15}–${win + 35}s</span></span>`;
    }
  };
  est();
  $("#f-mac").addEventListener("input", () => {
    const raw = $("#f-mac").value.trim();
    const hex = raw.replace(/[^0-9a-fA-F]/g, "");
    const el = $("#mac-msg");
    if (!raw) { el.className = "mac-msg"; el.textContent = ""; }
    else if (hex.length === 12) {
      const fmt = hex.toLowerCase().match(/../g).join(":");
      el.className = "mac-msg ok"; el.textContent = `✓ MAC 格式有效 (${fmt})`;
    } else {
      el.className = "mac-msg err"; el.textContent = `格式待补全：当前 ${hex.length}/12 位十六进制`;
    }
    est();
  });
  $("#f-rounds").addEventListener("input", est);
  $("#f-interval").addEventListener("input", est);
  $("#f-ap").addEventListener("input", () => {
    const v = $("#f-ap").value.trim();
    $("#auto-ap-lbl").textContent = v ? `指定: ${v}` : "自动发现";
    est();
  });
  $("#toggle-adv-target").addEventListener("click", () => $("#adv-target-body").classList.toggle("open"));
  $("#toggle-adv-samp").addEventListener("click", () => $("#adv-samp-body").classList.toggle("open"));
  $("#btn-toggle-conn").addEventListener("click", () => {
    const b = $("#conn-body");
    const open = b.classList.toggle("open");
    $("#btn-toggle-conn").textContent = open ? "收起连接配置 ▴" : "展开连接配置 ▾";
  });
  document.querySelectorAll(".strat-opt").forEach(el => {
    el.addEventListener("click", () => {
      curStrat = el.dataset.strat;
      const p = STRAT_PRESETS[curStrat];
      $("#f-rounds").value = p.rounds;
      $("#f-interval").value = p.interval;
      document.querySelectorAll(".strat-opt").forEach(x => x.classList.toggle("active", x === el));
      est();
    });
  });
  $("#pw-toggle").addEventListener("click", () => {
    const p = $("#f-pass"); const show = p.type === "password";
    p.type = show ? "text" : "password"; $("#pw-toggle").textContent = show ? "隐藏" : "显示";
  });
  $("#f-hosts").addEventListener("input", () => {
    connHostsMem = $("#f-hosts").value;
    try { localStorage.setItem("aa_hosts", connHostsMem); } catch (e) {}
  });
  $("#f-user").addEventListener("input", () => {
    connUserMem = $("#f-user").value;
    try { localStorage.setItem("aa_user", connUserMem); } catch (e) {}
  });
  $("#f-pass").addEventListener("input", () => { connPassMem = $("#f-pass").value; });
  $("#btn-test-conn").addEventListener("click", doTestConnection);
  $("#btn-start").addEventListener("click", doStart);
}

function renderTestConnBox(r) {
  const checks = r.checks || [];
  if (checks.length) {
    const pill = st => st === "PASS" ? '<span class="ok-tag">PASS</span>' :
      (st === "WARN" ? '<span class="warn-tag">WARN</span>' : '<span class="bad-tag">FAIL</span>');
    return `<div class="check-list">
      ${checks.map(c => `<div class="check-row">
        <span><b>${esc(c.name)}</b> <span class="mut">${esc(c.detail || "")}</span></span>
        ${pill(c.status)}
      </div>`).join("")}
      <div class="check-row"><span class="mut">连接耗时</span><span class="mono">${r.elapsed_ms || 0}ms</span></div>
    </div>`;
  }
  if (r.ok) {
    return `<div class="test-res ok"><b>✓ 连接成功 (${r.elapsed_ms}ms)</b> · ${esc(r.ac_model)} / AOS ${esc(r.aos_version)} · Cluster ${r.cluster_count} 节点</div>`;
  }
  return `<div class="test-res err"><b>✗ 连接失败 (${r.elapsed_ms || 0}ms)</b> · ${esc(r.error || "请检查 IP/端口 4343/账号密码")}</div>`;
}

async function doTestConnection() {
  const hosts = $("#f-hosts").value, user = $("#f-user").value, password = $("#f-pass").value;
  const verify_tls = $("#f-verify-tls").checked;
  connHostsMem = hosts; connUserMem = user; connPassMem = password;
  try { localStorage.setItem("aa_hosts", hosts); localStorage.setItem("aa_user", user); } catch (e) {}
  const btn = $("#btn-test-conn"); btn.disabled = true; btn.textContent = "正在测试连通性与集群发现…";
  try {
    const r = await api("/api/test-connection", {
      method: "POST",
      body: JSON.stringify({ hosts, user, password, verify_tls }),
    });
    lastConnTest = r;
    $("#test-conn-box").innerHTML = renderTestConnBox(r);
    if (r.ok) {
      $("#conn-cl-sum").textContent = `${r.cluster_count} 个节点 (${r.aos_version})`;
      $("#auto-cl-lbl").textContent = `Cluster 已识别 (${r.cluster_count} 节点)`;
      toast(`连接成功：${r.ac_model} · ${r.cluster_count} 节点`);
    } else {
      toast("连接测试失败：" + (r.error || ""), true);
    }
  } catch (e) {
    toast(e.message, true);
  } finally {
    btn.disabled = false; btn.textContent = "Test Connection（3 秒连接测试）";
  }
}

/* ---------- 离线 JSON 复盘独立工作页（支持拖拽导入） ---------- */
function renderOffline() {
  main.innerHTML = `<div class="wrap">
    <h1>Offline Analysis · 离线源数据复盘</h1>
    <div class="sub">无需连接 Aruba 控制器：直接拖入或选择现场采集的 <code>collect_*.json</code>、<code>offline_evidence.json</code> 或 <code>analysis.json</code>，使用最新 v4.1 因果引擎重新分析与导出报告。</div>
    <div class="card">
      <input type="file" id="f-import" accept=".json,application/json" style="display:none">
      <div class="dropzone" id="dropzone">
        <svg viewBox="0 0 24 24" width="42" height="42" fill="none" stroke="var(--acc)" stroke-width="1.6" stroke-linecap="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>
        <h3>拖拽 JSON 文件到此处，或点击选择文件</h3>
        <p>支持单次 32MB 以内的源数据 JSON；自动执行终端身份画像、串台防护、漫游事件链与 6 维因果复盘。</p>
        <button class="btn" id="btn-import" type="button">选择 JSON 文件导入分析…</button>
      </div>
    </div>
  </div>`;
  const dz = $("#dropzone"), fi = $("#f-import"), btn = $("#btn-import");
  btn.addEventListener("click", ev => { ev.stopPropagation(); fi.click(); });
  dz.addEventListener("click", () => fi.click());
  fi.addEventListener("change", ev => {
    const f = ev.target.files && ev.target.files[0];
    if (f) importJsonFile(f, btn);
    ev.target.value = "";
  });
  dz.addEventListener("dragover", ev => { ev.preventDefault(); dz.classList.add("dragover"); });
  dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
  dz.addEventListener("drop", ev => {
    ev.preventDefault(); dz.classList.remove("dragover");
    const f = ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files[0];
    if (f) importJsonFile(f, btn);
  });
}

async function importJsonFile(file, btn) {
  if (btn) { btn.disabled = true; btn.textContent = "正在导入并执行因果复盘…"; }
  try {
    const txt = await file.text();
    let payload;
    try { payload = JSON.parse(txt); } catch (e) { throw new Error("文件不是有效的 JSON"); }
    const d = await api("/api/import", {
      method: "POST",
      body: JSON.stringify({ filename: file.name, payload }),
    });
    toast("导入成功，正在生成报告");
    go("task", d.id);
  } catch (e) {
    toast(e.message, true);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = "选择 JSON 文件导入分析…"; }
  }
}

async function doStart() {
  const mac = $("#f-mac").value, ap_name = $("#f-ap").value;
  const hosts = $("#f-hosts").value, user = $("#f-user").value, password = $("#f-pass").value;
  const rounds = +$("#f-rounds").value, interval = +$("#f-interval").value;
  const auto_focus = $("#f-autofocus").checked;
  const auto_cluster = $("#f-autocluster").checked;
  const verify_tls = $("#f-verify-tls").checked;
  if (!mac.trim() && !ap_name.trim())
    return toast("请至少填写「故障终端 MAC」或「指定 AP 名称」之一", true);
  if (!hosts.trim() || !user.trim() || !password) {
    const cb = $("#conn-body");
    if (cb && !cb.classList.contains("open")) {
      cb.classList.add("open");
      $("#btn-toggle-conn").textContent = "收起连接配置 ▴";
    }
    return toast("请先在右侧「Aruba Controller Connection」填写 AC IP、只读账号与密码", true);
  }
  connHostsMem = hosts; connUserMem = user; connPassMem = password;
  try { localStorage.setItem("aa_hosts", hosts); localStorage.setItem("aa_user", user); } catch (e) {}
  const btn = $("#btn-start"); btn.disabled = true;
  $("#locate-status").innerHTML = '<span class="spin"></span>正在启动 6 维双平面取证流水线…';
  try {
    const d = await api("/api/start", {
      method: "POST",
      body: JSON.stringify({ mac, ap_name, hosts, user, password, rounds, interval, auto_focus, auto_cluster, verify_tls })
    });
    go("task", d.id);
  } catch (e) {
    btn.disabled = false; $("#locate-status").textContent = "";
    toast(e.message, true);
  }
}

/* ---------- 任务详情 ---------- */
async function loadTask(id) {
  let d; try { d = await api("/api/tasks/" + id); } catch (e) { return toast(e.message, true); }
  curTask = id; renderTask(d);
  const ph = d.meta.phase;
  if (["locating", "collecting", "analyzing"].includes(ph)) {
    stopPoll(); pollTimer = setInterval(() => loadTask(id), 1500);
  } else stopPoll();
}

function renderTask(d) {
  const m = d.meta, ph = m.phase;
  let body = "";
  if (ph === "locating") body = viewLocating(d);
  else if (ph === "collecting") body = viewCollecting(d);
  else if (ph === "analyzing") body = viewAnalyzing(d);
  else if (ph === "done") body = viewDone(d);
  else if (ph === "not_found") body = viewNotFound(d);
  else body = viewFailed(d);
  main.innerHTML = `<div class="wrap">
    <div style="display:flex;align-items:center;gap:10px;margin-bottom:4px;flex-wrap:wrap">
      <h1 style="margin:0">取证任务
        <span class="mono" style="font-size:15px;color:var(--mut);font-weight:500">${esc(m.mac || m.ap_name || "")}</span></h1>
      ${badge(ph)}
      ${m.step_text && ["locating", "collecting", "analyzing"].includes(ph) ? `<span class="pill-info">${esc(m.step_text)}</span>` : ""}
    </div>
    <div class="sub">${esc(m.created)} · AC ${esc((m.hosts || []).join(", ") || "离线导入")} · 账号 ${esc(m.user)}
      ${m.ap_name ? " · AP " + esc(m.ap_name) : ""}${m.forwarding_mode ? " (" + esc(m.forwarding_mode) + ")" : ""}</div>
    ${body}
    <div class="actions" style="margin-top:18px">
      <button class="btn ghost sm" onclick="go('history')">← 任务历史</button>
      ${["done", "failed", "interrupted", "not_found"].includes(ph) ?
        `<button class="btn ghost sm" onclick="go('new')">新建取证 / 导入</button>` : ""}
    </div>
  </div>`;
  if (ph === "collecting") bindCollecting(d);
  if (ph === "done") bindDoneTabs(d);
}

function logHtml(lines) {
  const h = (lines || []).map(l => {
    let c = ""; if (/WARN|失败|错误/.test(l)) c = "warn";
    if (/FAIL|异常|ERR/.test(l)) c = "err"; if (/完成|done|定位成功|FOUND|L2_ONLY|★|自动发现/.test(l)) c = "ok";
    return `<span class="${c}">${esc(l)}</span>`;
  }).join("\n");
  return `<div class="log" id="logbox">${h || "（暂无日志）"}</div>`;
}

function renderClusterTopology(uac, aac, ap, standbyUac, bucket, aosVer) {
  if (!uac && !aac && !ap) return "";
  return `<div class="card">
    <h2 style="justify-content:space-between">
      <span>Aruba Cluster Discovery ${aosVer ? `<span class="mut" style="font-size:12.5px;font-weight:400">· AOS ${esc(aosVer)}</span>` : ""}</span>
      <span class="ok-tag">Discovered</span>
    </h2>
    <div class="topo-box">
      <div class="topo-node"><span class="topo-role uac">UAC · User Anchor</span>
        <div class="topo-val">${esc(uac || "—")}</div>
        <div class="topo-sub">${standbyUac ? `S-UAC 热备: ${esc(standbyUac)}${bucket != null ? ` · Bucket ${esc(bucket)}` : ""}` : "用户 L3 会话 / 认证 / 策略锚点"}</div></div>
      <div class="topo-node"><span class="topo-role aac">AAC · AP Anchor</span>
        <div class="topo-val">${esc(aac || uac || "—")}</div>
        <div class="topo-sub">${aac && uac && aac !== uac ? "独立射频锚点（已自动双平面并发采集）" : "AP 射频 / 空口 / 驱动统计锚点"}</div></div>
      <div class="topo-node"><span class="topo-role ap">AP · Radio Access</span>
        <div class="topo-val">${esc(ap || "自动发现中…")}</div>
        <div class="topo-sub">实时空口 / 微突发 / 终端链路采集目标</div></div>
    </div></div>`;
}

function renderLiveStepper(phase, d) {
  const m = d.meta || {}, p = d.progress || {};
  const tot = p.rounds_total || m.rounds || 12, done = p.rounds_done || 0;
  const elapsed = p.elapsed || 0;
  const iv = m.interval || 6;
  const remS = phase === "collecting" ? Math.max(0, Math.round((tot - done) * iv + 8)) : (phase === "locating" ? Math.round(tot * iv + 15) : 5);
  const pct = phase === "locating" ? 12 : (phase === "analyzing" ? 92 : Math.min(88, 22 + Math.round((done / Math.max(1, tot)) * 66)));
  const logsText = (d.log_tail || []).join("\n");
  const hasDriverFallback = /client-info/.test(logsText);
  const stages = [
    { t: "Controller Discovery", st: phase === "locating" ? "active" : "done", d: phase === "locating" ? "正在发现 Cluster 成员与主用控制器…" : "Cluster 节点发现完成" },
    { t: "Client Identification", st: phase === "locating" ? "pending" : "done", d: m.ap ? `已定位 AP ${m.ap} · UAC ${m.uac_host || m.ac_host || "—"} · AAC ${m.aac_host || m.ac_host || "—"}` : "等待定位终端关联 AP 与 UAC/AAC" },
    { t: "RF & PHY Sampling", st: phase === "collecting" ? "active" : (phase === "analyzing" ? "done" : "pending"), d: phase === "collecting" ? `第 ${done} / ${tot} 轮采集中（已用时 ${elapsed}s）` : (phase === "analyzing" ? `已完成 ${done} 轮实时空口与射频采样` : "等待进入多轮射频窗口采样") },
    { t: "Authentication & Roaming", st: phase === "analyzing" ? "done" : (phase === "collecting" && done >= 1 ? "active" : "pending"), d: phase === "analyzing" ? "已完成 trail-info / user-log / 双向会话采集" : "首末快照核验认证、漫游与双向五元组会话" },
    { t: "Conditional Driver Fallback", st: hasDriverFallback ? "done" : (phase === "analyzing" ? "done" : "pending"), d: hasDriverFallback ? "已触发 show ap debug client-info 驱动层兜底" : "按需触发（仅当 client-stats 为 0 字节时执行）" },
    { t: "Causal Analysis", st: phase === "analyzing" ? "active" : "pending", d: phase === "analyzing" ? "正在执行 6 维因果归因与终端画像生成…" : "等待采样结束后执行" },
  ];
  return `<div class="card">
    <h2 style="justify-content:space-between">
      <span><span class="spin"></span>Forensic Collection · ${esc(m.step_text || PHASE_TXT[phase] || phase)}</span>
      <span class="badge b-${esc(phase)}">${pct}%</span>
    </h2>
    <div class="prog"><i style="width:${pct}%"></i></div>
    <div class="prog-txt"><span>已用时 ${elapsed}s</span><span>预计剩余约 ${remS}s</span></div>
    <div class="stepper">
      ${stages.map((s, idx) => `
        <div class="step-row ${s.st}">
          <span class="step-dot">${s.st === "done" ? "✓" : (idx + 1)}</span>
          <div><div class="step-t">${s.t}</div><div class="step-d">${esc(s.d)}</div></div>
        </div>`).join("")}
    </div></div>`;
}

function viewLocating(d) {
  return renderLiveStepper("locating", d) +
    `<div class="card"><h2>实时执行日志</h2>${logHtml(d.log_tail)}</div>`;
}

function viewNotFound(d) {
  const o = d.locate || {}, m = d.meta;
  return `<div class="verdict v-ACCESS"><div class="vt">${esc(o.verdict || m.verdict || "无法定位")}</div>
    <div class="vd">${esc(o.statement || m.error || "")}</div></div>
    ${o.queried ? `<div class="card"><h2>逐台 AC 查询结果</h2>${queriedTable(o.queried)}</div>` : ""}
    <div class="card"><h2>日志</h2>${logHtml(d.log_tail)}</div>`;
}

function queriedTable(q) {
  if (!q || !q.length) return '<div class="mut">无</div>';
  return `<div class="tbl-wrap"><table><thead><tr><th>AC</th><th>来源</th><th>端口</th><th>结果</th></tr></thead><tbody>
    ${q.map(x => `<tr><td>${esc(x.host)}</td><td>${x.auto_discovered ? '<span class="pill-info">Cluster发现</span>' : "手动输入"}</td><td>${esc(x.port)}</td>
      <td>${x.error ? '<span style="color:var(--bad-txt)">' + esc(x.error) + "</span>" :
        (x.found === true ? '<span style="color:var(--ok-txt)">命中</span>' :
         x.found === "l2_only" ? '<span style="color:var(--warn-txt)">仅L2关联</span>' :
         x.found === "non_wireless" ? "有线终端" : "无此 MAC")}</td></tr>`).join("")}
  </tbody></table></div>`;
}

function viewCollecting(d) {
  const m = d.meta || {}, evs = d.events || [];
  return renderClusterTopology(m.uac_host || m.ac_host, m.aac_host || m.ac_host, m.ap) +
    renderLiveStepper("collecting", d) +
    `<div class="card">
      <h2>现场交互与实时日志</h2>
      <div class="actions" style="margin-top:0">
        <button class="btn lag" id="btn-lag">★ 标记此刻卡顿瞬间</button>
        <button class="btn danger sm" id="btn-cancel">中止采集（用已采轮次直接出报告）</button>
      </div>
      ${evs.length ? `<div class="ev-chips">${evs.map(e => `<span class="ev-chip">★ ${esc(e.iso)} ${esc(e.label)}</span>`).join("")}</div>` : '<div class="hint" style="margin-top:8px">用户感到卡顿/掉线瞬间点击红色按钮，因果引擎会自动对齐该时刻的 100ms 微突发、重传与队列丢包。</div>'}
      <div style="margin-top:12px">${logHtml(d.log_tail)}</div></div>`;
}

function bindCollecting(d) {
  const lg = $("#logbox"); if (lg) lg.scrollTop = lg.scrollHeight;
  $("#btn-lag").addEventListener("click", async () => {
    try {
      const r = await api(`/api/tasks/${d.meta.id}/event`, { method: "POST", body: JSON.stringify({ label: "游戏卡顿" }) });
      toast(`已标记卡顿时刻 ${r.event.iso}`); loadTask(d.meta.id);
    } catch (e) { toast(e.message, true); }
  });
  $("#btn-cancel").addEventListener("click", async () => {
    if (!confirm("确认中止后续采样？若已采集 ≥2 轮将直接分析出报告。")) return;
    try { await api(`/api/tasks/${d.meta.id}/cancel`, { method: "POST", body: "{}" }); toast("已发送中止请求"); }
    catch (e) { toast(e.message, true); }
  });
}

function viewAnalyzing(d) {
  const m = d.meta || {};
  return renderClusterTopology(m.uac_host || m.ac_host, m.aac_host || m.ac_host, m.ap) +
    renderLiveStepper("analyzing", d) +
    `<div class="card"><h2>实时执行日志</h2>${logHtml(d.log_tail)}</div>`;
}

function viewFailed(d) {
  const m = d.meta;
  return `<div class="verdict v-ACCESS"><div class="vt">${m.phase === "interrupted" ? "任务已中断" : "任务失败"}</div>
    <div class="vd">${esc(m.error || "未知错误")}</div></div>
    ${(m.has_raw || m.has_offline) ? `<div class="card"><h2>源数据已留存</h2>
      <button class="btn sm" onclick="reanalyze('${m.id}')">重新分析</button></div>` : ""}
    <div class="card"><h2>日志</h2>${logHtml(d.log_tail)}</div>`;
}

/* ---------- Aruba Central 风格浅色时间轴 SVG（按 round ID 精确对齐） ---------- */
function renderTimelineSvg(series, lagEvents) {
  if (!series || !series.length) return '<div class="mut">无逐轮序列（仅离线历史取证或未指定受害者）</div>';
  const W = 960, H = 214, pL = 44, pR = 16, pT = 24, pB = 28;
  const pw = W - pL - pR, ph = H - pT - pB, n = series.length;
  const step = pw / Math.max(n - 1, 1);
  const roundToIdx = new Map(series.map((e, idx) => [e.round, idx]));
  const cb = series.map(e => e.radio_busy_1s || 0);
  const mb = series.map(e => e.radio_microburst_max);
  const ymax = Math.max(100, ...cb, ...mb.filter(x => x != null));
  let s = `<svg viewBox="0 0 ${W} ${H}" width="100%" style="background:#ffffff;border-radius:9px;border:1px solid #e5e9f0">`;
  for (let g = 0; g <= 4; g++) {
    const gy = pT + ph * g / 4, gv = Math.round(ymax * (1 - g / 4));
    s += `<line x1="${pL}" y1="${gy}" x2="${W - pR}" y2="${gy}" stroke="#eef1f6"/>`;
    s += `<text x="${pL - 6}" y="${gy + 4}" font-size="10.5" fill="#7b8799" text-anchor="end">${gv}%</text>`;
  }
  const cbPts = cb.map((v, i) => [pL + i * step, pT + ph - ph * Math.min(v, ymax) / ymax]);
  if (cbPts.length >= 2) {
    const areaD = `M ${cbPts[0][0].toFixed(1)},${(pT + ph).toFixed(1)} ` +
      cbPts.map(p => `L ${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(" ") +
      ` L ${cbPts[cbPts.length - 1][0].toFixed(1)},${(pT + ph).toFixed(1)} Z`;
    s += `<path d="${areaD}" fill="rgba(20,125,155,0.16)"/>`;
  }
  (lagEvents || []).forEach(ev => {
    const sIdx = roundToIdx.get(ev.nearest_round);
    if (sIdx != null) {
      const ex = pL + sIdx * step;
      s += `<line x1="${ex}" y1="${pT}" x2="${ex}" y2="${pT + ph}" stroke="#e84c3d" stroke-width="2" stroke-dasharray="4 3"/>`;
      s += `<text x="${ex}" y="${pT - 6}" font-size="10.5" fill="#e84c3d" text-anchor="middle" font-weight="700">★卡顿</text>`;
    }
  });
  const draw = (vals, col, dash) => {
    const pts = vals.map((v, i) => v == null ? null : [pL + i * step, pT + ph - ph * Math.min(v, ymax) / ymax, v]).filter(Boolean);
    if (!pts.length) return;
    s += `<polyline fill="none" stroke="${col}" stroke-width="2.2" ${dash ? 'stroke-dasharray="5 3"' : ""} points="${pts.map(p => p[0].toFixed(1) + "," + p[1].toFixed(1)).join(" ")}"/>`;
    pts.forEach(([x, y, v]) => {
      s += `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="3.2" fill="${col}"/>`;
      s += `<text x="${x.toFixed(1)}" y="${(y - 7).toFixed(1)}" font-size="10" fill="${col}" text-anchor="middle" font-weight="600">${v}</text>`;
    });
  };
  draw(cb, "#147d9b", false);
  if (mb.some(x => x != null)) draw(mb, "#ff8300", true);
  series.forEach((e, i) => {
    s += `<text x="${(pL + i * step).toFixed(1)}" y="${H - 8}" font-size="10" fill="#7b8799" text-anchor="middle">R${esc(e.round)}</text>`;
  });
  s += `<line x1="${pL}" y1="${pT + ph}" x2="${W - pR}" y2="${pT + ph}" stroke="#d5dce6"/>`;
  return s + "</svg>";
}

function renderSingleMcsBox(mcs, title) {
  if (!mcs || !mcs.total) return "";
  const dist = mcs.dist || {}, tot = mcs.total;
  const mx = Math.max(1, ...Object.values(dist));
  const maxIdx = Math.max(11, ...Object.keys(dist).map(k => +k || 0));
  let cols = "";
  for (let i = 0; i <= maxIdx; i++) {
    const cnt = dist[String(i)] || 0;
    const p = tot ? (cnt / tot * 100) : 0;
    const h = cnt ? Math.max(3, Math.round(cnt / mx * 76)) : 2;
    const cls = i <= 3 ? "low" : (i <= 6 ? "mid" : "high");
    cols += `<div class="mcs-col"><span>${p >= 1 ? p.toFixed(0) + "%" : ""}</span>
      <div class="mcs-bar ${cls}" style="height:${h}px" title="MCS${i}: ${cnt} 帧 (${p.toFixed(1)}%)"></div>
      <b>M${i}</b></div>`;
  }
  return `<div class="mcs-box">
    <div style="font-size:13px;font-weight:650;margin-bottom:4px">${esc(title)}
      <span class="pill-info" style="margin-left:6px">主 MCS${esc(mcs.dominant)} · 低阶(0–3) ${esc(mcs.low_pct)}% · 高阶(7+) ${esc(mcs.high_pct)}%</span></div>
    <div class="mut" style="font-size:11.5px">红=低阶降速(0–3) · 琥珀=中阶(4–6) · 绿=高阶高速(7+) · ${mcs.source === "window_delta" ? "窗口增量" : "累计参考"} (${tot} 帧)</div>
    <div class="mcs-bars">${cols}</div></div>`;
}

function renderDualMcsChart(rec) {
  if (!rec) return "";
  const txB = renderSingleMcsBox(rec.mcs, "下行 Tx MCS (AP → 终端)");
  const rxB = renderSingleMcsBox(rec.rx_mcs, "上行 Rx MCS (终端 → AP)");
  if (txB && rxB) return `<div class="mcs-grid">${txB}${rxB}</div>`;
  return txB ? `<div style="margin-bottom:14px">${txB}</div>` : (rxB ? `<div style="margin-bottom:14px">${rxB}</div>` : "");
}

/* ---------- 结果页（Evidence Chain + Cluster 拓扑 + 终端画像 + 6 维矩阵 + 漫游链 + 下钻） ---------- */
function renderClientProfileCard(cp) {
  if (!cp || !cp.available) return "";
  const pill = v => `<span class="cap-pill cap-${esc(v || "Unknown")}">${esc(v || "Unknown")}</span>`;
  const stTag = cp.status === "Connected" ? '<span class="ok-tag">Connected</span>' : `<span class="bad-tag">${esc(cp.status || "Unknown")}</span>`;
  return `<div class="card">
    <h2 style="justify-content:space-between">
      <span>Client Identity Profile · <span class="mono">${esc(cp.mac)}</span>${cp.driver_fallback_used ? ' <span class="ok-tag">已启用驱动层兜底</span>' : ""}</span>
      ${stTag}
    </h2>
    <div class="id-grid">
      <div class="id-cell"><div class="k">厂商 (OUI)</div><div class="v">${esc(cp.vendor || "Unknown")}</div></div>
      <div class="id-cell"><div class="k">设备类型 / 主机名</div><div class="v">${esc(cp.device_type || "Unknown")} · ${esc(cp.hostname || "Unknown")}</div></div>
      <div class="id-cell"><div class="k">IP / SSID / 在线时长</div><div class="v mono">${esc(cp.ip || "Unknown")} · ${esc(cp.essid || "—")} · ${esc(cp.age || "Unknown")}</div></div>
      <div class="id-cell"><div class="k">当前 PHY (声明 PHY)</div><div class="v mono">${esc(cp.phy || "Unknown")} (${esc(cp.advertised_phy || "Unknown")})</div></div>
      <div class="id-cell"><div class="k">空间流 (声明 / 协商 / 当前)</div><div class="v">${esc(cp.advertised_nss)} / ${esc(cp.negotiated_nss)} / <b>${esc(cp.current_nss)}</b></div></div>
      <div class="id-cell"><div class="k">频宽 (声明 / 协商 / 当前)</div><div class="v">${esc(cp.advertised_width)} / ${esc(cp.negotiated_width)} / <b>${esc(cp.current_width)}</b></div></div>
      <div class="id-cell" style="grid-column:span 2"><div class="k">802.11k / 11v / 11r / 11w（严格三态）</div>
        <div class="v" style="margin-top:3px">11k ${pill(cp.dot11k)} 11v ${pill(cp.dot11v)} 11r ${pill(cp.dot11r)} 11w ${pill(cp.dot11w)}</div></div>
    </div>
    ${cp.assoc_mac_mismatch ? '<div class="hint" style="color:var(--warn-txt);margin-top:8px">⚠ 历史抓包中的 ap_association 关联行 MAC 与目标终端不匹配，已自动丢弃以防串台，缺失能力字段诚实标为 Unknown。</div>' : ""}
  </div>`;
}

function renderRoamingTimelineCard(rc) {
  if (!rc || !rc.available) return "";
  const evs = rc.events || [];
  if (!evs.length) return "";
  return `<div class="card">
    <h2 style="justify-content:space-between">
      <span>Roaming Timeline · 漫游事件链</span>
      ${rc.ping_pong_30m ? '<span class="bad-tag">30 分钟内乒乓漫游</span>' : `<span class="opt-tag">共 ${rc.total_roams || evs.length} 次切换</span>`}
    </h2>
    <div class="mut" style="font-size:12.5px;margin-bottom:10px">${esc(rc.note || "")}（注：trail-info 仅含单点时间戳，绝不伪造空口中断毫秒数）</div>
    <div class="tbl-wrap"><table><thead><tr><th>切换时间</th><th>源 AP / BSSID (频段/信道)</th><th>目标 AP / BSSID (频段/信道)</th><th>前/后信号</th><th>距上次切换</th><th>漫游方式</th></tr></thead><tbody>
      ${evs.map(ev => {
        const sbc = ev.source_band && ev.source_band !== "Unknown" ? `${ev.source_band} ch${ev.source_chan || "?"}` : "Unknown";
        const tbc = ev.target_band && ev.target_band !== "Unknown" ? `${ev.target_band} ch${ev.target_chan || "?"}` : "Unknown";
        const srs = ev.source_rssi != null ? `${ev.source_rssi} dBm` : "Unknown";
        const trs = ev.target_rssi != null ? `${ev.target_rssi} dBm` : "Unknown";
        const gap = ev.interval_since_prev_s != null ? `${ev.interval_since_prev_s}s` : "Unknown";
        return `<tr class="${ev.same_ap_band_switch && ev.in_recent_30m ? "hot" : ""}">
          <td>${esc(ev.ts)}</td><td>${esc(ev.source_ap)} / ${esc(ev.source_bssid)} (${esc(sbc)})</td>
          <td>${esc(ev.target_ap)} / ${esc(ev.target_bssid)} (${esc(tbc)})</td>
          <td>${esc(srs)} → ${esc(trs)}</td><td>${esc(gap)}</td><td>${esc(ev.roam_method || "Unknown")}</td></tr>`;
      }).join("")}
    </tbody></table></div></div>`;
}

function viewDone(d) {
  const a = d.analysis, m = d.meta;
  if (!a) return `<div class="card"><h2>分析文件缺失</h2><button class="btn sm" onclick="reanalyze('${m.id}')">重新分析</button></div>`;
  const diag = a.diagnosis || {}, layers = diag.layers || {};
  const recs = diag.recommendations || [];
  const tv = a.target_victim || {};
  const rec = tv.record || {};
  const le = a.lag_event_correlations || [];
  const cp = a.client_profile || {};
  const rc = a.roaming_chain || {};
  const ciFb = a.client_info_fallback || {};
  const dp = a.datapath_summary || {};
  const barCls = diag.primary_layer === "CLEAN" ? "" :
    (["ACCESS", "UPSTREAM", "POLICY_UPSTREAM", "AP_TUNNEL"].includes(diag.primary_layer) ? " bad" : " warn");

  // 3-Column Evidence Chain Factual Summary
  const rdKey = tv.radio != null ? String(tv.radio) : String((a.verdict || {}).busiest_radio || "");
  const rObj = (a.radio || {})[rdKey] || {};
  const txRet = rec.retry_rate_pct != null ? `${rec.retry_rate_pct.toFixed(1)}%` : (ciFb.tx_retry_pct != null ? `${ciFb.tx_retry_pct}% (驱动)` : "Unknown");
  const rxRet = rec.rx_retry_rate_pct != null ? `${rec.rx_retry_rate_pct.toFixed(1)}%` : (ciFb.rx_retry_pct != null ? `${ciFb.rx_retry_pct}% (驱动)` : "Unknown");
  const evChainHtml = `<div class="ev-grid">
    <div class="ev-card"><h4>Evidence 01 · RF &amp; PHY</h4>
      <div class="kv-row"><span class="k">末轮 SNR (ACK/数据)</span><span class="v mono">${rec.ack_snr_end != null ? `${rec.ack_snr_end}/${rec.rx_snr_end != null ? rec.rx_snr_end : "—"} dB` : (ciFb.smoothed_rssi != null ? `RSSI ${ciFb.smoothed_rssi} dBm` : "Unknown")}</span></div>
      <div class="kv-row"><span class="k">下/上行 PHY 速率</span><span class="v mono">${rec.tx_rate_end != null ? `${rec.tx_rate_end}/${rec.rx_rate_end != null ? rec.rx_rate_end : "—"} Mbps` : "Unknown"}</span></div>
      <div class="kv-row"><span class="k">下/上行重传率</span><span class="v mono">${esc(txRet)} / ${esc(rxRet)}</span></div>
    </div>
    <div class="ev-card"><h4>Evidence 02 · Airtime &amp; AP</h4>
      <div class="kv-row"><span class="k">Channel Busy 均值/微突发</span><span class="v mono">${rObj.channel_busy_1s_avg != null ? `${rObj.channel_busy_1s_avg.toFixed(1)}% / ${rObj.microburst_max != null ? rObj.microburst_max + "%" : "—"}` : "Unknown"}</span></div>
      <div class="kv-row"><span class="k">底噪 / 非 Wi-Fi 干扰</span><span class="v mono">${rObj.noise_floor != null ? `${rObj.noise_floor} dBm` : "—"} / ${rObj.cca_interference_avg_pct != null ? rObj.cca_interference_avg_pct + "%" : "—"}</span></div>
      <div class="kv-row"><span class="k">AP 硬件与隧道</span><span class="v">${esc(STATUS_SYM[(layers.ap_tunnel || {}).status] || "—")}</span></div>
    </div>
    <div class="ev-card"><h4>Evidence 03 · Policy &amp; Upstream</h4>
      <div class="kv-row"><span class="k">接入与认证</span><span class="v">${esc(STATUS_SYM[(layers.access_auth || {}).status] || "—")}</span></div>
      <div class="kv-row"><span class="k">业务 ACL 持续拦截 (D)</span><span class="v mono">${dp.available ? `${dp.persisted_business_deny != null ? dp.persisted_business_deny : (dp.persisted_deny || 0)} 条` : "Unknown"}</span></div>
      <div class="kv-row"><span class="k">会话采样次数</span><span class="v mono">${dp.available ? `${dp.snapshots || 1} 次 (峰值 ${dp.total_sessions || 0} 条)` : "Unknown"}</span></div>
    </div>
  </div>`;

  const layerTabMap = {
    access_auth: "conn", client_rf: "peers", airtime_rf: "airtime",
    ap_tunnel: "infra", cluster_policy: "infra", upstream_net: "datapath",
  };
  const layerCards = Object.entries(layers).map(([lk, lv]) => `
    <div class="layer-card clickable st-${esc(lv.status)}" data-jump-tab="${esc(layerTabMap[lk] || "airtime")}" title="点击查看该维度详细证据">
      <div class="layer-head"><span>${esc(lv.name)}</span>
        <span class="st-pill">${esc(STATUS_SYM[lv.status] || lv.badge || lv.status)}</span></div>
      <ul>${(lv.findings || []).map(f => `<li>${esc(f)}</li>`).join("") || "<li>暂无直接异常</li>"}</ul>
      ${lv.missing && lv.missing.length ? `<div class="miss"><b>证据缺失：</b>${esc(lv.missing.join("；"))}</div>` : ""}
    </div>`).join("");

  const playbookCard = recs.length ? `<div class="card">
    <h2>ArubaOS 8 专家排障与优化处方 <span class="mut" style="font-size:12px;font-weight:400">（基于本次实证自动生成，只读建议）</span></h2>
    <div class="pb-list">
      ${recs.map(r => `<div class="pb-item">
        <span class="pb-prio ${esc(r.priority)}">${esc(r.priority)} · ${esc(LAYER_TXT[r.layer] || r.layer)}</span>
        <div><div class="pb-title">${esc(r.title)}</div><div class="pb-act">${esc(r.action)}</div></div>
      </div>`).join("")}
    </div></div>` : "";

  const tabsHtml = `<div class="tabs">
    <button class="tab-btn ${curTab === "airtime" ? "active" : ""}" data-tab="airtime">空口与频谱四象限</button>
    <button class="tab-btn ${curTab === "peers" ? "active" : ""}" data-tab="peers">终端双向 MCS 与双 SNR</button>
    <button class="tab-btn ${curTab === "cochan" ? "active" : ""}" data-tab="cochan">同频/主副重叠邻居</button>
    <button class="tab-btn ${curTab === "conn" ? "active" : ""}" data-tab="conn">接入/认证解码/踢出</button>
    <button class="tab-btn ${curTab === "datapath" ? "active" : ""}" data-tab="datapath">双向会话与上游黑洞</button>
    <button class="tab-btn ${curTab === "infra" ? "active" : ""}" data-tab="infra">AP 隧道 / Cluster / ARM</button>
  </div><div id="tab-body">${renderTabBody(a, curTab)}</div>`;

  const ctx = a.client_context || {};
  const env = a.env_info || {};
  const pp = a.ping_summary || {};
  const csum = a.command_summary || [];
  const cluAud = a.cluster_anchor_audit || {};
  const topoCard = renderClusterTopology(
    cluAud.uac_host || env.uac_host || (a.meta || {}).user_host || (a.meta || {}).host,
    cluAud.aac_host || env.aac_host || (a.meta || {}).host,
    (a.meta || {}).ap || m.ap,
    cluAud.standby_uac,
    cluAud.bucket,
    env.aos_version
  );

  // 仅当历史数据存在有效 Ping 回包且未禁用时才展示（杜绝 Nonems 与 100% 禁 Ping 假卡片）
  let pingCard = "";
  if (pp.available && !pp.disabled) {
    const acs = pp.ac || {}, cs = pp.client || {};
    const hasValid = (acs.recv || 0) > 0 || (cs.recv || 0) > 0;
    const fms = v => v != null ? `${v}ms` : "—";
    if (hasValid && cs.sent) {
      pingCard = `<div class="card"><h2>历史双路延迟实测</h2><div class="scope-pills">
        <span class="scope-pill">AC 基线(${esc(pp.ac_host)})：<b>${fms(acs.avg_ms)}</b> (P95 ${fms(acs.p95_ms)} · 丢包 ${esc(acs.loss_pct)}%)</span>
        <span class="scope-pill">终端(${esc(pp.victim_ip)})：最低 <b>${fms(cs.min_ms)}</b> · 均值 <b>${fms(cs.avg_ms)}</b> · P95 <b>${fms(cs.p95_ms)}</b> · 抖动 <b>${fms(cs.jitter_ms)}</b> · 丢包 <b>${esc(cs.loss_pct)}%</b></span>
        <span class="scope-pill">无线附加 P95：<b>${fms(pp.wifi_delta_p95_ms)}</b></span>
      </div></div>`;
    }
  }

  const auditCard = csum.length ? `<div class="card"><h2>本次采集命令与 AC 来源清单 <span class="mut" style="font-size:12px;font-weight:400">（共 ${csum.length} 类只读命令 · 命令成功率 ${env.command_success_rate_pct != null ? env.command_success_rate_pct + "%" : "—"} · 涉及 AC：${esc([...new Set(csum.map(x => x.host).filter(Boolean))].join(", "))}）</span></h2>
      <div class="tbl-wrap"><table><thead><tr><th>阶段</th><th>目标 AC</th><th>只读命令 (show)</th><th>状态</th><th>次数</th><th>平均耗时</th><th>数据清洗与说明</th></tr></thead><tbody>
      ${csum.map(c => { const st = c.status || "ok"; const stTxt = { ok: "成功", empty: "0字节降级", skipped: "已清洗跳过", error: "失败", blocked: "安全拦截" }[st] || st; return `<tr><td>${esc(c.stage)}</td><td>${esc(c.host)}</td><td>${esc(c.cmd)}</td><td>${esc(stTxt)}</td><td>×${esc(c.count || 1)}</td><td>${esc(c.avg_ms || 0)}ms</td><td>${esc(c.note || "—")}</td></tr>`; }).join("")}
      </tbody></table></div></div>` : "";

  return `<div class="verdict v-${esc(diag.primary_layer || "none")}">
      <div class="health-bar${barCls}"></div>
      <div class="vt">${esc(diag.headline || "已完成")}
        <span class="pill-info">${esc(LAYER_TXT[diag.primary_layer] || diag.primary_layer)} · 置信度 ${esc(diag.confidence)}</span></div>
      ${diag.causal_chain ? `<div class="causal-bar"><b>因果链推导 (Causal Interpretation)：</b>${esc(diag.causal_chain)}</div>` : ""}
      ${tv.note ? `<div class="vd" style="margin-top:6px">${esc(tv.note)}</div>` : ""}
      ${evChainHtml}
    </div>
    ${topoCard}
    ${renderClientProfileCard(cp)}
    ${playbookCard}
    ${pingCard}
    <div class="layers-grid">${layerCards}</div>
    ${renderRoamingTimelineCard(rc)}
    ${tv.series && tv.series.length ? `<div class="card">
      <h2>空口微突发时间轴${le.length ? "与卡顿打点闭环" : ""} <span class="mut" style="font-size:12px;font-weight:400">（青蓝面积=1s Busy · Aruba 橙虚线=100ms 微突发峰值${le.length ? " · 红线=打点" : ""}）</span></h2>
      ${renderTimelineSvg(tv.series, le)}
      ${le.length ? `<div style="margin-top:12px" class="tbl-wrap"><table><thead><tr><th>打点时间</th><th>最近轮次</th><th>CH_BUSY</th><th>微突发峰值</th><th>终端RTT / 附加</th><th>下/上行重传</th><th>队列丢包</th><th>打点闭环结论</th></tr></thead><tbody>
        ${le.map(x => { const sn = x.snapshot || {}; const pingCol = sn.ping_client_ms != null ? `${sn.ping_client_ms}ms / +${sn.ping_wifi_delta_ms != null ? sn.ping_wifi_delta_ms : "—"}ms` : "—"; const retCol = `${sn.victim_tx_retry_pct != null ? sn.victim_tx_retry_pct + "%" : "—"} / ${sn.victim_rx_retry_pct != null ? sn.victim_rx_retry_pct + "%" : "—"}`; return `<tr class="${x.wifi_correlated ? "hot" : ""}"><td>${esc(x.iso)}</td><td>R${esc(x.nearest_round)} (±${esc(x.offset_s)}s)</td><td>${esc(sn.radio_busy_1s)}%</td><td>${esc(sn.radio_microburst_max)}%</td><td>${esc(pingCol)}</td><td>${esc(retCol)}</td><td>${esc((sn.victim_wmm_drops || 0) + (sn.victim_retry_drops || 0))} / ${esc(sn.victim_ps_timeouts || 0)}</td><td>${esc(x.correlation_verdict || "—")}</td></tr>`; }).join("")}
      </tbody></table></div>` : ""}
    </div>` : ""}
    <div class="card"><h2>下载交付件</h2>
      <div class="actions">
        <a class="dl" download="${esc(m.id)}_report.xlsx" href="/api/tasks/${m.id}/file?kind=xlsx&token=${TOKEN}">Excel 报告</a>
        <a class="dl" download="${esc(m.id)}_report.html" href="/api/tasks/${m.id}/file?kind=html&token=${TOKEN}">HTML 报告</a>
        ${m.has_raw ? `<a class="dl" download="${esc(m.id)}_collect_run.json" href="/api/tasks/${m.id}/file?kind=raw&token=${TOKEN}">空口源数据 JSON</a>` : ""}
        ${m.has_raw_show ? `<a class="dl" download="${esc(m.id)}_raw_show.zip" href="/api/tasks/${m.id}/file?kind=raw_zip&token=${TOKEN}">原始 show 打包${m.raw_show_count ? ` (${esc(m.raw_show_count)}条)` : ""}</a>` : ""}
        ${m.has_offline ? `<a class="dl" download="${esc(m.id)}_offline_evidence.json" href="/api/tasks/${m.id}/file?kind=offline&token=${TOKEN}">离线证据 JSON</a>` : ""}
        <a class="dl" download="${esc(m.id)}_analysis.json" href="/api/tasks/${m.id}/file?kind=analysis&token=${TOKEN}">分析 JSON</a>
        <a class="dl" download="${esc(m.id)}_log.txt" href="/api/tasks/${m.id}/file?kind=log&token=${TOKEN}">日志</a>
        <button class="btn ghost sm" id="btn-preview">HTML 报告预览</button>
        <button class="btn ghost sm" onclick="reanalyze('${m.id}')">重新分析</button>
      </div>
      <div id="preview-box"></div>
    </div>
    <div class="card">${tabsHtml}</div>
    ${auditCard}`;
}

function renderTabBody(a, tab) {
  const meta = a.meta || {};
  if (tab === "airtime") {
    const rds = Object.entries(a.radio || {});
    const rad = meta.ap_radar_logs || {};
    if (!rds.length) return '<div class="mut">当前任务无 Radio 空口采样数据（终端离线且 24h 内无历史关联 AP）。</div>';
    return `<div class="tbl-wrap"><table><thead><tr><th>Radio</th><th>频段/信道/频宽</th><th>VAP数</th><th>EIRP</th><th>Busy均值/P95/最大</th><th>100ms微突发峰值/P95</th><th>底噪 / PHY错帧</th><th>本AP空口</th><th>WMM/PS丢包</th><th>信道切换</th></tr></thead><tbody>
      ${rds.map(([rd, r]) => {
        const pr = (a.per_radio || {})[rd] || {};
        const nfPhy = `${r.noise_floor != null ? r.noise_floor + "dBm" : "—"} / ${r.phy_err_per_s != null ? r.phy_err_per_s + "/s" : "—"}`;
        return `<tr class="${(r.channel_changes || 0) > 0 || (r.radio_resets || 0) > 0 ? "hot" : ""}"><td>r${esc(rd)}</td><td>${esc(r.band)}/${esc(r.chan)} (${esc(r.width_mhz || 20)}MHz)</td>
          <td>${esc(r.vaps_count != null ? r.vaps_count : "—")}</td>
          <td>${r.eirp != null ? esc(r.eirp) + " dBm" : "—"}</td>
          <td>${(r.channel_busy_1s_avg || 0).toFixed(1)}% / ${esc(r.channel_busy_1s_p95)}% / ${esc(r.channel_busy_1s_max)}%</td>
          <td><b>${esc(r.microburst_max)}%</b> / ${esc(r.microburst_p95)}%</td>
          <td>${esc(nfPhy)}</td>
          <td>${(pr.effective_own_airtime_pct || 0).toFixed(2)}%</td>
          <td>${esc(r.wmm_total_drops || 0)} / ${esc(r.ps_queue_timeouts || 0)}</td><td>${esc(r.channel_changes || 0)}</td></tr>`;
      }).join("")}</tbody></table></div>
      ${(rad.count || 0) > 0 ? `<h3 style="font-size:13.5px;margin:14px 0 8px">DFS 雷达日志（${rad.count} 条）</h3><div class="tbl-wrap"><table><thead><tr><th>记录</th></tr></thead><tbody>${(rad.rows || []).slice(0, 15).map(x => `<tr class="hot"><td>${esc(JSON.stringify(x).slice(0, 260))}</td></tr>`).join("")}</tbody></table></div>` : ""}`;
  }
  if (tab === "peers") {
    const cs = a.clients || [];
    const tv = a.target_victim || {};
    const mcsHtml = renderDualMcsChart(tv.record);
    if (!cs.length) return mcsHtml || '<div class="mut">无客户端统计数据。</div>';
    const vmac = tv.mac;
    return `${mcsHtml}<div class="tbl-wrap"><table><thead><tr><th>MAC</th><th>Radio</th><th>占窗口</th><th>下行</th><th>下行/上行重传</th><th>重传丢包</th><th>下行Tx MCS</th><th>上行Rx MCS</th><th>PHY Tx/Rx</th><th>最低SNR(ACK/Rx)</th><th>WMM/PS</th></tr></thead><tbody>
      ${cs.map(c => {
        const mcs = c.mcs || {}, rxm = c.rx_mcs || {};
        const txMcsStr = mcs.total ? `M${mcs.dominant} (低${mcs.low_pct}%)` : "—";
        const rxMcsStr = rxm.total ? `M${rxm.dominant} (低${rxm.low_pct}%)` : "—";
        const retStr = `${c.retry_rate_pct != null ? c.retry_rate_pct.toFixed(1) + "%" : "—"} / ${c.rx_retry_rate_pct != null ? c.rx_retry_rate_pct.toFixed(1) + "%" : "—"}`;
        return `<tr class="${c.mac === vmac ? "hot" : ""}"><td>${esc(c.mac)}${c.mac === vmac ? " ★" : ""}</td><td>r${esc(c.radio)}</td>
          <td>${(c.airtime_pct_of_window || 0).toFixed(3)}%</td>
          <td>${fmtMbps(c.tx_throughput_mbps)}</td>
          <td>${esc(retStr)}</td>
          <td>${esc(c.tx_dropped_after_retry || 0)}</td>
          <td>${esc(txMcsStr)}</td><td>${esc(rxMcsStr)}</td>
          <td>${esc(c.tx_rate_end)}/${esc(c.rx_rate_end)}</td>
          <td>${esc(c.ack_snr_min)} / ${c.rx_snr_min != null ? esc(c.rx_snr_min) : "—"}</td>
          <td>${esc((c.wmm_vo_drops || 0) + (c.wmm_vi_drops || 0) + (c.wmm_be_drops || 0))}/${esc(c.ps_timeouts || 0)}</td></tr>`;
      }).join("")}
    </tbody></table></div>`;
  }
  if (tab === "cochan") {
    const rows = [];
    for (const [k, bname] of [["cochannel_5g", "5GHz"], ["cochannel_24g", "2.4GHz"]]) {
      const cc = a[k] || {};
      if (!cc.available) continue;
      for (const [rd, r] of Object.entries(cc.radios || {})) {
        for (const nb of (r.neighbors || [])) {
          const okind = nb.pri_sec_collision ? "⚠ 主副错位/邻频碰撞(ACI)" : (nb.same_primary ? "同主信道(CCI)" : "副信道重叠");
          rows.push(`<tr class="${(!nb.stale && ((nb.curr_rssi || 999) <= 70 || nb.pri_sec_collision)) ? "hot" : ""}">
            <td>${bname} r${esc(rd)}</td><td>${esc(nb.bssid_display || nb.bssid_base)}</td>
            <td>${esc((nb.essids || []).join(", ").slice(0, 28))}</td><td>${esc(nb.chan)}/${esc(nb.width)}</td>
            <td>${esc(okind)}</td><td>${esc((nb.overlap_channels || []).join(","))}</td>
            <td>${nb.curr_rssi ? "−" + nb.curr_rssi + " dBm" : "—"}</td>
            <td>${nb.stale ? '<span style="color:var(--warn-txt)">陈旧</span>' : (nb.rssi_age_s != null ? nb.rssi_age_s + "s" : "—")}</td></tr>`);
        }
      }
    }
    return rows.length ? `<div class="tbl-wrap"><table><thead><tr><th>频段/Radio</th><th>物理AP</th><th>ESSID</th><th>信道/带宽</th><th>干扰耦合类型</th><th>重叠信道</th><th>RSSI</th><th>age</th></tr></thead><tbody>${rows.join("")}</tbody></table></div>`
      : '<div class="mut">未检出 2.4G/5G 同频或重叠邻居（或未采集）。</div>';
  }
  if (tab === "conn") {
    const oe = a.offline_evidence, ce = a.client_evidence;
    const afDec = a.access_forensics || {};
    const ko = meta.ap_kickout_logs || {};
    const af = meta.ap_assoc_failures || {};
    const d1 = ((a.diagnosis || {}).layers || {}).access_auth || {};
    if (!oe && !ce && !(ko.victim_rows || []).length)
      return '<div class="mut">纯 AP 体检任务无单终端连接证据。</div>';
    const deauths = oe ? (oe.deauths || []) : (((ce || {}).end || {}).trail || {}).deauth || [];
    const roams = oe ? (oe.roams || []) : (((ce || {}).end || {}).trail || {}).mobility || [];
    const alerts = oe ? (oe.alerts || []) : ((ce || {}).alerts || []);
    const authRows = oe ? (oe.auth_rows || []) : (((ce || {}).end || {}).auth || {}).rows || [];
    const mgmtRows = oe ? [] : ((((ce || {}).end || {}).mgmt || {}).rows || []);
    const ulObj = ((ce || {}).end || {}).user_log || {};
    const ulogs = oe ? (oe.user_logs || []) : [...(ulObj.rows || []), ...(ulObj.lines || [])];
    const bl = oe ? (oe.blacklist_hits || []) : (meta.blacklist && meta.blacklist.blacklisted ? [meta.blacklist] : []);
    const koHits = [...(ko.victim_rows || []), ...(ko.victim_lines || [])];
    const cmSteers = afDec.clientmatch_steers || [];
    const hasRealAaaOos = (d1.findings || []).some(f => f.includes("Out-of-Service"));
    return `${afDec.captive_portal_walled_garden ? `<div class="note" style="border-color:var(--bad);background:var(--bad-soft);color:var(--bad-txt)">◆ 检出终端处于 Captive Portal 门户围栏/初始角色，需完成 Web 认证！</div>` : ""}
      ${afDec.bridge_mode ? `<div class="note" style="border-color:var(--teal);background:var(--teal-soft);color:var(--teal)">● 当前 VAP 为 Bridge 本地桥接转发模式，终端数据在 AP 本地直出交换机，不经控制器三层会话表。</div>` : ""}
      ${meta.l2_only_dhcp_fault && !afDec.bridge_mode ? `<div class="note" style="border-color:var(--warn);background:var(--warn-soft);color:var(--warn-txt)">▲ 疑似 L2/L3 分离：Tunnel 模式下终端在 L2 已关联，跨集群 UAC 均无 IP，需复核 DHCP 租约/认证进度。</div>` : ""}
      ${bl.length ? `<div class="note" style="border-color:var(--bad);background:var(--bad-soft);color:var(--bad-txt)">◆ 终端命中黑名单：${esc(JSON.stringify(bl).slice(0, 260))}</div>` : ""}
      ${hasRealAaaOos ? `<div class="note" style="border-color:var(--bad);background:var(--bad-soft);color:var(--bad-txt)">◆ 检测到终端绑定的 RADIUS/AAA 服务器处于 Out-of-Service！</div>` : ""}
      ${alerts.length ? `<h3 style="font-size:13.5px;margin:12px 0 8px">Client Trail Alerts 控制器告警（${alerts.length} 条）</h3><div class="tbl-wrap"><table><thead><tr><th>告警详情</th></tr></thead><tbody>${alerts.slice(0, 20).map(x => `<tr class="hot"><td>${esc(JSON.stringify(x)).slice(0, 260)}</td></tr>`).join("")}</tbody></table></div>` : ""}
      ${koHits.length ? `<h3 style="font-size:13.5px;margin:12px 0 8px">AP Kickout 踢出记录（命中 ${koHits.length} 条）</h3><div class="tbl-wrap"><table><thead><tr><th>记录详情</th></tr></thead><tbody>${koHits.slice(0, 20).map(x => `<tr class="hot"><td>${esc(typeof x === "string" ? x : JSON.stringify(x)).slice(0, 260)}</td></tr>`).join("")}</tbody></table></div>` : ""}
      ${cmSteers.length ? `<h3 style="font-size:13.5px;margin:12px 0 8px">ClientMatch 漫游引导记录（${cmSteers.length} 条）</h3><div class="tbl-wrap"><table><thead><tr><th>引导详情</th></tr></thead><tbody>${cmSteers.slice(0, 15).map(x => `<tr><td>${esc(x)}</td></tr>`).join("")}</tbody></table></div>` : ""}
      ${(af.victim_rows || []).length ? `<h3 style="font-size:13.5px;margin:12px 0 8px">AP 关联失败记录（命中 ${af.victim_rows.length} 条）</h3><div class="tbl-wrap"><table><thead><tr><th>记录详情</th></tr></thead><tbody>${af.victim_rows.slice(0, 20).map(x => `<tr class="hot"><td>${esc(JSON.stringify(x)).slice(0, 260)}</td></tr>`).join("")}</tbody></table></div>` : ""}
      ${mgmtRows.length ? `<h3 style="font-size:13.5px;margin:12px 0 8px">802.11 管理帧跟踪（${mgmtRows.length} 帧）</h3><div class="tbl-wrap"><table><thead><tr><th>时间</th><th>帧类型</th><th>SA</th><th>DA</th><th>信号</th><th>结果</th></tr></thead><tbody>${mgmtRows.slice(0, 25).map(x => `<tr><td>${esc(x.Timestamp)}</td><td><b>${esc(x.stype)}</b></td><td>${esc(x.SA)}</td><td>${esc(x.DA)}</td><td>${esc(x.signal)}</td><td>${esc(x.Misc)}</td></tr>`).join("")}</tbody></table></div>` : ""}
      ${ulogs.length ? `<h3 style="font-size:13.5px;margin:12px 0 8px">user-table mac log（${ulogs.length} 条）</h3><div class="tbl-wrap"><table><thead><tr><th>认证与状态流水</th></tr></thead><tbody>${ulogs.slice(0, 30).map(x => `<tr><td>${esc(typeof x === "string" ? x : JSON.stringify(x)).slice(0, 260)}</td></tr>`).join("")}</tbody></table></div>` : ""}
      ${authRows.length ? `<h3 style="font-size:13.5px;margin:12px 0 8px">auth-tracebuf 认证记录（${authRows.length} 条）</h3><div class="tbl-wrap"><table><thead><tr><th>记录详情</th></tr></thead><tbody>${authRows.slice(0, 20).map(x => `<tr><td>${esc(JSON.stringify(x)).slice(0, 260)}</td></tr>`).join("")}</tbody></table></div>` : ""}
      <h3 style="font-size:13.5px;margin:12px 0 8px">Deauth 记录（${deauths.length} 条）</h3>
      ${deauths.length ? `<div class="tbl-wrap"><table><thead><tr><th>时间</th><th>原因</th><th>来源</th></tr></thead><tbody>
        ${deauths.slice(0, 20).map(x => `<tr class="${/dormant|idle|inactivity/i.test(x.reason || "") ? "" : "hot"}"><td>${esc(x.ts)}</td><td>${esc(x.reason)}</td><td>${esc(x.host || "trail")}</td></tr>`).join("")}
      </tbody></table></div>` : '<div class="mut">无 Deauth 记录</div>'}
      <h3 style="font-size:13.5px;margin:14px 0 8px">漫游轨迹（${roams.length} 条）</h3>
      ${roams.length ? `<div class="tbl-wrap"><table><thead><tr><th>时间</th><th>AP</th><th>BSSID</th></tr></thead><tbody>
        ${roams.slice(0, 20).map(x => `<tr><td>${esc(x.ts)}</td><td>${esc(x.ap || "—")}</td><td>${esc(x.bssid)}</td></tr>`).join("")}
      </tbody></table></div>` : '<div class="mut">无漫游记录</div>'}`;
  }
  if (tab === "datapath") {
    const dp = a.datapath_summary || {};
    const rr = meta.role_rights || {};
    const d5 = ((a.diagnosis || {}).layers || {}).cluster_policy || {};
    const hasBw = (d5.findings || []).some(f => f.includes("限速"));
    const bizDeny = dp.business_deny_samples || (dp.deny_samples || []).filter(r => !r.noise);
    const unans = dp.unanswered_samples || [];
    const nosyn = dp.nosyn_samples || [];
    const redir = dp.redirect_samples || [];
    const bizCnt = dp.business_deny_count != null ? dp.business_deny_count : bizDeny.length;
    const sd = dp.session_delta || {};
    const sdFlows = sd.top_delta_flows || [];
    const gd = a.global_datapath_top || {};
    const gdClients = gd.top_clients || [];
    const fmtMB = b => ((Number(b) || 0) / (1024 * 1024)).toFixed(2);
    return `${dp.available ? `<div class="scope-pills" style="margin-bottom:12px">
        <span class="scope-pill">终端 IP：<b>${esc(dp.ip || "—")}</b></span>
        <span class="scope-pill">活跃会话：<b>${esc(dp.total_sessions)}</b></span>
        <span class="scope-pill">真实业务 D 拦截：<b style="color:${bizCnt ? "var(--bad-txt)" : "var(--ok-txt)"}">${esc(bizCnt)}</b></span>
        <span class="scope-pill">已清洗噪音/入向 D：<b>${esc((dp.noise_deny_count || 0) + (dp.inbound_deny_count || 0))}</b></span>
        <span class="scope-pill">会话快照数：<b>${esc(dp.snapshots || 1)}</b></span>
        <span class="scope-pill">Y (No-SYN)：<b style="color:${dp.nosyn_count ? "var(--warn-txt)" : "var(--ok-txt)"}">${esc(dp.nosyn_count)}</b></span>
        ${sd.available ? `<span class="scope-pill">会话增量：<b>下行 ${esc(fmtMB(sd.delta_dl_bytes))}MB (${esc(sd.delta_dl_mbps)}Mbps) / 上行 ${esc(fmtMB(sd.delta_ul_bytes))}MB (${esc(sd.delta_ul_mbps)}Mbps)</b></span>` : ""}
      </div>` : '<div class="mut">未采集到 datapath session（Bridge 本地桥接转发模式、终端离线、无有效 IPv4 或纯 AP 体检）。</div>'}
      ${gd.available && gdClients.length ? `<h3 style="font-size:13.5px;margin:12px 0 8px">◆ 全局 datapath 会话高流量客户端 Top ${gdClients.length}（${esc(gd.snapshots)} 次采样 / 窗口 ${esc(gd.window_s)}s，共 ${esc(gd.total_clients_seen)} 个活跃客户端）</h3>
        <div class="tbl-wrap"><table><thead><tr><th>#</th><th>客户端 IP / 身份</th><th>所属 AP / ESSID</th><th>下行 MB (Mbps)</th><th>上行 MB (Mbps)</th><th>合计 MB / 占比</th><th>峰值 Mbps</th><th>标签</th></tr></thead><tbody>
        ${gdClients.map((c, idx) => {
          const tags = [];
          if (c.is_target) tags.push("目标终端");
          if (c.same_ap && !c.is_target) tags.push("同AP");
          if (c.high_traffic) tags.push("高流量");
          const idTxt = [c.ip, c.hostname || c.name || "", c.mac || ""].filter(Boolean).join(" / ");
          return `<tr${(c.high_traffic || c.is_target) ? ' class="hot"' : ""}><td>${idx + 1}</td><td>${esc(idTxt)}</td><td>${esc(c.ap_name || "—")}${c.essid ? ` / ${esc(c.essid)}` : ""}</td><td>${esc(fmtMB(c.dl_bytes))} (${esc(c.avg_dl_mbps)})</td><td>${esc(fmtMB(c.ul_bytes))} (${esc(c.avg_ul_mbps)})</td><td>${esc(fmtMB(c.total_bytes))} (${esc(c.share_pct)}%)</td><td>${esc(c.peak_total_mbps)}</td><td>${esc(tags.join(", ") || "—")}</td></tr>`;
        }).join("")}
      </tbody></table></div>` : ""}
      ${sd.available && sdFlows.length ? `<h3 style="font-size:13.5px;margin:12px 0 8px;color:${(sd.heavy_download || sd.heavy_upload) ? "var(--warn-txt)" : "inherit"}">${(sd.heavy_download || sd.heavy_upload) ? "▲ " : ""}会话流量增量 Top ${sdFlows.length}（窗口 ${esc(sd.window_s)}s，活跃增量流 ${esc(sd.active_delta_flows)} 条 / 新增 ${esc(sd.new_flows)} 条）</h3>
        <div class="tbl-wrap"><table><thead><tr><th>方向</th><th>源 IP:端口</th><th>目的 IP:端口</th><th>协议</th><th>增量字节(MB)</th><th>增量包数</th><th>速率(Mbps)</th><th>类型</th></tr></thead><tbody>
        ${sdFlows.map(r => `<tr${r.rate_mbps >= 5 ? ' class="hot"' : ""}><td>${r.dir === "dl" ? "下行" : (r.dir === "ul" ? "上行" : "其他")}</td><td>${esc(r.src)}:${esc(r.sport)}</td><td>${esc(r.dst)}:${esc(r.dport)}</td><td>${esc(r.prot)}</td><td>${esc(fmtMB(r.delta_bytes))}</td><td>${esc(r.delta_pkts)}</td><td>${esc(r.rate_mbps)}</td><td>${r.is_new ? "新增" : "持续"}</td></tr>`).join("")}
      </tbody></table></div>` : ""}
      ${bizDeny.length ? `<h3 style="font-size:13.5px;margin:12px 0 8px;color:var(--bad-txt)">◆ D 标志：真实出向业务 ACL 拦截会话（已剔除广播/NetBIOS 噪音）</h3>
        <div class="tbl-wrap"><table><thead><tr><th>源 IP</th><th>目的 IP</th><th>协议</th><th>目的端口</th><th>Flags</th></tr></thead><tbody>
        ${bizDeny.map(r => `<tr class="hot"><td>${esc(r.src)}</td><td>${esc(r.dst)}</td><td>${esc(r.prot)}</td><td>${esc(r.dport)}</td><td>${esc(r.flags)}</td></tr>`).join("")}
      </tbody></table></div>` : ""}
      ${redir.length ? `<h3 style="font-size:13.5px;margin:12px 0 8px;color:var(--warn-txt)">▲ R 标志：Captive Portal 门户重定向会话</h3>
        <div class="tbl-wrap"><table><thead><tr><th>源 IP</th><th>目的 IP</th><th>协议</th><th>目的端口</th><th>Flags</th></tr></thead><tbody>
        ${redir.map(r => `<tr class="hot"><td>${esc(r.src)}</td><td>${esc(r.dst)}</td><td>${esc(r.prot)}</td><td>${esc(r.dport)}</td><td>${esc(r.flags)}</td></tr>`).join("")}
      </tbody></table></div>` : ""}
      ${nosyn.length ? `<h3 style="font-size:13.5px;margin:12px 0 8px;color:var(--warn-txt)">▲ Y 标志：TCP No-SYN 会话</h3>
        <div class="tbl-wrap"><table><thead><tr><th>源 IP</th><th>目的 IP</th><th>协议</th><th>目的端口</th><th>Flags</th></tr></thead><tbody>
        ${nosyn.map(r => `<tr class="hot"><td>${esc(r.src)}</td><td>${esc(r.dst)}</td><td>${esc(r.prot)}</td><td>${esc(r.dport)}</td><td>${esc(r.flags)}</td></tr>`).join("")}
      </tbody></table></div>` : ""}
      ${rr.available ? `<div style="margin-top:12px" class="mut">角色 <b>${esc(rr.role)}</b> 策略核查：${hasBw ? '<span style="color:var(--warn-txt);font-weight:600">检测到带宽限速合约</span>' : "未见带宽限速合约（Up/Down BW: No Limit）"}（共 ${esc(rr.n_rules)} 条规则）</div>` : ""}`;
  }
  // infra: AP 隧道 / Cluster 锚点与心跳 / VAP 协议对账 / 本地 ARM 历史 / MM 手工指引
  const gs = meta.ap_gre_system || {};
  const gre = gs.gre || {}, syss = gs.system || {};
  const clu = meta.cluster_health || {};
  const armH = meta.ap_arm_history || {};
  const armRf = meta.ap_arm_rf_summary || {};
  const capAud = a.capability_audit || {};
  const cluAud = a.cluster_anchor_audit || {};
  const mmg = (a.diagnosis || {}).mm_manual_guide || [];
  const greDrops = Object.entries(gre.nonzero_drops || {});
  const vmacU = ((a.target_victim || {}).mac || "").toUpperCase();
  const greVictim = (gre.rows || []).find(r => (r.MAC || "").toUpperCase() === vmacU);
  const sysExtra = (syss.mem_used_pct != null || syss.load_1m != null)
    ? `（内存 ${syss.mem_used_pct != null ? syss.mem_used_pct + "%" : "?"} · Load ${syss.load_1m != null ? syss.load_1m : "?"}）` : "";
  const hbPeers = cluAud.heartbeat_peers || [];
  const ctlEntries = Object.entries(capAud.ctl_chain_snrs || {});
  return `<div class="kv" style="margin-bottom:14px">
      <dt>Cluster 锚点与热备</dt><dd>${cluAud.bucket != null ? `Bucket <b>${esc(cluAud.bucket)}</b> · Active UAC=<b>${esc(cluAud.uac_host)}</b> · Standby S-UAC=<b>${esc(cluAud.standby_uac || "无")}</b>${cluAud.s_uac_checked ? `（S-UAC 热备同步=${cluAud.s_uac_synced ? '<span style="color:var(--ok-txt)">已就绪 ' + esc(cluAud.s_uac_user_ptk || "") + "</span>" : '<span style="color:var(--warn-txt)">未同步</span>'}）` : ""} · Active AAC=<b>${esc(cluAud.aac_host)}</b>` : (clu.available ? "单节点或未指定终端" : "未采集")}</dd>
      <dt>Cluster 数据面心跳</dt><dd>${hbPeers.length ? hbPeers.map(p => `对端 ${esc(p.peer_ip)}: 收发 ${esc(p.req_sent)}/${esc(p.rsp_rcvd)} · 当前丢失=${p.current_misses > 0 ? '<b style="color:var(--bad-txt)">' + esc(p.current_misses) + "</b>" : "0"} · 历史断连(HMPD)=${esc(p.peer_dead_count)}`).join("；") : "无跨节点心跳表或单机"}</dd>
      <dt>终端 vs VAP 协议对账</dt><dd>${capAud.available ? `运行 <b>${esc(capAud.operational_phy || "—")}</b> / 网卡上限 <b>${esc(capAud.max_capable_phy || "—")}</b> · 终端标志=[${esc((capAud.client_capabilities || []).join(", ") || "—")}] · VAP特性=[${esc((capAud.vap_features || []).join(", ") || "标准")}]${capAud.ampdu_aggr_pct != null ? ` · A-MPDU聚合=${esc(capAud.ampdu_aggr_pct)}%` : ""}${ctlEntries.length ? ` · 天线链SNR=${esc(ctlEntries.map(([k, v]) => k + ":" + v + "dB").join("/"))}` : ""}` : "未采集"}</dd>
      <dt>AP GRE 隧道</dt><dd>${gre.available ? (greDrops.length ? '<span style="color:var(--warn-txt)">非零计数: ' + esc(greDrops.map(([k, v]) => k + "=" + v).join(", ")) + "</span>" : '<span style="color:var(--ok-txt)">正常（无丢包/分片）</span>') + (greVictim ? ` · 本终端 Tun In=${esc(greVictim["Tun Input"])} / Out=${esc(greVictim["Tun Output"])} / Frags=${esc(greVictim["In IP Frags"])}/${esc(greVictim["Out IP Frags"])}` : "") : "未采集"}</dd>
      <dt>AP 有线口/系统</dt><dd>${syss.available ? (syss.low_eth_speed ? '<span style="color:var(--bad-txt)">◆ 检测到 10/100Mbps 降速或半双工！</span>' : '<span style="color:var(--ok-txt)">正常' + esc(sysExtra) + '</span>') : "未采集"}</dd>
      <dt>Cluster VLAN 探针</dt><dd>${clu.available ? ((clu.failed_vlans || []).length ? '<span style="color:var(--bad-txt)">◆ 失败 VLAN 探针 ' + clu.failed_vlans.length + ' 条</span>' : ((clu.l3_only_nodes || []).length ? '<span style="color:var(--warn-txt)">存在 L3-connected 节点</span>' : '<span style="color:var(--ok-txt)">L2-connected / VLAN 探针正常</span>')) : "未采集"}</dd>
      <dt>AP 本地 ARM 调频/频谱</dt><dd>${armH.available ? `ARM历史 ${esc(armH.total)} 条（信道/干扰事件 ${esc((armH.channel_events || []).length)} 条）` : "ARM历史无记录"}${armRf.available ? ` · 已采集 ${esc((armRf.channel_summary || []).length)} 个信道 ARM 干扰指数(rf-summary)` : ""}</dd>
    </div>
    ${(armH.rows || []).length ? `<h3 style="font-size:13.5px;margin:10px 0 8px">show ap arm history 本地射频调整历史</h3><div class="tbl-wrap" style="margin-bottom:12px"><table><thead><tr><th>记录详情</th></tr></thead><tbody>${armH.rows.slice(0, 12).map(x => `<tr><td>${esc(JSON.stringify(x)).slice(0, 260)}</td></tr>`).join("")}</tbody></table></div>` : ""}
    <div class="note">本 App 坚持 <b>100% 只读 show-only</b>，绝不自动下发配置或 write memory。仅当纯只读证据不足时，以下清单供网络管理员人工评估后在 MM 按需执行并在排障后立即回滚。</div>
    ${mmg.length ? `<div style="margin-top:12px" class="tbl-wrap"><table><thead><tr><th>调试项</th><th>作用层级</th><th>现网风险</th><th>人工开启参考</th><th>回滚方法</th></tr></thead><tbody>
      ${mmg.map(g => `<tr><td>${esc(g.item)}</td><td>${esc(g.scope)}</td><td>${esc(g.risk)}</td><td>${esc(g.enable_hint)}</td><td>${esc(g.rollback_hint)}</td></tr>`).join("")}
    </tbody></table></div>` : '<div class="mut" style="margin-top:12px">当前证据已足够，无需在 MM 侧额外开启调试配置。</div>'}`;
}

function bindDoneTabs(d) {
  const switchTab = tab => {
    curTab = tab;
    document.querySelectorAll(".tab-btn").forEach(x => x.classList.toggle("active", x.dataset.tab === curTab));
    const tb = $("#tab-body");
    if (tb) tb.innerHTML = renderTabBody(d.analysis, curTab);
  };
  document.querySelectorAll(".tab-btn").forEach(b => b.addEventListener("click", () => switchTab(b.dataset.tab)));
  document.querySelectorAll(".layer-card.clickable").forEach(c => c.addEventListener("click", () => {
    const t = c.dataset.jumpTab;
    if (t) {
      switchTab(t);
      const tb = $("#tab-body");
      if (tb) tb.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }
  }));
}

function reanalyze(id) {
  api(`/api/tasks/${id}/reanalyze`, { method: "POST", body: "{}" })
    .then(() => { toast("已开始重新分析"); loadTask(id); })
    .catch(e => toast(e.message, true));
}
document.addEventListener("click", e => {
  if (e.target.id === "btn-preview") {
    const box = $("#preview-box");
    if (box.innerHTML) { box.innerHTML = ""; e.target.textContent = "HTML 报告预览"; }
    else { box.innerHTML = `<iframe class="report" style="margin-top:14px" src="/api/tasks/${curTask}/preview?token=${TOKEN}"></iframe>`;
      e.target.textContent = "收起预览"; }
  }
});

/* ---------- 历史 ---------- */
async function renderHistory() {
  let d; try { d = await api("/api/tasks"); } catch (e) { return toast(e.message, true); }
  const ts = d.tasks || [];
  if (!ts.length) {
    main.innerHTML = `<div class="wrap"><h1>任务历史</h1>
      <div class="empty"><svg viewBox="0 0 24 24" width="54" height="54" fill="none" stroke="currentColor" stroke-width="1.4"><path d="M3 6h18M3 12h18M3 18h12"/></svg>
      <div>还没有任务。点击左侧「新建无线取证」或「离线 JSON 复盘」开始。</div></div></div>`;
    return;
  }
  main.innerHTML = `<div class="wrap"><h1>任务历史</h1>
    <div class="sub">共 ${ts.length} 个任务 · 源数据与报告留存于本机 ${esc(d.data_dir || "AirtimeAnalyzer")}</div>
    <div class="tbl-wrap"><table><thead><tr>
      <th>时间</th><th>终端 MAC</th><th>AP</th><th>状态</th><th>主定界</th><th></th>
    </tr></thead><tbody>
    ${ts.map(t => `<tr class="click" onclick="go('task','${t.id}')">
      <td>${esc(t.created)}</td><td>${esc(t.mac || "全AP体检")}</td>
      <td>${esc(t.ap_name || "—")}</td><td>${badge(t.phase)}</td>
      <td>${esc(t.headline ? t.headline.slice(0, 36) : (t.verdict || "—"))}</td>
      <td><button class="btn danger sm" onclick="event.stopPropagation();delTask('${t.id}')">删除</button></td>
    </tr>`).join("")}</tbody></table></div></div>`;
}
async function delTask(id) {
  if (!confirm("删除该任务及其源数据 / 报告？此操作不可恢复。")) return;
  try { await api("/api/tasks/" + id, { method: "DELETE" }); toast("已删除"); renderHistory(); }
  catch (e) { toast(e.message, true); }
}

try {
  go("new");
} catch (e) {
  if (window.__SHOW_ERR) window.__SHOW_ERR("首屏渲染异常", (e && e.stack) || String(e));
}
