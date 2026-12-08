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
  ISSUE: "◆ 强证据", WARN: "▲ 疑似异常", OK: "● 已排除", UNKNOWN: "○ 证据缺失",
};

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
  else if (view === "history") renderHistory();
  else if (view === "task") loadTask(taskId);
}
document.querySelectorAll(".nav-btn").forEach(b =>
  b.addEventListener("click", () => go(b.dataset.view)));

/* ---------- 新建任务（单一入口 · 一键 6 维因果取证 + 离线 JSON 回放） ---------- */
function renderNew() {
  main.innerHTML = `<div class="wrap">
    <h1>Aruba 全栈 6 维无线因果取证</h1>
    <div class="sub">对齐 Aruba ACMX 专家体系：自动发现 Cluster 全节点，分离 UAC(用户面) 与 AAC(射频面)，识别 Tunnel/Bridge 转发模式、上下行双向 MCS/双 SNR、省电 DTIM 消歧、频谱四象限与双向零回包黑洞（全程只读 show）。</div>
    <div class="card">
      <h2><span class="n">1</span>排查目标与 AC 凭证</h2>
      <div class="row">
        <div class="field">
          <label>故障终端 MAC（推荐填写）</label>
          <input type="text" id="f-mac" placeholder="aa:bb:cc:dd:ee:ff" autocomplete="off" spellcheck="false">
          <div class="hint">支持 : - . 或 12 位十六进制。自动解码 4-Way/802.1X/Portal/DHCP 异常；离线时自动跨集群取证并补采 24h 内历史 AP 空口基线。</div>
        </div>
        <div class="field">
          <label>指定 AP 名称（选填）</label>
          <input type="text" id="f-ap" placeholder="仅做 AP 频谱体检或离线指定时填" autocomplete="off" spellcheck="false">
          <div class="hint">可留空（由 MAC 自动定位）。若未填 MAC 则直接对该 AP 执行全量空口、底噪与重叠邻居体检。</div>
        </div>
      </div>
      <div class="field">
        <label>AC IP 地址（支持填单台 MD 自动发现全 Cluster 成员）</label>
        <textarea id="f-hosts" placeholder="10.0.0.1（多套独立 AC 可逗号/换行分隔）" spellcheck="false"></textarea>
        <div class="hint">自动识别集群内真实主用 UAC（用户/会话锚点）与 Active AAC（AP 射频锚点）进行双平面并发取证。</div>
      </div>
      <div class="row">
        <div class="field"><label>只读账号</label>
          <input type="text" id="f-user" placeholder="readonly" autocomplete="off"></div>
        <div class="field"><label>密码</label>
          <div class="pw-wrap"><input type="password" id="f-pass" autocomplete="new-password">
          <button class="pw-toggle" id="pw-toggle" type="button">显示</button></div></div>
      </div>
      <div class="scope-pills">
        <span class="scope-pill"><b>维1</b> 4-Way/802.1X/Portal 解码 · Bridge/Tunnel 感知</span>
        <span class="scope-pill"><b>维2</b> 双向 Tx/Rx MCS · 双 SNR 对称 · DTIM 省电消歧</span>
        <span class="scope-pill"><b>维3</b> 100ms 微突发 · 底噪/PHY错帧 · 80MHz 主副碰撞</span>
        <span class="scope-pill"><b>维4</b> AP GRE 窗口增量/分片 · 有线口协商</span>
        <span class="scope-pill"><b>维5</b> 剥离广播噪音 D · Cluster VLAN · Role 限速</span>
        <span class="scope-pill"><b>维6</b> 双向五元组零回包黑洞 (DNS/网关) 定界</span>
      </div>
      <div class="note">密码仅驻留本次任务内存，任务结束立即清空，<b>绝不写入磁盘</b>。代码级强制只读 show 白名单，零配置下发、不执行 write memory。</div>
    </div>
    <div class="card">
      <h2><span class="n">2</span>采样参数与专家选项</h2>
      <div class="row">
        <div class="field"><label>采样轮数</label>
          <input type="number" id="f-rounds" value="12" min="2" max="30">
          <div class="hint">2–30 轮，默认 12 轮。</div></div>
        <div class="field"><label>采样间隔（秒）</label>
          <input type="number" id="f-interval" value="6" min="4" max="60" step="1">
          <div class="hint">4–60 秒，默认 6 秒（同步后台并发双路 Ping 测 RTT/抖动/突发连丢）。</div></div>
      </div>
      <label class="chk"><input type="checkbox" id="f-autocluster" checked>
        Cluster 全节点自动发现（通过 show lc-cluster group-membership 自动补齐同集群其余 MD，防止单 IP 漏查其它 UAC/AAC）</label>
      <label class="chk" style="margin-top:6px"><input type="checkbox" id="f-autofocus" checked>
        高密 AP 自动保护（当目标 AP 关联终端 &gt; 25 台时，强制保留受害者并聚焦 Top 15 活跃终端，同时由硬件级 radio-stats 保底总空口）</label>
      <label class="chk" style="margin-top:6px"><input type="checkbox" id="f-verify-tls">
        严格校验 AC HTTPS 证书（仅当 AC 已部署受信任 CA 证书时开启；默认关闭以兼容内网自签名证书）</label>
      <div class="hint" id="est" style="margin-top:8px"></div>
    </div>
    <div class="actions">
      <button class="btn" id="btn-start">开始一键 6 维因果取证</button>
      <span class="mut" id="locate-status"></span>
    </div>
    <div class="card" style="margin-top:22px">
      <h2><span class="n">3</span>离线源数据 JSON 导入复盘（无需连接 AC）</h2>
      <div class="import-bar">
        <div class="mut" style="font-size:12.5px">支持导入现场 CLI 或异地采集的 <span class="mono">collect_*.json</span>、<span class="mono">offline_evidence.json</span> 或 <span class="mono">analysis.json</span>，使用 v4.0.0 因果引擎深度复盘并导出报告。</div>
        <div>
          <input type="file" id="f-import" accept=".json,application/json" style="display:none">
          <button class="btn ghost sm" id="btn-import" type="button">选择 JSON 文件导入分析…</button>
        </div>
      </div>
    </div>
  </div>`;
  const est = () => {
    const r = +$("#f-rounds").value || 0, i = +$("#f-interval").value || 0;
    $("#est").textContent = `预计实时采样窗口约 ${Math.round(r * i)} 秒（${r} 轮 × ${i}s），采集中可随时点击「★ 标记此刻卡顿」做打点闭环定界或提前中止。`;
  };
  $("#f-rounds").addEventListener("input", est); $("#f-interval").addEventListener("input", est); est();
  $("#pw-toggle").addEventListener("click", () => {
    const p = $("#f-pass"); const show = p.type === "password";
    p.type = show ? "text" : "password"; $("#pw-toggle").textContent = show ? "隐藏" : "显示";
  });
  $("#btn-start").addEventListener("click", doStart);
  $("#btn-import").addEventListener("click", () => $("#f-import").click());
  $("#f-import").addEventListener("change", doImportFile);
}

async function doImportFile(ev) {
  const file = ev.target.files && ev.target.files[0];
  if (!file) return;
  const btn = $("#btn-import"); btn.disabled = true; btn.textContent = "正在导入分析…";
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
    btn.disabled = false; btn.textContent = "选择 JSON 文件导入分析…";
    ev.target.value = "";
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
  if (!hosts.trim() || !user.trim() || !password)
    return toast("请填写 AC IP、只读账号与密码", true);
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

function viewLocating(d) {
  return `<div class="card"><h2><span class="spin"></span>${esc(d.meta.step_text || "正在跨集群定位 UAC / AAC 双平面表项")}</h2>
    <div class="mut" style="margin-bottom:12px">自动发现同集群控制器并区分主用 UAC 与 Active AAC，定位完成后直接进入全量采集。</div>
    ${logHtml(d.log_tail)}</div>`;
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
  const p = d.progress, tot = p.rounds_total || d.meta.rounds || 12, done = p.rounds_done || 0;
  const pct = tot ? Math.min(100, Math.round(done / tot * 100)) : 0;
  const evs = d.events || [];
  return `<div class="card"><h2><span class="spin"></span>${esc(d.meta.step_text || "6 维双平面采集中（只读 show）")}</h2>
    <div class="prog"><i style="width:${pct}%"></i></div>
    <div class="prog-txt"><span>第 ${done} / ${tot} 轮</span><span>已用时 ${p.elapsed || 0}s</span></div>
    <div class="actions" style="margin-top:14px">
      <button class="btn lag" id="btn-lag">★ 标记此刻游戏卡顿</button>
      <button class="btn danger sm" id="btn-cancel">中止采集（用已采轮次出报告）</button>
    </div>
    ${evs.length ? `<div class="ev-chips">${evs.map(e => `<span class="ev-chip">★ ${esc(e.iso)} ${esc(e.label)}</span>`).join("")}</div>` : '<div class="hint" style="margin-top:8px">玩家感到卡顿/跳 Ping 瞬间点击红色按钮，因果引擎会自动校验该时刻是否命中 100ms 微突发、队列丢包或重传尖峰（若均平稳则实证排除空口）。</div>'}
    <div style="margin-top:14px">${logHtml(d.log_tail)}</div></div>`;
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
  return `<div class="card"><h2><span class="spin"></span>${esc(d.meta.step_text || "6 维因果定界分析与处方生成")}</h2>
    <div class="mut" style="margin-bottom:12px">正在执行双向 MCS/双 SNR 链路预算建模、频谱四象限细分、认证流水语义解码与双向五元组会话回包核验…</div>
    ${logHtml(d.log_tail)}</div>`;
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

/* ---------- 结果页（因果链 + 专家处方 + 6 维矩阵 + 时间轴 + 6 Tab 下钻） ---------- */
function viewDone(d) {
  const a = d.analysis, m = d.meta;
  if (!a) return `<div class="card"><h2>分析文件缺失</h2><button class="btn sm" onclick="reanalyze('${m.id}')">重新分析</button></div>`;
  const diag = a.diagnosis || {}, layers = diag.layers || {};
  const recs = diag.recommendations || [];
  const tv = a.target_victim || {};
  const le = a.lag_event_correlations || [];
  const barCls = diag.primary_layer === "CLEAN" ? "" :
    (["ACCESS", "UPSTREAM", "POLICY_UPSTREAM", "AP_TUNNEL"].includes(diag.primary_layer) ? " bad" : " warn");

  const layerCards = Object.values(layers).map(lv => `
    <div class="layer-card st-${esc(lv.status)}">
      <div class="layer-head"><span>${esc(lv.name)}</span>
        <span class="st-pill">${esc(STATUS_SYM[lv.status] || lv.badge || lv.status)}</span></div>
      <ul>${(lv.findings || []).map(f => `<li>${esc(f)}</li>`).join("") || "<li>暂无直接异常</li>"}</ul>
      ${lv.missing && lv.missing.length ? `<div class="miss">缺失：${esc(lv.missing.join("；"))}</div>` : ""}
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
  const capAud = a.capability_audit || {};
  const cluAud = a.cluster_anchor_audit || {};
  const uacDiff = env.uac_host && env.aac_host && env.uac_host !== env.aac_host;
  const ctxPills = `<div class="scope-pills" style="margin-top:10px">
      ${env.ac_model || env.aos_version ? `<span class="scope-pill">AC：<b>${esc(env.ac_model || "Aruba")} / AOS ${esc(env.aos_version || "—")}</b></span>` : ""}
      ${cluAud.bucket != null ? `<span class="scope-pill">Cluster锚点：<b>Bucket ${esc(cluAud.bucket)} · UAC ${esc(cluAud.uac_host)} · S-UAC ${esc(cluAud.standby_uac || "—")} · AAC ${esc(cluAud.aac_host)}</b></span>` : (uacDiff ? `<span class="scope-pill">双平面：<b>UAC ${esc(env.uac_host)} · AAC ${esc(env.aac_host)}</b></span>` : "")}
      ${capAud.operational_phy ? `<span class="scope-pill">协商PHY：<b>${esc(capAud.operational_phy)}${capAud.max_capable_phy ? ` (网卡上限 ${esc(capAud.max_capable_phy)})` : ""}</b></span>` : ""}
      ${ctx.forwarding_mode ? `<span class="scope-pill">转发模式：<b>${esc(ctx.forwarding_mode)}</b></span>` : ""}
      ${env.command_success_rate_pct != null ? `<span class="scope-pill">命令成功率：<b>${esc(env.command_success_rate_pct)}%</b></span>` : ""}
      ${ctx.essid ? `<span class="scope-pill">SSID：<b>${esc(ctx.essid)}</b></span>` : ""}
      ${ctx.essid || ctx.auth_type ? `<span class="scope-pill">认证：<b>${esc(ctx.auth_type || "Open/未指定")}</b></span>` : ""}
      ${ctx.role ? `<span class="scope-pill">Role：<b>${esc(ctx.role)}</b></span>` : ""}
      ${ctx.vlan ? `<span class="scope-pill">VLAN：<b>${esc(ctx.vlan)}</b></span>` : ""}
      ${ctx.band ? `<span class="scope-pill">频段：<b>${esc(ctx.band)}</b></span>` : ""}
      ${ctx.ip ? `<span class="scope-pill">IP：<b>${esc(ctx.ip)}</b></span>` : ""}
    </div>`;

  let pingCard = "";
  if (pp.available) {
    const acs = pp.ac || {}, cs = pp.client || {};
    if (pp.icmp_blocked) {
      pingCard = `<div class="card"><h2>双路延迟实测（ICMP Ping）</h2><div class="mut">有线至 AC(${esc(pp.ac_host)}) 均值 <b>${esc(acs.avg_ms)}ms</b> / P95 ${esc(acs.p95_ms)}ms / 丢包 ${esc(acs.loss_pct)}% · 终端 ${esc(pp.victim_ip)} <b>ICMP 无响应（终端禁 Ping 或运维网段至用户 VLAN 隔离/NAT）</b></div></div>`;
    } else if (cs.sent) {
      pingCard = `<div class="card"><h2>双路并发延迟实测（有线至 AC 基线 vs 终端无线端到端）</h2><div class="scope-pills">
        <span class="scope-pill">AC 基线(${esc(pp.ac_host)})：<b>${esc(acs.avg_ms)}ms</b> (P95 ${esc(acs.p95_ms)}ms · 丢包 ${esc(acs.loss_pct)}%)</span>
        <span class="scope-pill">终端(${esc(pp.victim_ip)})：最低 <b>${esc(cs.min_ms)}ms</b> · 均值 <b>${esc(cs.avg_ms)}ms</b> · P95 <b>${esc(cs.p95_ms)}ms</b> · 抖动 <b>${esc(cs.jitter_ms)}ms</b> · 丢包 <b>${esc(cs.loss_pct)}%</b></span>
        <span class="scope-pill">无线附加 P95：<b>${esc(pp.wifi_delta_p95_ms)}ms</b></span>
      </div></div>`;
    }
  }
  const auditCard = csum.length ? `<div class="card"><h2>本次采集命令与 AC 来源清单 <span class="mut" style="font-size:12px;font-weight:400">（共 ${csum.length} 类只读命令 · 涉及 AC：${esc([...new Set(csum.map(x => x.host).filter(Boolean))].join(", "))}）</span></h2>
      <div class="tbl-wrap"><table><thead><tr><th>阶段</th><th>目标 AC</th><th>只读命令 (show)</th><th>状态</th><th>次数</th><th>平均耗时</th><th>数据清洗与说明</th></tr></thead><tbody>
      ${csum.map(c => { const st = c.status || "ok"; const stTxt = { ok: "成功", empty: "0字节降级", skipped: "已清洗跳过", error: "失败", blocked: "安全拦截" }[st] || st; return `<tr><td>${esc(c.stage)}</td><td>${esc(c.host)}</td><td>${esc(c.cmd)}</td><td>${esc(stTxt)}</td><td>×${esc(c.count || 1)}</td><td>${esc(c.avg_ms || 0)}ms</td><td>${esc(c.note || "—")}</td></tr>`; }).join("")}
      </tbody></table></div></div>` : "";

  return `<div class="verdict v-${esc(diag.primary_layer || "none")}">
      <div class="health-bar${barCls}"></div>
      <div class="vt">${esc(diag.headline || "已完成")}
        <span class="pill-info">${esc(LAYER_TXT[diag.primary_layer] || diag.primary_layer)} · 置信度 ${esc(diag.confidence)}</span></div>
      ${diag.causal_chain ? `<div class="causal-bar"><b>因果链推导：</b>${esc(diag.causal_chain)}</div>` : ""}
      ${tv.note ? `<div class="vd" style="margin-top:6px">${esc(tv.note)}</div>` : ""}
      ${ctxPills}
    </div>
    ${playbookCard}
    ${pingCard}
    <div class="layers-grid">${layerCards}</div>
    ${tv.series && tv.series.length ? `<div class="card">
      <h2>空口微突发与卡顿打点闭环时间轴 <span class="mut" style="font-size:12px;font-weight:400">（青蓝面积=1s Busy · Aruba 橙虚线=100ms 微突发峰值 · 红线=打点）</span></h2>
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
    return `${dp.available ? `<div class="scope-pills" style="margin-bottom:12px">
        <span class="scope-pill">终端 IP：<b>${esc(dp.ip || "—")}</b></span>
        <span class="scope-pill">活跃会话：<b>${esc(dp.total_sessions)}</b></span>
        <span class="scope-pill">真实业务 D 拦截：<b style="color:${bizCnt ? "var(--bad-txt)" : "var(--ok-txt)"}">${esc(bizCnt)}</b></span>
        <span class="scope-pill">已清洗噪音/入向 D：<b>${esc((dp.noise_deny_count || 0) + (dp.inbound_deny_count || 0))}</b></span>
        <span class="scope-pill">双向零回包黑洞：<b style="color:${(dp.unanswered_count || 0) ? "var(--bad-txt)" : "var(--ok-txt)"}">${esc(dp.unanswered_count || 0)}</b>${dp.dns_unanswered_count ? ` (DNS=${esc(dp.dns_unanswered_count)})` : ""}</span>
        <span class="scope-pill">Y (No-SYN)：<b style="color:${dp.nosyn_count ? "var(--warn-txt)" : "var(--ok-txt)"}">${esc(dp.nosyn_count)}</b></span>
      </div>` : '<div class="mut">未采集到 datapath session（Bridge 本地桥接转发模式、终端离线、无有效 IPv4 或纯 AP 体检）。</div>'}
      ${unans.length ? `<h3 style="font-size:13.5px;margin:12px 0 8px;color:var(--bad-txt)">◆ 双向五元组零回包黑洞（终端已发 Fwd≥2 包，对端 Rev=0 包，明确排除无线空口）</h3>
        <div class="tbl-wrap"><table><thead><tr><th>源 IP</th><th>目的 IP</th><th>协议</th><th>目的端口</th><th>正向/反向包数</th><th>Flags</th></tr></thead><tbody>
        ${unans.map(r => `<tr class="hot"><td>${esc(r.src)}</td><td>${esc(r.dst)}</td><td>${esc(r.prot)}</td><td>${esc(r.dport)}</td><td>Fwd=${esc(r.pkts)} / Rev=${esc(r.rev_pkts || 0)}</td><td>${esc(r.flags)}</td></tr>`).join("")}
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
  document.querySelectorAll(".tab-btn").forEach(b => b.addEventListener("click", () => {
    curTab = b.dataset.tab;
    document.querySelectorAll(".tab-btn").forEach(x => x.classList.toggle("active", x.dataset.tab === curTab));
    $("#tab-body").innerHTML = renderTabBody(d.analysis, curTab);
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
      <div>还没有任务。点击左侧「新建取证 / 导入」开始。</div></div></div>`;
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
