"use strict";
window.__APP_LOADED = true;
const TOKEN = new URLSearchParams(location.search).get("token") || "";
const $ = (s, r = document) => r.querySelector(s);
const main = $("#main");
let pollTimer = null, curTask = null, curView = "new", curTab = "airtime";

const PHASE_TXT = {
  locating: "定位路由中", located: "待采集", collecting: "6 维全量采集中", analyzing: "6 维定界中",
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
  clearTimeout(t._h); t._h = setTimeout(() => t.className = "", 3200);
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

/* ---------- 新建任务（单一入口 · 一键 6 维全量收集） ---------- */
function renderNew() {
  main.innerHTML = `<div class="wrap">
    <h1>一键全栈 6 维无线取证</h1>
    <div class="sub">无需切换模式，无需中间确认。点击一次自动覆盖 L1 射频/MCS、100ms 微突发、L2/L3 认证与踢出、AP 隧道、Cluster VLAN 到 L7 会话 D/Y 上游定界（全程只读 show）。</div>
    <div class="card">
      <h2><span class="n">1</span>排查目标与 AC 凭证</h2>
      <div class="row">
        <div class="field">
          <label>故障终端 MAC（推荐填写）</label>
          <input type="text" id="f-mac" placeholder="aa:bb:cc:dd:ee:ff" autocomplete="off" spellcheck="false">
          <div class="hint">支持 : - . 或 12 位连续十六进制。自动识别 L2 已关联但无 L3 IP 的 DHCP 实锤；离线时自动跨 AC 查历史并对 24h 内关联 AP 补采空口基线。</div>
        </div>
        <div class="field">
          <label>指定 AP 名称（选填）</label>
          <input type="text" id="f-ap" placeholder="仅做 AP 体检或离线兜底时填" autocomplete="off" spellcheck="false">
          <div class="hint">可留空（由 MAC 自动定位）。若未填 MAC 则直接对该 AP 执行全量体检。</div>
        </div>
      </div>
      <div class="field">
        <label>AC IP 地址（单 AC 或 cluster 多成员）</label>
        <textarea id="f-hosts" placeholder="10.0.0.1, 10.0.0.2, 10.0.0.3" spellcheck="false"></textarea>
        <div class="hint">逗号 / 空格 / 换行分隔。自动逐台检索 UAC，并路由到 AP 实际归属的 AAC 执行采集。</div>
      </div>
      <div class="row">
        <div class="field"><label>只读账号</label>
          <input type="text" id="f-user" placeholder="readonly" autocomplete="off"></div>
        <div class="field"><label>密码</label>
          <div class="pw-wrap"><input type="password" id="f-pass" autocomplete="new-password">
          <button class="pw-toggle" id="pw-toggle" type="button">显示</button></div></div>
      </div>
      <div class="scope-pills">
        <span class="scope-pill"><b>维1</b> L2/L3 分离 · AAA · Kickout · Deauth</span>
        <span class="scope-pill"><b>维2</b> 双路 Ping 延迟/抖动/丢包 · MCS · 重传</span>
        <span class="scope-pill"><b>维3</b> 100ms 微突发 · DFS 雷达 · 2.4G/5G 邻居</span>
        <span class="scope-pill"><b>维4</b> AP GRE 窗口增量 · 有线口协商</span>
        <span class="scope-pill"><b>维5</b> Cluster VLAN 探针 · Role 限速 · ACL D</span>
        <span class="scope-pill"><b>维6</b> Datapath Session Y · 有线基线定界</span>
      </div>
      <div class="note">密码仅驻留本次任务内存，任务结束立即清空，<b>绝不写入磁盘</b>。代码级强制只读 show 白名单，零配置下发、不执行 write memory。</div>
    </div>
    <div class="card">
      <h2><span class="n">2</span>采样参数与安全选项</h2>
      <div class="row">
        <div class="field"><label>采样轮数</label>
          <input type="number" id="f-rounds" value="12" min="2" max="30">
          <div class="hint">2–30 轮，默认 12 轮。</div></div>
        <div class="field"><label>采样间隔（秒）</label>
          <input type="number" id="f-interval" value="6" min="4" max="60" step="1">
          <div class="hint">4–60 秒，默认 6 秒（同步后台双路 Ping 测 RTT/抖动/丢包）。</div></div>
      </div>
      <label class="chk"><input type="checkbox" id="f-autofocus" checked>
        高密 AP 自动保护（当目标 AP 关联终端 &gt; 25 台时，强制保留受害者并聚焦 Top 15 活跃终端，避免压垮 AC）</label>
      <label class="chk" style="margin-top:6px"><input type="checkbox" id="f-verify-tls">
        严格校验 AC HTTPS 证书（仅当 AC 已部署受信任 CA 证书时开启；默认关闭以兼容内网自签名证书）</label>
      <div class="hint" id="est" style="margin-top:8px"></div>
    </div>
    <div class="actions">
      <button class="btn" id="btn-start">开始一键 6 维取证</button>
      <span class="mut" id="locate-status"></span>
    </div>
  </div>`;
  const est = () => {
    const r = +$("#f-rounds").value || 0, i = +$("#f-interval").value || 0;
    $("#est").textContent = `预计实时采样窗口约 ${Math.round(r * i)} 秒（${r} 轮 × ${i}s），采集中可随时点击「★ 标记此刻卡顿」或提前中止。`;
  };
  $("#f-rounds").addEventListener("input", est); $("#f-interval").addEventListener("input", est); est();
  $("#pw-toggle").addEventListener("click", () => {
    const p = $("#f-pass"); const show = p.type === "password";
    p.type = show ? "text" : "password"; $("#pw-toggle").textContent = show ? "隐藏" : "显示";
  });
  $("#btn-start").addEventListener("click", doStart);
}

async function doStart() {
  const mac = $("#f-mac").value, ap_name = $("#f-ap").value;
  const hosts = $("#f-hosts").value, user = $("#f-user").value, password = $("#f-pass").value;
  const rounds = +$("#f-rounds").value, interval = +$("#f-interval").value;
  const auto_focus = $("#f-autofocus").checked;
  const verify_tls = $("#f-verify-tls").checked;
  if (!mac.trim() && !ap_name.trim())
    return toast("请至少填写「故障终端 MAC」或「指定 AP 名称」之一", true);
  if (!hosts.trim() || !user.trim() || !password)
    return toast("请填写 AC IP、只读账号与密码", true);
  const btn = $("#btn-start"); btn.disabled = true;
  $("#locate-status").innerHTML = '<span class="spin"></span>正在启动 6 维全栈取证流水线…';
  try {
    const d = await api("/api/start", {
      method: "POST",
      body: JSON.stringify({ mac, ap_name, hosts, user, password, rounds, interval, auto_focus, verify_tls })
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
    <div class="sub">${esc(m.created)} · AC ${esc((m.hosts || []).join(", "))} · 账号 ${esc(m.user)}
      ${m.ap_name ? " · AP " + esc(m.ap_name) : ""}</div>
    ${body}
    <div class="actions" style="margin-top:18px">
      <button class="btn ghost sm" onclick="go('history')">← 任务历史</button>
      ${["done", "failed", "interrupted", "not_found"].includes(ph) ?
        `<button class="btn ghost sm" onclick="go('new')">新建任务</button>` : ""}
    </div>
  </div>`;
  if (ph === "collecting") bindCollecting(d);
  if (ph === "done") bindDoneTabs(d);
}

function logHtml(lines) {
  const h = (lines || []).map(l => {
    let c = ""; if (/WARN|失败|错误/.test(l)) c = "warn";
    if (/FAIL|异常|ERR/.test(l)) c = "err"; if (/完成|done|定位成功|FOUND|L2_ONLY|★/.test(l)) c = "ok";
    return `<span class="${c}">${esc(l)}</span>`;
  }).join("\n");
  return `<div class="log" id="logbox">${h || "（暂无日志）"}</div>`;
}

function viewLocating(d) {
  return `<div class="card"><h2><span class="spin"></span>${esc(d.meta.step_text || "正在跨 AC 定位 L2/L3 表项")}</h2>
    <div class="mut" style="margin-bottom:12px">定位完成后将直接进入 6 维全量采集，无需人工二次确认。</div>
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
  return `<div class="tbl-wrap"><table><thead><tr><th>AC</th><th>端口</th><th>结果</th></tr></thead><tbody>
    ${q.map(x => `<tr><td>${esc(x.host)}</td><td>${esc(x.port)}</td>
      <td>${x.error ? '<span style="color:var(--bad-txt)">' + esc(x.error) + "</span>" :
        (x.found === true ? '<span style="color:var(--ok-txt)">命中</span>' :
         x.found === "non_wireless" ? "有线终端" : "无此 MAC")}</td></tr>`).join("")}
  </tbody></table></div>`;
}

function viewCollecting(d) {
  const p = d.progress, tot = p.rounds_total || d.meta.rounds || 12, done = p.rounds_done || 0;
  const pct = tot ? Math.min(100, Math.round(done / tot * 100)) : 0;
  const evs = d.events || [];
  return `<div class="card"><h2><span class="spin"></span>${esc(d.meta.step_text || "6 维全量采集中（只读 show）")}</h2>
    <div class="prog"><i style="width:${pct}%"></i></div>
    <div class="prog-txt"><span>第 ${done} / ${tot} 轮</span><span>已用时 ${p.elapsed || 0}s</span></div>
    <div class="actions" style="margin-top:14px">
      <button class="btn lag" id="btn-lag">★ 标记此刻游戏卡顿</button>
      <button class="btn danger sm" id="btn-cancel">中止采集（用已采轮次出报告）</button>
    </div>
    ${evs.length ? `<div class="ev-chips">${evs.map(e => `<span class="ev-chip">★ ${esc(e.iso)} ${esc(e.label)}</span>`).join("")}</div>` : '<div class="hint" style="margin-top:8px">玩家感到卡顿/高延迟瞬间点击红色按钮，系统会自动将该时刻对齐到 100ms 微突发与重传时间轴。</div>'}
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
  return `<div class="card"><h2><span class="spin"></span>${esc(d.meta.step_text || "6 维全栈定界分析与报告生成")}</h2>
    <div class="mut" style="margin-bottom:12px">正在汇总微突发、MCS 0–11 降速、EIRP 功率对称、Datapath D/Y、AP 隧道、Cluster VLAN 与认证日志…</div>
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

/* ---------- Aruba Central 风格浅色时间轴 SVG ---------- */
function renderTimelineSvg(series, lagEvents) {
  if (!series || !series.length) return '<div class="mut">无逐轮序列（仅离线历史取证或未指定受害者）</div>';
  const W = 940, H = 210, pL = 44, pR = 16, pT = 24, pB = 28;
  const pw = W - pL - pR, ph = H - pT - pB, n = series.length;
  const step = pw / Math.max(n - 1, 1);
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
    if (ev.nearest_round >= 1 && ev.nearest_round <= n) {
      const ex = pL + (ev.nearest_round - 1) * step;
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
    s += `<text x="${(pL + i * step).toFixed(1)}" y="${H - 8}" font-size="10" fill="#7b8799" text-anchor="middle">R${e.round}</text>`;
  });
  s += `<line x1="${pL}" y1="${pT + ph}" x2="${W - pR}" y2="${pT + ph}" stroke="#d5dce6"/>`;
  return s + "</svg>";
}

function renderMcsChart(mcs) {
  if (!mcs || !mcs.total) return "";
  const dist = mcs.dist || {}, tot = mcs.total;
  const mx = Math.max(1, ...Object.values(dist));
  let cols = "";
  for (let i = 0; i <= 11; i++) {
    const cnt = dist[String(i)] || 0;
    const p = tot ? (cnt / tot * 100) : 0;
    const h = cnt ? Math.max(3, Math.round(cnt / mx * 78)) : 2;
    const cls = i <= 3 ? "low" : (i <= 6 ? "mid" : "high");
    cols += `<div class="mcs-col"><span>${p >= 1 ? p.toFixed(0) + "%" : ""}</span>
      <div class="mcs-bar ${cls}" style="height:${h}px" title="MCS${i}: ${cnt} 帧 (${p.toFixed(1)}%)"></div>
      <b>M${i}</b></div>`;
  }
  return `<div class="mcs-box">
    <div style="font-size:13px;font-weight:650;margin-bottom:4px">目标终端 MCS 0–11 速率分布
      <span class="pill-info" style="margin-left:8px">主落点 MCS${esc(mcs.dominant)} · 低阶(0–3) ${esc(mcs.low_pct)}% · 高阶(7–11) ${esc(mcs.high_pct)}%</span></div>
    <div class="mut" style="font-size:11.5px">红=低阶降速(MCS 0–3) · 琥珀=中阶(4–6) · 绿=高阶高速(7–11) · 来源：${mcs.source === "window_delta" ? "采样窗口增量" : "累计参考"}</div>
    <div class="mcs-bars">${cols}</div></div>`;
}

/* ---------- 结果页（6 维健康矩阵 + 时间轴 + 6 Tab 下钻） ---------- */
function viewDone(d) {
  const a = d.analysis, m = d.meta;
  if (!a) return `<div class="card"><h2>分析文件缺失</h2><button class="btn sm" onclick="reanalyze('${m.id}')">重新分析</button></div>`;
  const diag = a.diagnosis || {}, layers = diag.layers || {};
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

  const tabsHtml = `<div class="tabs">
    <button class="tab-btn ${curTab === "airtime" ? "active" : ""}" data-tab="airtime">空口与微突发</button>
    <button class="tab-btn ${curTab === "peers" ? "active" : ""}" data-tab="peers">终端射频与 MCS</button>
    <button class="tab-btn ${curTab === "cochan" ? "active" : ""}" data-tab="cochan">同频邻居 (2.4G+5G)</button>
    <button class="tab-btn ${curTab === "conn" ? "active" : ""}" data-tab="conn">接入/认证/踢出</button>
    <button class="tab-btn ${curTab === "datapath" ? "active" : ""}" data-tab="datapath">会话与上游 (D/Y)</button>
    <button class="tab-btn ${curTab === "infra" ? "active" : ""}" data-tab="infra">AP 隧道 / Cluster / MM</button>
  </div><div id="tab-body">${renderTabBody(a, curTab)}</div>`;

  const ctx = a.client_context || {};
  const env = a.env_info || {};
  const pp = a.ping_summary || {};
  const csum = a.command_summary || [];
  const ctxPills = (ctx.essid || ctx.aaa_profile || ctx.vlan || ctx.ip || env.aos_version || env.command_success_rate_pct != null) ? `<div class="scope-pills" style="margin-top:10px">
      ${env.ac_model || env.aos_version ? `<span class="scope-pill">AC：<b>${esc(env.ac_model || "Aruba")} / AOS ${esc(env.aos_version || "—")}</b></span>` : ""}
      ${env.command_success_rate_pct != null ? `<span class="scope-pill">命令成功率：<b>${esc(env.command_success_rate_pct)}%</b></span>` : ""}
      ${ctx.essid ? `<span class="scope-pill">SSID：<b>${esc(ctx.essid)}</b></span>` : ""}
      ${ctx.essid || ctx.auth_type ? `<span class="scope-pill">认证：<b>${esc(ctx.auth_type || "Open/未指定")}</b></span>` : ""}
      ${ctx.aaa_profile ? `<span class="scope-pill">AAA Profile：<b>${esc(ctx.aaa_profile)}</b></span>` : ""}
      ${ctx.vlan ? `<span class="scope-pill">VLAN：<b>${esc(ctx.vlan)}</b></span>` : ""}
      ${ctx.band ? `<span class="scope-pill">频段：<b>${esc(ctx.band)}</b></span>` : ""}
      ${ctx.ip ? `<span class="scope-pill">IP：<b>${esc(ctx.ip)}</b></span>` : ""}
    </div>` : "";
  let pingCard = "";
  if (pp.available) {
    const acs = pp.ac || {}, cs = pp.client || {};
    if (pp.icmp_blocked) {
      pingCard = `<div class="card"><h2>双路延迟实测（ICMP Ping）</h2><div class="mut">有线至 AC(${esc(pp.ac_host)}) 均值 <b>${esc(acs.avg_ms)}ms</b> / P95 ${esc(acs.p95_ms)}ms / 丢包 ${esc(acs.loss_pct)}% · 终端 ${esc(pp.victim_ip)} <b>禁 Ping（ICMP 无响应）</b></div></div>`;
    } else if (cs.sent) {
      pingCard = `<div class="card"><h2>双路延迟实测（有线至 AC 基线 vs 终端无线端到端）</h2><div class="scope-pills">
        <span class="scope-pill">AC 基线(${esc(pp.ac_host)})：<b>${esc(acs.avg_ms)}ms</b> (P95 ${esc(acs.p95_ms)}ms · 丢包 ${esc(acs.loss_pct)}%)</span>
        <span class="scope-pill">终端(${esc(pp.victim_ip)})：均值 <b>${esc(cs.avg_ms)}ms</b> · P95 <b>${esc(cs.p95_ms)}ms</b> · 抖动 <b>${esc(cs.jitter_ms)}ms</b> · 丢包 <b>${esc(cs.loss_pct)}%</b></span>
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
      ${tv.note ? `<div class="vd">${esc(tv.note)}</div>` : ""}
      ${ctxPills}
    </div>
    ${pingCard}
    <div class="layers-grid">${layerCards}</div>
    ${tv.series && tv.series.length ? `<div class="card">
      <h2>空口微突发与卡顿打点时间轴 <span class="mut" style="font-size:12px;font-weight:400">（青蓝面积=1s Busy · Aruba 橙虚线=100ms 微突发峰值 · 红线=打点）</span></h2>
      ${renderTimelineSvg(tv.series, le)}
      ${le.length ? `<div style="margin-top:12px" class="tbl-wrap"><table><thead><tr><th>打点时间</th><th>最近轮次</th><th>CH_BUSY</th><th>微突发峰值</th><th>终端RTT / 无线附加</th><th>下行重传</th><th>上行重传</th><th>WMM/PS丢包</th></tr></thead><tbody>
        ${le.map(x => { const sn = x.snapshot || {}; const pingCol = sn.ping_client_ms != null ? `${sn.ping_client_ms}ms / +${sn.ping_wifi_delta_ms != null ? sn.ping_wifi_delta_ms : "—"}ms` : "—"; return `<tr class="hot"><td>${esc(x.iso)}</td><td>R${esc(x.nearest_round)} (±${esc(x.offset_s)}s)</td><td>${esc(sn.radio_busy_1s)}%</td><td>${esc(sn.radio_microburst_max)}%</td><td>${esc(pingCol)}</td><td>${esc(sn.victim_tx_retry_pct)}%</td><td>${sn.victim_rx_retry_pct != null ? sn.victim_rx_retry_pct + "%" : "—"}</td><td>${esc(sn.victim_wmm_drops || 0)} / ${esc(sn.victim_ps_timeouts || 0)}</td></tr>`; }).join("")}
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
    return `<div class="tbl-wrap"><table><thead><tr><th>Radio</th><th>频段/信道</th><th>EIRP(dBm)</th><th>Busy均值/P95/最大</th><th>100ms微突发峰值/P95</th><th>本AP空口</th><th>WMM丢包</th><th>省电超时</th><th>信道切换</th></tr></thead><tbody>
      ${rds.map(([rd, r]) => {
        const pr = (a.per_radio || {})[rd] || {};
        return `<tr class="${(r.channel_changes || 0) > 0 || (r.radio_resets || 0) > 0 ? "hot" : ""}"><td>r${esc(rd)}</td><td>${esc(r.band)}/${esc(r.chan)}</td>
          <td>${r.eirp != null ? esc(r.eirp) : "—"}</td>
          <td>${(r.channel_busy_1s_avg || 0).toFixed(1)}% / ${esc(r.channel_busy_1s_p95)}% / ${esc(r.channel_busy_1s_max)}%</td>
          <td><b>${esc(r.microburst_max)}%</b> / ${esc(r.microburst_p95)}%</td>
          <td>${(pr.effective_own_airtime_pct || 0).toFixed(2)}%</td>
          <td>${esc(r.wmm_total_drops || 0)}</td><td>${esc(r.ps_queue_timeouts || 0)}</td><td>${esc(r.channel_changes || 0)}</td></tr>`;
      }).join("")}</tbody></table></div>
      ${(rad.count || 0) > 0 ? `<h3 style="font-size:13.5px;margin:14px 0 8px">DFS 雷达日志（${rad.count} 条）</h3><div class="tbl-wrap"><table><thead><tr><th>记录</th></tr></thead><tbody>${(rad.rows || []).slice(0, 15).map(x => `<tr class="hot"><td>${esc(JSON.stringify(x).slice(0, 260))}</td></tr>`).join("")}</tbody></table></div>` : ""}`;
  }
  if (tab === "peers") {
    const cs = a.clients || [];
    const tv = a.target_victim || {};
    const mcsHtml = renderMcsChart((tv.record || {}).mcs);
    if (!cs.length) return mcsHtml || '<div class="mut">无客户端统计数据。</div>';
    const vmac = tv.mac;
    return `${mcsHtml}<div class="tbl-wrap"><table><thead><tr><th>MAC</th><th>Radio</th><th>占窗口</th><th>单轮峰值</th><th>下行</th><th>下行重传</th><th>上行重传</th><th>主MCS / 低阶%</th><th>PHY Tx/Rx</th><th>最低SNR</th><th>WMM/PS</th></tr></thead><tbody>
      ${cs.map(c => {
        const mcs = c.mcs || {};
        const mcsStr = mcs.total ? `MCS${mcs.dominant} / ${mcs.low_pct}%` : "—";
        return `<tr class="${c.mac === vmac ? "hot" : ""}"><td>${esc(c.mac)}${c.mac === vmac ? " ★" : ""}</td><td>r${esc(c.radio)}</td>
          <td>${(c.airtime_pct_of_window || 0).toFixed(3)}%</td><td>${(c.peak_round_airtime_pct || 0).toFixed(2)}%</td>
          <td>${fmtMbps(c.tx_throughput_mbps)}</td>
          <td>${c.retry_rate_pct != null ? c.retry_rate_pct.toFixed(1) + "%" : "—"}</td>
          <td>${c.rx_retry_rate_pct != null ? c.rx_retry_rate_pct.toFixed(1) + "%" : "—"}</td>
          <td>${esc(mcsStr)}</td>
          <td>${esc(c.tx_rate_end)}/${esc(c.rx_rate_end)}</td><td>${esc(c.ack_snr_min)}</td>
          <td>${esc((c.wmm_vo_drops || 0) + (c.wmm_be_drops || 0))}/${esc(c.ps_timeouts || 0)}</td></tr>`;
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
          rows.push(`<tr class="${(!nb.stale && (nb.curr_rssi || 999) <= 70) ? "hot" : ""}">
            <td>${bname} r${esc(rd)}</td><td>${esc(nb.bssid_display || nb.bssid_base)}</td>
            <td>${esc((nb.essids || []).join(", ").slice(0, 28))}</td><td>${esc(nb.chan)}/${esc(nb.width)}</td>
            <td>${nb.same_primary ? "同主信道" : esc(nb.overlap_kind || "重叠")}</td>
            <td>${nb.curr_rssi ? "−" + nb.curr_rssi + " dBm" : "—"}</td>
            <td>${nb.stale ? '<span style="color:var(--warn-txt)">陈旧</span>' : (nb.rssi_age_s != null ? nb.rssi_age_s + "s" : "—")}</td></tr>`);
        }
      }
    }
    return rows.length ? `<div class="tbl-wrap"><table><thead><tr><th>频段/Radio</th><th>物理AP</th><th>ESSID</th><th>信道/带宽</th><th>重叠</th><th>RSSI</th><th>age</th></tr></thead><tbody>${rows.join("")}</tbody></table></div>`
      : '<div class="mut">未检出 2.4G/5G 同频或重叠邻居（或未采集）。</div>';
  }
  if (tab === "conn") {
    const oe = a.offline_evidence, ce = a.client_evidence;
    const aaa = meta.aaa_servers || {};
    const ko = meta.ap_kickout_logs || {};
    const af = meta.ap_assoc_failures || {};
    const d1 = ((a.diagnosis || {}).layers || {}).access_auth || {};
    if (!oe && !ce && !(ko.victim_rows || []).length)
      return '<div class="mut">纯 AP 体检任务无单终端连接证据。</div>';
    const deauths = oe ? (oe.deauths || []) : (((ce || {}).end || {}).trail || {}).deauth || [];
    const roams = oe ? (oe.roams || []) : (((ce || {}).end || {}).trail || {}).mobility || [];
    const authRows = oe ? (oe.auth_rows || []) : (((ce || {}).end || {}).auth || {}).rows || [];
    const mgmtRows = oe ? [] : ((((ce || {}).end || {}).mgmt || {}).rows || []);
    const ulObj = ((ce || {}).end || {}).user_log || {};
    const ulogs = oe ? (oe.user_logs || []) : [...(ulObj.rows || []), ...(ulObj.lines || [])];
    const bl = oe ? (oe.blacklist_hits || []) : (meta.blacklist && meta.blacklist.blacklisted ? [meta.blacklist] : []);
    const koHits = [...(ko.victim_rows || []), ...(ko.victim_lines || [])];
    const hasRealAaaOos = (d1.findings || []).some(f => f.includes("Out-of-Service"));
    return `${meta.l2_only_dhcp_fault ? `<div class="note" style="border-color:var(--warn);background:var(--warn-soft);color:var(--warn-txt)">▲ 疑似 L2/L3 分离：终端在 L2 station-table 已关联，L3 user-table 暂未查到 IP，需复核 DHCP 租约/认证进度/IPv6-only/采样时间差。</div>` : ""}
      ${bl.length ? `<div class="note" style="border-color:var(--bad);background:var(--bad-soft);color:var(--bad-txt)">◆ 终端命中黑名单：${esc(JSON.stringify(bl).slice(0, 260))}</div>` : ""}
      ${hasRealAaaOos ? `<div class="note" style="border-color:var(--bad);background:var(--bad-soft);color:var(--bad-txt)">◆ 检测到 RADIUS/AAA 服务器处于 Out-of-Service！</div>` : ""}
      ${koHits.length ? `<h3 style="font-size:13.5px;margin:12px 0 8px">AP Kickout 踢出记录（命中 ${koHits.length} 条）</h3><div class="tbl-wrap"><table><thead><tr><th>记录详情</th></tr></thead><tbody>${koHits.slice(0, 20).map(x => `<tr class="hot"><td>${esc(typeof x === "string" ? x : JSON.stringify(x)).slice(0, 260)}</td></tr>`).join("")}</tbody></table></div>` : ""}
      ${(af.victim_rows || []).length ? `<h3 style="font-size:13.5px;margin:12px 0 8px">AP 关联失败记录（命中 ${af.victim_rows.length} 条）</h3><div class="tbl-wrap"><table><thead><tr><th>记录详情</th></tr></thead><tbody>${af.victim_rows.slice(0, 20).map(x => `<tr class="hot"><td>${esc(JSON.stringify(x)).slice(0, 260)}</td></tr>`).join("")}</tbody></table></div>` : ""}
      ${mgmtRows.length ? `<h3 style="font-size:13.5px;margin:12px 0 8px">802.11 管理帧跟踪（${mgmtRows.length} 帧）</h3><div class="tbl-wrap"><table><thead><tr><th>时间</th><th>帧类型</th><th>SA</th><th>DA</th><th>信号</th><th>结果</th></tr></thead><tbody>${mgmtRows.slice(0, 25).map(x => `<tr><td>${esc(x.Timestamp)}</td><td><b>${esc(x.stype)}</b></td><td>${esc(x.SA)}</td><td>${esc(x.DA)}</td><td>${esc(x.signal)}</td><td>${esc(x.Misc)}</td></tr>`).join("")}</tbody></table></div>` : ""}
      ${ulogs.length ? `<h3 style="font-size:13.5px;margin:12px 0 8px">user-table mac log（${ulogs.length} 条）</h3><div class="tbl-wrap"><table><thead><tr><th>认证与状态流水</th></tr></thead><tbody>${ulogs.slice(0, 30).map(x => `<tr><td>${esc(typeof x === "string" ? x : JSON.stringify(x)).slice(0, 260)}</td></tr>`).join("")}</tbody></table></div>` : ""}
      ${authRows.length ? `<h3 style="font-size:13.5px;margin:12px 0 8px">auth-tracebuf 认证记录（${authRows.length} 条）</h3><div class="tbl-wrap"><table><thead><tr><th>记录详情</th></tr></thead><tbody>${authRows.slice(0, 20).map(x => `<tr><td>${esc(JSON.stringify(x).slice(0, 260))}</td></tr>`).join("")}</tbody></table></div>` : ""}
      <h3 style="font-size:13.5px;margin:12px 0 8px">Deauth 记录（${deauths.length} 条）</h3>
      ${deauths.length ? `<div class="tbl-wrap"><table><thead><tr><th>时间</th><th>原因</th><th>来源</th></tr></thead><tbody>
        ${deauths.slice(0, 20).map(x => `<tr class="${/dormant/i.test(x.reason || "") ? "" : "hot"}"><td>${esc(x.ts)}</td><td>${esc(x.reason)}</td><td>${esc(x.host || "trail")}</td></tr>`).join("")}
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
    const hasBw = (d5.findings || []).some(f => f.includes("带宽限速"));
    const deny = dp.deny_samples || [], nosyn = dp.nosyn_samples || [];
    return `${dp.available ? `<div class="scope-pills" style="margin-bottom:12px">
        <span class="scope-pill">终端 IP：<b>${esc(dp.ip || "—")}</b></span>
        <span class="scope-pill">活跃会话：<b>${esc(dp.total_sessions)}</b></span>
        <span class="scope-pill">D (AC ACL拦截)：<b style="color:${dp.deny_count ? "var(--bad-txt)" : "var(--ok-txt)"}">${esc(dp.deny_count)}</b></span>
        <span class="scope-pill">Y (No-SYN上游无回包)：<b style="color:${dp.nosyn_count ? "var(--bad-txt)" : "var(--ok-txt)"}">${esc(dp.nosyn_count)}</b></span>
      </div>` : '<div class="mut">未采集到 datapath session（终端离线、无有效 IPv4 或纯 AP 体检）。</div>'}
      ${deny.length ? `<h3 style="font-size:13.5px;margin:12px 0 8px;color:var(--bad-txt)">◆ D 标志：AC 防火墙 / Role ACL 拦截会话</h3>
        <div class="tbl-wrap"><table><thead><tr><th>源 IP</th><th>目的 IP</th><th>协议</th><th>目的端口</th><th>Flags</th></tr></thead><tbody>
        ${deny.map(r => `<tr class="hot"><td>${esc(r.src)}</td><td>${esc(r.dst)}</td><td>${esc(r.prot)}</td><td>${esc(r.dport)}</td><td>${esc(r.flags)}</td></tr>`).join("")}
      </tbody></table></div>` : ""}
      ${nosyn.length ? `<h3 style="font-size:13.5px;margin:12px 0 8px;color:var(--bad-txt)">◆ Y 标志：No-SYN 上游无回包会话（明确排除无线侧）</h3>
        <div class="tbl-wrap"><table><thead><tr><th>源 IP</th><th>目的 IP</th><th>协议</th><th>目的端口</th><th>Flags</th></tr></thead><tbody>
        ${nosyn.map(r => `<tr class="hot"><td>${esc(r.src)}</td><td>${esc(r.dst)}</td><td>${esc(r.prot)}</td><td>${esc(r.dport)}</td><td>${esc(r.flags)}</td></tr>`).join("")}
      </tbody></table></div>` : ""}
      ${rr.available ? `<div style="margin-top:12px" class="mut">角色 <b>${esc(rr.role)}</b> 策略核查：${hasBw ? '<span style="color:var(--warn-txt);font-weight:600">检测到带宽限速/合约</span>' : "未见带宽限速合约（Up/Down BW: No Limit）"}（共 ${esc(rr.n_rules)} 条规则）</div>` : ""}`;
  }
  // infra: AP 隧道 / Cluster / MM 手工指引
  const gs = meta.ap_gre_system || {};
  const gre = gs.gre || {}, syss = gs.system || {};
  const clu = meta.cluster_health || {};
  const mmg = (a.diagnosis || {}).mm_manual_guide || [];
  const greDrops = Object.entries(gre.nonzero_drops || {});
  const vmacU = ((a.target_victim || {}).mac || "").toUpperCase();
  const greVictim = (gre.rows || []).find(r => (r.MAC || "").toUpperCase() === vmacU);
  const sysExtra = (syss.mem_used_pct != null || syss.load_1m != null)
    ? `（内存 ${syss.mem_used_pct != null ? syss.mem_used_pct + "%" : "?"} · Load ${syss.load_1m != null ? syss.load_1m : "?"}）` : "";
  return `<div class="kv" style="margin-bottom:14px">
      <dt>AP GRE 隧道</dt><dd>${gre.available ? (greDrops.length ? '<span style="color:var(--warn-txt)">非零丢包: ' + esc(greDrops.map(([k, v]) => k + "=" + v).join(", ")) + "</span>" : '<span style="color:var(--ok-txt)">正常（无丢包/错包）</span>') + (greVictim ? ` · 本终端 Tun In=${esc(greVictim["Tun Input"])} / Out=${esc(greVictim["Tun Output"])} / Frags=${esc(greVictim["In IP Frags"])}/${esc(greVictim["Out IP Frags"])}` : "") : "未采集"}</dd>
      <dt>AP 有线口/系统</dt><dd>${syss.available ? (syss.low_eth_speed ? '<span style="color:var(--bad-txt)">◆ 检测到 10/100Mbps 降速或半双工！</span>' : '<span style="color:var(--ok-txt)">正常' + esc(sysExtra) + '</span>') : "未采集"}</dd>
      <dt>Cluster 健康</dt><dd>${clu.available ? ((clu.failed_vlans || []).length ? '<span style="color:var(--bad-txt)">◆ 失败 VLAN 探针 ' + clu.failed_vlans.length + ' 条</span>' : ((clu.l3_only_nodes || []).length ? '<span style="color:var(--warn-txt)">存在 L3-connected 节点</span>' : '<span style="color:var(--ok-txt)">L2-connected / VLAN 探针正常</span>')) : "未采集"}</dd>
    </div>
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
      <div>还没有任务。点击左侧「新建任务」开始。</div></div></div>`;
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
      <td>${esc(t.headline ? t.headline.slice(0, 32) : (t.verdict || "—"))}</td>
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
