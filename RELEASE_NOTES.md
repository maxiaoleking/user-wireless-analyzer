# Release Notes — 空口归因 (user-wireless-analyzer)

## v4.1.0 (2026-12-11) — 大网实测减法重构 · 驱动层按需兜底 · Wireless Forensics Workbench

> **北极星定位**：输入一个 Client MAC，在 60–90 秒内通过 Aruba AOS 8 控制器/AP 纯只读 HTTPS REST API（`showcommand` 白名单，无 SSH，零配置写入），精准定位客户端无线故障根因。宁可诚实输出 `UNKNOWN`，也绝不堆砌噪音或臆测根因。

### 一、生产大网减法架构重构（4,766 AP / 4×Aruba9240 / 106 天开机实测复盘）
- **永久取消 ICMP Ping 探测**：停止启动运维机侧 `PingMonitor`，根治企业网禁 Ping/跨网段隔离导致的 100% 假有线丢包与 `P95=Nonems`；历史抓包若 `disabled` 或 `recv < 3` 则自动隐藏无效 Ping 卡片。
- **历史累计计数器按目标作用域过滤 + 失效率归一化**：
  - `probe_cluster_health` 仅保留当前目标 AP IP 与 Peer UAC IP 隧道，剔除 2,045 台无关 AP 噪音；
  - Cluster 心跳 `MIS` 与 Tunnel `Missed` 要求状态 `Down (O)` 或历史失效率 `>= 1%` 才报警，彻底消除 106 天 `0.023%` 累计基线引发的 `POLICY_UPSTREAM P0 HIGH` 误报；
  - AP GRE 真实丢包保持敏感，但指定受害者时过滤同 AP 无关客户端的 `+1` 偶发 IP 分片噪音（需受害者相关或窗口新增 `>= 10`）。
- **大网采集减负 & 解析纠偏**：
  - 跳过耗时 ~6 秒的全局 `show ap radio-summary`（4,766 AP 全表）；
  - 修复 `YYYY-MM-DD HH:MM:SS` 格式的 ARM 历史时间解析（不再将 10 天前事件误报为“近 15 分钟”）；
  - 过滤 `show ap debug radar-logs` 中的 `Radar logs:` / `Pruned Intv:` / `6166-0` 伪行，消除“6 次雷达事件”误报；
  - `UPSTREAM ISSUE` 严格要求跨首末双快照持续零回包（`persisted_unanswered > 0`），单快照瞬态 SYN 降为 `WARN`；
  - `WARN` 级别主结论自动跳过正常项，精准摘取实际风险描述。

### 二、Phase 1 · 串台防护 + Client Identity Profile + 漫游事件链（零新增 CLI）
- **修复 P0 `ap_association` 串台 Bug**：`probe_ap_association` 回退查 AP 关联表时严格校验 `mac == victim_mac`，匹配不到宁可返回 `available=False`，并在分析层对历史抓包同样做 MAC 校验。
- **新增 Client Identity Profile（终端身份与能力画像）**：
  - 报告顶部与 App 结果页展示：Vendor（离线 OUI + 随机隐私 MAC 识别）、Device Type、Hostname、Username、在线时长、当前 PHY / 声明 PHY、Advertised / Negotiated / Current NSS 与频宽；
  - `802.11k / 11v / 11r / 11w` 严格三态展示：`Supported` / `Unsupported` / `Unknown`（绝不把缺失证据误标为 `Unsupported`）。
- **新增结构化漫游事件链（Roaming Timeline）**：
  - 基于 `trail-info` + `user-table mac log` 还原 `Source AP/BSSID(频段/信道) → Target AP/BSSID(频段/信道)`、漫游前后信号（缺失标 `Unknown`）、距上次切换间隔、漫游方式（`802.11r FT` / `完整认证回退` / `Unknown`）与 30 分钟乒乓漫游标记，绝不伪造空口中断毫秒数。

### 三、Phase 2 · 驱动层按需兜底（AOS 8.13.0.1 真机实测验证）
- **否决全局累计命令**：真机实测证实 `show ap debug client-deauth-reason-counters` 不支持 `client-mac`/`ap-name` 过滤，属于控制器全局累计计数，严格拒绝接入。
- **按需接入 `show ap debug client-info client-mac <MAC>`**：
  - 正常采集 **0 额外开销**；仅当受害者 `client-stats` 返回 0 字节或 `ap_association` 不可用时，于采样首/末各触发 1 次（单 MAC 作用域，耗时 <1s）；
  - 计算驱动层精确窗口增量重传率与重传耗尽丢包（`tx pkts retry exhausted`），补齐实时 `Tx/Rx MCS/NSS/BW/GI`、过滤 `0` 哨兵的逐天线 RSSI/底噪、`802.11k(RRM)`、`802.11v(WNM)`，并支持**穿透随机隐私 MAC 识别 IE Vendor OUI**（如 `00:17:F2` → Apple）。

### 四、Wireless Forensics Workbench 前端工作台升级 & 桌面端修复
- **修复 macOS `WKWebView` 无法导入 JSON**：在 `app/shell/main.swift` 补齐 `WKUIDelegate`（`runOpenPanelWith` / JS 弹窗回调），重编 universal 二进制并通过严格代码签名校验。
- **单 MAC 主入口工作台**：`1260px` 宽屏双列布局（`1.2:0.9`，`<1120px` 自动单列）、MAC 实时格式校验、高级目标约束默认收起、顶部 `READ-ONLY` + `ARUBA AOS 8` 徽标。
- **独立 `Aruba Controller Connection` + 3 秒 `Test Connection`**：明确标注 `HTTPS REST API (TCP 4343) · 无 SSH`，新增只读 `/api/test-connection` 接口，逐项返回 HTTPS REST、Authentication、Read-only showcommand、Cluster Discovery 与 TLS Certificate 检测结果。
- **采样策略三档 + 实时 6 阶段进度条 + 完整结果页**：默认选中 `标准取证 (12×6s)`，分离显示 Sampling Window 与 Estimated Total Duration；独立拖拽式「离线 JSON 复盘」页；采集期展示 **Aruba Cluster Discovery（UAC/AAC/AP 拓扑）** 与 6 阶段步骤条；结果页完整渲染 **Root Cause + 3 列 Evidence Chain**、**Client Identity Profile**、**可点击下钻的 6 维状态卡** 与 **Roaming Timeline**。

### 五、验证与交付产物
- 自动化回归测试：`python3 tests/test_regression.py` — **39/39 通过**（共 40 项，1 项本地 `raw/` 回放用例无数据时自动 skip）。
- 打包产物：
  - macOS 应用：`app/build/空口归因.app`
  - macOS 安装镜像：`AirtimeAnalyzer-4.1.0.dmg`（本地构建产物名 `空口归因-4.1.0.dmg`，87,336,833 B，sha256 `a121b85981b90b7b49ad633cf34b21e55463c041032d5da8bb1be27ebfb66e2c`）
  - Windows 便携包：`AirtimeAnalyzer-4.1.0-Win10-x64.zip`（本地构建产物名 `空口归因-4.1.0-Win10-x64.zip`，12,241,317 B，sha256 `56263f27ef32c3e30ef7b8fdffed24f53dcc8407b7855af125b1196a31dd96c0`）

---

## v4.0.1 (2026-12-11)
- 详见 [FIX_NOTES.md](FIX_NOTES.md)（P0×4 / P1×9 / P2×4 物理层与解析修复、硬件 CCA 三分法、`system-status` 四张结构化表、2×2 AP `CTL=92` 哨兵过滤、时间轴交叉验证）。
