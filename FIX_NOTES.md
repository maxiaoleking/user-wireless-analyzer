# Fix Notes — user-wireless-analyzer (v4.1.0 · 2026-12-11)

> **修复原则**：一切改动只服务于**精准定位客户端故障或影响客户端故障的根因**，拒绝堆砌无因果价值的采集数据。  
> 关联审计单：[缺陷清单.md](缺陷清单.md)

---

## 一、核心归因与物理层纠偏（P0）

### 1. 拆分 `Rx PHY Events` 与真实错帧率（P0-1）
- **改动文件**：`analyze.py`
- **问题**：原正则 `^(?:Rx\s+)?(?:PHY|PLCP|FCS|CRC)\s+(?:Err|Event)` 将 `Rx PHY Events` 与 `Rx CRC/PLCP Errors` 混加，导致 2.4G 错帧率虚高 20+ 倍（实测 `540.5/s` vs 真实 CRC+PLCP `22.3/s`）。
- **修复**：
  - `phy_err_per_s` 仅统计真实解调错帧（`CRC/FCS/PLCP/PHY Err`），并新增相对 `Rx Frames Received` 的 `rx_err_ratio_pct`；
  - `Rx PHY Events` 独立记录为 `phy_events_delta` / `phy_events_per_s`，不再污染非 Wi-Fi L1 干扰判定。

### 2. 接入 8.13 硬件 `CCA` 三分法，解锁 `NON_WIFI_L1` 逻辑死锁（P0-2）
- **改动文件**：`analyze.py`
- **问题**：
  - 未解析 AOS 8.13 的 `CCA percentage of our bss / other bss / interference`，导致 `interference_peak_pct` 恒为 `None`；
  - `if high_nf or (high_phy_err and n_strong == 0):` 把干扰占比锁死在“无强 Wi-Fi 邻居”条件内，现网几乎永不命中 `NON_WIFI_L1`；
  - 仅用 `Tx/Rx Data Time` 估算本 AP 空口，多 VAP 低速管理帧空口税易被误归因为外部拥塞。
- **修复**：
  - 零额外命令开销直接提取 `CCA our_bss / other_bss / interference`；
  - 硬件 CCA 非 Wi-Fi 干扰 `>= 20%`（或 `>= 15%` 且伴随高错帧/高底噪）独立于 `n_strong == 0` 直接命中 `NON_WIFI_L1`；
  - 当 `CCA our_bss >= 15%` 且数据空口极低时精准识别为 `SSID_BLOAT`（管理帧空口税）。

### 3. 消除无终端取证时的虚假 `OK（已排除）`（P0-3）
- **改动文件**：`analyze.py`
- **问题**：未指定 `victim_mac` 时，`ACCESS` 虚假输出 `OK（L2/L3 关联正常、无黑名单）`，`POLICY_UPSTREAM` 在未采集 `datapath session` / `role_rights` 时虚假输出 `OK（无业务流 ACL D 拦截、无角色限速）`。
- **修复**：无 `victim_mac` 时 `ACCESS` 诚实标为 `UNKNOWN`；`POLICY_UPSTREAM` 仅在 `dp.available` 或 `rr.available` 时才可声明“无 ACL 拦截/无限速”，仅核验集群状态且无终端时标为 `UNKNOWN` 并说明已核验范围。

### 4. 解析 `system-status` 四张高因果结构化表（P0-4）
- **改动文件**：`collect.py`、`analyze.py`
- **问题**：原逻辑只扫 `_data` 文本，忽略了 AOS 8.13 `r2.tables` 的结构化表，导致有线口降速（`low_eth_speed`）、PoE 受限供电与 GRE MTU 分片全部漏检。
- **修复**：精准解析 4 张对客户端体验有直接因果的表（不堆砌无关进程/配置）：
  - `Ethernet Duplex/Speed Settings` → 恢复 `low_eth_speed` 强证据；
  - `Power Status` → 识别 `POE-AF` / `LLDP power: 0.0W` 受限供电（输出 `WARN` + 升级 802.3at/bt 处方）；
  - `MTU Discovery` → 识别 `1500` 通但 `1578/1598` 全丢的 GRE 外层分片风险（输出 `WARN` + `sap-mtu`/MSS Clamping/巨型帧处方）；
  - `CPU and Memory Usage` & `Peak CPU Util in the last one hour` → 补充 AP CPU 峰值告警。

---

## 二、处方准确性、置信度与现场可用性（P1）

| 编号 | 改动文件 | 修复内容 |
| :--- | :--- | :--- |
| **P1-1** | `analyze.py` | `COCHANNEL_CCI` 处方按 `band` 分流：2.4G 输出 1/6/11、禁 40MHz、降 EIRP 与引导 5GHz；5G 输出 DFS 扩池与频宽收敛。 |
| **P1-2** | `analyze.py` | 统一所有 ISSUE 分支的置信度收敛逻辑：当其他维度 `UNKNOWN >= 2` 时自动降为 `MEDIUM` 并在 headline 明示缺失维度数。 |
| **P1-3** | `analyze.py` | 无 `victim_mac` 时，AIRTIME headline 显式标注 `[频段 radio 信道]` 并附同 AP 其它射频健康对照，避免 2.4G 脏信道掩盖 5G 正常状态。 |
| **P1-4** | `collect.py`、`analyze.py` | 修复 ARM 历史自匹配：严格比对 `Old Channel != New Channel`、排除 `Old=0` 开机初始化、分离功率调整事件，并按近 15 分钟时间窗过滤。 |
| **P1-5** | `analyze.py`、`app/server.py` | 单轮快照改抛 `ValueError`（替代 `SystemExit`）；服务端后台任务兜底捕获 `BaseException` 并在 `finally` 释放 `ACTIVE["id"]`，防止线程静默死亡与全局任务槽锁死。 |
| **P1-6** | `app/server.py` | App 默认 `max_stations` 从 `0`（全表不限）改为 `15`（始终优先包含 `victim_mac`），对齐 CLI 推荐并保护生产控制器。 |
| **P1-7** | `aruba_ro.py`、`collect.py`、`locate.py` | `validate_cli_arg` / `validate_readonly_cmd` 放行 UTF-8（中文）与括号 `()`；含空格 AP 名按 ArubaOS CLI 规则自动双引号包裹并严禁注入字符。 |
| **P1-8** | `collect.py`、`analyze.py` | 黑名单探针失败/0 字节返回 `unknown=True, blacklisted=None`，分析层记入“黑名单未核验”，不再当作阴性排除。 |
| **P1-9** | `collect.py`、`analyze.py` | 采集首轮单次执行轻量 `show ap radio-summary`，提取 `NF/U/I` 与 `TD/TM/TC` 作为 `radio-stats advanced` 兜底与管理帧空口税交叉验证。 |

---

## 三、完整性、安全与错误分级（P2）

| 编号 | 改动文件 | 修复内容 |
| :--- | :--- | :--- |
| **P2-1** | `analyze.py` | `_extract_mcs_profile` 识别空索引总计行 `Tx/Rx Data Frames MCS :`，输出 `reported_total` 与 `sum_mismatch` 供完整性校验，不混入分布。 |
| **P2-2** | `report.py` | `openpyxl` 写入前对以 `= + - @ \t \r` 开头的字符串添加前导 `'`，消除空口伪造 ESSID 引发的 Excel 公式注入风险。 |
| **P2-3** | `aruba_ro.py` | 新增 `ArubaCommandError(ArubaError)`；仅 HTTP 401/403 与认证类错误文本抛 `ArubaAuthError` 触发续期重登，其余错误不再误触发重登循环。 |

---

## 三（补充）、真机联调追修（AP-503 2×2 实测复盘 · 2026-12-11 13:20）

- **过滤 2×2 AP 未装配天线链 `CTL2/CTL3=92` 哨兵值**（`analyze.py`）：剔除 `>= 85 dB` 或等于射频底噪幅值的无效链读数，消除“42 dB 天线极化不均”假告警及由此引发的 DTIM 消歧失效。
- **强化轻载周期性 DTIM 省电消歧 & 补齐 `CLIENT_RF` 处方**（`analyze.py`）：0% 丢包 + 射频满分 + 最低 RTT 正常(<15ms) + P95 落在 25–220ms 的轻载终端（即使采样瞬间处于 `Awake`）识别为 DTIM 省电休眠缓冲而非射频劣化；真实 Ping 劣化时补齐 `CLIENT_RF` 处方。
- **Windows 防火墙禁 ICMP 兜底**（`collect.py`）：`PingMonitor` 在连续 2 次 ICMP 超时后自动尝试无特权 TCP SYN/RST 探测常见端口（445/135/3389/5353/80/443），收到 `SYN-ACK` 或 `RST` 即可测得真实 L3 RTT；若均被静默丢弃则提示以 AP 射频计数器为准并给出终端反向 Ping 指引。
- **报告降噪**（`report.py`）：`Client Trail Alerts` 中的正常漫游与 `Deauth` 中的 `STA has left` / `Sapcp Ageout` 不再整行标红。
- **活跃下载场景因果优先级收口**（`analyze.py`）：
  - 当终端射频全绿、0% 丢包且平均附加延迟 `< 25ms` 时，仅偶发 Ping P95 在 `50–100ms` 降级为 `WARN`（排队/微突发抖动），不再升 `ISSUE` 压制上游 DNS/业务零回包黑洞；
  - 放宽 `MICROBURST` 判定（`mb_max >= 60 and mb_max >= max(own_r * 5, 60)`），活跃业务下仍能准确捕获 `73%` 等 100ms 微突发尖峰并标为 `WARN`（有卡顿打点命中时自动升级为 `ISSUE`）。
- **外部专家评审吸收（2026-12-11 14:45）**：
  - **消除轻载 5G 误判 CCI**（`analyze.py`）：外部拥塞阈值上调至 `cb >= 25%`（或 `cb >= 20%` 且 `CCA other_bss >= 18%`），`COCHANNEL_CCI` 增加 `CCA other_bss >= 12%` 校验，不再把 `18.1% Busy + 5% 他BSS` 误判为 `CCI 主导 HIGH`；动态因果链根据终端是否真有重传决定是否提及“重传”，杜绝自相矛盾。
  - **BSSID 频段解码 + 近期 30 分钟同 AP 乒乓漫游检测**（`analyze.py`、`report.py`）：基于已采集 `bss_table` 将漫游 BSSID 解码为 `(频段 ch)`，自动捕获采样前 30 分钟内同 AP 跨频段/相邻 AP 乒乓漫游并给出 ClientMatch/BTM 排障处方。
  - **UDP 不再误判为 `Y (No-SYN)`**（`collect.py`）：`classify_datapath_rows` 仅对 TCP（`prot == "6"`）统计 No-SYN。
  - **报告可读性与风险分级优化**（`analyze.py`、`report.py`）：`user-table mac log` 改为展示最新 30 条（`[-30:]`）；`auth-tracebuf` 清洗 AOS 8.13 无表头 `{"null": ...}` 令牌；PoE-AF 与 GRE MTU 探测降级为 `P2 · 潜伏风险预防`；无打点时隐藏红线图注，SNR 明确标为“末轮”。
- **时间轴交叉验证引擎与二次复核收口（2026-12-11 15:50）**：
  - **新增 Ping × 分轮 PS 状态 / 微突发时间轴交叉验证**（`analyze.py::_correlate_ping_with_rounds`）：自动按时间戳对比 `Power-save` 轮与 `Awake` 轮 Ping 均值，直接证实省电阶跃延迟（标 `WARN` + 对照复测处方，不再误判 `CLIENT_RF HIGH`）；当高微突发轮次 Ping 反而更低（`<=20ms`）时自动反证并抑制 `MICROBURST` 误报。
  - **消除单快照 1 条 DNS 误升 P0 与互斥双 P0**（`analyze.py`）：仅单次快照 1 条未回包（`persisted_unanswered == 0`）即使端口 53 也标 `WARN`（单点待复测异常）；内网 RFC1918 目的地址给出内网 DNS/内网路由处方，不再错套互联网 NAT 池模板；无线侧存在 `ISSUE` 时绝不输出“明确排除无线空口”。
  - **同口径 CCA 均值展示**（`analyze.py`）：统一展示 `CCA均值(本BSS/他BSS/非Wi-Fi，非Wi-Fi峰值)`，避免均值与峰值混加。
  - **减负与报告透明度**（`collect.py`、`report.py`）：末轮跳过耗时的重复 `show ap debug system-status`（省 3 秒 AP 开销）；`client-match history` 命中 MM 专属提示后立即停止冗余重试；顶栏对 `|clock_offset_s| >= 15s` 显式预警 AC 时钟偏差；Section 03 并列展示 `下行/上行 Mbps(AP视角)`；双路 Ping 卡片标明并发 2s 探测与样本数；无打点时 Section 01 去掉“卡顿打点闭环”字样。

- **大网真实环境减法架构重构（4766 AP 集群脱敏实测复盘 · 2026-12-11 16:50）**：
  - **彻底取消 ICMP Ping 探测**（`collect.py`、`analyze.py`、`report.py`）：停止启动 `PingMonitor`（管理网常禁 ICMP/跨网段隔离且易产生 `P95=Nonems` 或 100% 丢包假告警）；对历史采集文件若 `disabled` 或 `recv < 3` 则静默跳过，HTML/Excel 不再渲染无效 Ping 卡片或 `Nonems`。
  - **全量历史累计计数器按目标作用域过滤 + 失效率归一化**（`collect.py`、`analyze.py`）：
    - `probe_cluster_health` 仅保留当前目标 AP IP 与 Peer UAC IP 的隧道，不再把大网 2,045 台无关 AP 写入报告；
    - Cluster 心跳 `MIS` 与 Tunnel `Missed` 要求状态为 `Down (O)` 或历史失效率 `>= 1%` 才报警，彻底消除 106 天 `0.023%` 累计基线引发的 `POLICY_UPSTREAM P0 HIGH` 假警报；
    - `ap_tunnel` 对 GRE 真实丢包保持敏感，但对指定受害者时的 AP 级 `+1` 偶发 IP 分片过滤噪音（需受害者相关或窗口新增 `>= 10`）。
  - **修复 ARM 历史日期格式与假雷达日志解析**（`analyze.py`）：
    - `_trail_ts` 支持 `YYYY-MM-DD HH:MM:SS` 并移除无法解析时间即兜底进“近 15 分钟”的漏洞，彻底消除 10 天前旧 ARM 事件误报；
    - `_real_radar_count` 过滤 `Radar logs:`、`Pruned Intv:` 与纯间隔行（如 `6166-0`），消除“6 次雷达事件”误报。
  - **大网采集减负**（`collect.py`）：跳过耗时 5.7 秒的全局 `show ap radio-summary`（4,766 AP 全表），避免每次取证拉爆大集群控制器。
  - **上游严格去噪 + 终端射频诚实降级 `UNKNOWN` + `WARN` 主结论精准提取**（`analyze.py`）：
    - `UPSTREAM ISSUE` 严格要求 `persisted_unanswered > 0`（跨首末快照持续存在），单快照瞬态 SYN（如 Android 后台连 Google 443）仅标 `WARN`；
    - 目标终端 `client-stats` 返回 0 字节时，`CLIENT_RF` 诚实标为 `UNKNOWN`（不再虚假标绿 `OK`），并主动提取粗表线索（单轮 Rx 跌至 `<=24 Mbps`、高 Power-save 省电占比、同 AP 横向 SNR 落差 `>=8 dB`）；
    - `WARN` 级别主结论自动跳过正常项，精准摘取实际告警条目。

- **Phase 1 架构增强：修复 `ap_association` 串台 Bug + 终端画像 + 漫游事件链（2026-12-11 17:23）**：
  - **修复 `probe_ap_association` 串台 Bug**（`collect.py`、`analyze.py`）：回退查 AP 关联表时严格校验 `mac == victim_mac`，匹配不到宁可返回 `available=False`，并在分析层对历史抓包同样做 MAC 校验，杜绝将同 AP 其他客户端的能力/标志错挂到目标终端名下。
  - **新增 `Client Identity Profile` 终端画像卡片**（`analyze.py`、`report.py`）：报告顶部与 Excel `summary` 展示 OUI 厂商/随机 MAC 识别、Device Type、Hostname、Username、在线时长、PHY、Advertised/Negotiated/Current NSS 与频宽，以及严格三态（`Supported` / `Unsupported` / `Unknown`）的 `802.11k/v/r/w`。
  - **新增结构化漫游事件链 `roaming_chain`**（`analyze.py`、`report.py`）：零新增 CLI，基于 `trail-info` + `user-table mac log` 还原 `Source AP/BSSID(频段/信道) → Target AP/BSSID(频段/信道)`、漫游前后信号（缺失标 `Unknown`）、距上次切换间隔、漫游方式（`802.11r FT` / `完整认证回退` / `Unknown`）与 30 分钟乒乓标记，绝不伪造空口中断毫秒数。

- **Phase 2 按需驱动层兜底（基于真实 AOS 8.13.0.1 验证 · 2026-12-11 17:30）**：
  - **否决 `show ap debug client-deauth-reason-counters`**：真机实测证实该命令不支持 `client-mac` / `ap-name` 过滤，属于控制器全局累计计数器，严格拒绝接入以防污染单客户端排障。
  - **接入按需 `show ap debug client-info client-mac <MAC>`**（`collect.py`、`analyze.py`）：仅在首轮受害者 `client-stats` 返回 0 字节或 `ap_association` 不可用时，于采样首/末各触发 1 次（常态零开销）。解析 Broadcom/AP 驱动 `wl sta_info` 输出，计算精确窗口增量重传率与重传耗尽丢包，并补齐实时 `Tx/Rx MCS/NSS/BW/GI`、过滤 `0` 哨兵的逐天线 RSSI/底噪、`802.11k(RRM)`、`802.11v(WNM)` 以及**随机隐私 MAC 穿透识别 IE Vendor OUI**（如 `00:17:F2` → Apple）。

---

## 四、验证结果

1. **自动化回归测试**：`python3 tests/test_regression.py` — **39/39 通过（共 40 项，1 项本地 `raw/` 回放用例在无数据时自动 skip）**，含 `test_realnet_large_cluster_noise_elimination_and_honest_unknown`、`test_phase1_assoc_mac_guard_identity_profile_and_roaming_chain`、`test_phase2_client_info_driver_fallback_real_aos813` 与 `test_server_test_connection_endpoint`。
2. **4766 AP 生产大网真机回放（AP-635 示例节点 · 106 天开机集群，已脱敏）**：

| 维度 / 观测项 | 重构前 | 重构后 |
| :--- | :--- | :--- |
| 主定界 & 处方数 | `POLICY_UPSTREAM HIGH`（4 条虚假 P0/P1） | **`AP_TUNNEL MEDIUM`（0 条虚假 P0/P1，仅 1 条真实 P2 `POE-AF` 潜伏风险）** |
| 2. 终端射频与延迟 | 虚假 `OK`（忽略 0 字节 `client-stats`） | **诚实 `UNKNOWN` + 粗表 3 条线索（`Rx=6Mbps` 单轮跌落、83% 省电态、SNR 低于同 AP 中位数 10 dB）** |
| 3. 空口与微突发 | 误报“近 15 分钟 ARM 切换”+“6 次雷达” | **`OK`（0 误报，真实 r0 Busy 5.8% / 非 Wi-Fi 0.0%）** |
| 4. AP 硬件与隧道 | 误报无关客户端 `In IP Frags_ap=+1` | **`WARN`（仅保留真实 `POE-AF` 潜伏风险）** |
| 5. Cluster 与策略 | 误报 `ISSUE`（106 天 0.023% + 2045 台无关 AP） | **`OK`（仅核验目标 AP 与 UAC/AAC 锚点，过滤历史累计基线）** |
| 6. 上游网络定界 | 误报 `ISSUE`（4 条单快照 Google SYN + `P95=Nonems`） | **`WARN`（明确标注单快照瞬态未回包，零 `Nonems`，零 Ping 卡片）** |

3. **Lab 真机报文复跑**（现场采集 JSON，AOS 8.13.0.1 / AP-503；原始报文不入库）：

| 观测项 | 修复前 | 修复后 |
| :--- | :--- | :--- |
| 2.4G `phy_err_per_s` | `540.5/s`（混入 PHY Events） | **`22.3/s`**（`phy_events_per_s = 518.2/s` 独立记录） |
| 硬件 CCA 三分法 | 缺失（`interference_peak_pct = None`） | **`CCA(本BSS 8%/他BSS 40%/非Wi-Fi干扰 2%)`** |
| 主结论 & 置信度 | `空口与频谱层异常（CCI）` / `HIGH` | **`[2.4GHz r1 ch11] 空口与频谱层异常（CCI）（注意：另有 4/6 维证据缺失未核验）`** / **`MEDIUM`** |
| 同 AP 5G 对照 | 缺失 | **`5GHz(r0 ch149E 均值 6.5% 正常)`** |
| 处方 | 误推“启用 DFS 扩充 5GHz 容量” | **2.4G 1/6/11 规划 + 禁 40MHz + 引导至 5GHz** |
| ARM 历史 | 误报 4 条（2 天前开机/功率调整） | **0 条误报** |
| 无终端时 `ACCESS` / `POLICY` | 虚假 `OK（已排除）` | 诚实标为 **`UNKNOWN（证据缺失）`** |
