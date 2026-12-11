# Aruba 无线全栈 6 维专家因果取证工具链（user-wireless-analyzer v4.0.1）

面向 Aruba AOS 8.x 控制器（无需 MM 地址）的**纯只读**无线故障取证与 **ACMX 专家级 6 维因果归因**工具链（CLI + macOS / Windows 10 桌面 App）。对齐 HPE ArubaOS 8 官方架构、IEEE 802.11 物理层机制与 TAC 升级排障实战，精准回答：

> 某终端在 Aruba 无线环境中出现**游戏跳 Ping 卡顿、吞吐骤降、频繁掉线或无法连接**，真正的**根因（而非级联表象）**究竟在 **1. 接入、认证与门户（4-Way/802.1X/PMF 语义解码、Captive Portal 围栏、Bridge/Tunnel 感知、乒乓漫游）、2. 终端双向射频与链路预算（上下行 Tx+Rx MCS、双 SNR 不对称、重传耗尽真实丢包、802.11 省电 DTIM 延迟消歧）、3. 空口频谱四象限与微突发（100ms 微突发、非 Wi-Fi L1 高底噪/PHY 错帧、80MHz 主副信道错位 ACI vs 同频 CCI、多 VAP 空口税）、4. AP 硬件与隧道（GRE 首末增量/分片、有线口 10/100M 降速）、5. Cluster 与策略防火墙（自动剥离广播/NetBIOS 背景噪音 D、真实业务 ACL 阻断、VLAN 探针、Role 限速），还是 6. 上游网络（双向五元组零回包黑洞 DNS/网关定界 + 有线基线）**？

**代码级强制只读 `^show\s+` 白名单，零配置下发，绝不执行 `write memory`。**

## v4.0.0 Aruba 无线专家级重构核心突破（为什么准确率提升 100 倍）

1. **AOS8 Cluster 控制/转发双平面（UAC / S-UAC / AAC / S-AAC）全链路自动发现、权威路由与自愈**：
   - 登录任一可达 MD 后自动通过 `show lc-cluster group-membership` 发现全集群节点，彻底消除“只填 1 台 MD IP 导致锚定在兄弟节点的在线终端被误判 `NOT_FOUND` 离线”的盲区。
   - **权威 Active AAC 路由 + 运行期自愈**：直接从实时 `show ap active ap-name <AP>` / `show ap bss-table` 提取 `Cluster Role (AAC=...)` 权威射频锚点（彻底免疫 `ap database` 中非 AAC 节点残留的历史 `Status: Down` 幽灵行，并支持从零客户端纯备机 `S-AAC` 自动跳转主用 `AAC`）。
   - **Cluster Bucket 与 S-UAC 热备同步核验**：自动执行 `show aaa cluster essid <ESSID> mac <MAC>` 提取终端 `Bucket`、主用 `UAC` 与备机 `S-UAC`，并跨节点核验 `S-UAC` 的 `show user-table standby` (`User/PTK` 热备同步)、`show datapath cluster heartbeat counters`（集群节点间数据面心跳丢包 `MIS/HMPD`）、`show datapath tunnel heartbeat` 与 `show lc-cluster history`。
2. **VAP 转发模式（`Tunnel` / `Decrypt-Tunnel` / `Bridge` / `Split-Tunnel`）原生感知**：
   - 解析 `show ap bss-table` 的 `fm` 列；在 **Bridge 本地桥接转发模式**下，终端流量由 AP 本地直出接入交换机、AC 无 L3 用户/会话表项属正常架构设计，彻底消除 Bridge SSID 假性“DHCP 故障”误报。
3. **Datapath 会话表革命：剥离广播噪音 `D` + 双向五元组零回包黑洞 + 修正 `Y` 语义**：
   - 自动剥离 Windows/macOS 背景 NetBIOS(`137-139`)、SMB(`445`)、mDNS(`5353`)、SSDP(`1900`)、广播/组播的常态 `D` 丢弃以及外部入向扫描保护拦截，仅对**真实出向业务 ACL `D` 阻断**告警。
   - 配对正反向五元组包数（`Fwd Pkts >= 2` 且 `Rev Pkts == 0`）实锤真正的**上游/DNS(`53`) 单通黑洞**，并精准识别 `R`（Captive Portal 强制门户重定向）、`B`（实时带宽限速命中）与 `DY`（跨三层漫游后状态丢失阻断）。
4. **IEEE 802.11 射频物理与链路预算重构**：
   - **废除 `PHY <= 100 Mbps` 与 `Retry >= 10%` 一刀切误报**：兼容 `1x1 HT20 (72Mbps)` / `VHT20 (86.7Mbps)` / 高密 20MHz 最佳实践及 Wi-Fi 6 A-MPDU 正常重传基线；新增基于 `Max Negotiated Rate` 的动态速率效率评估与 **`Tx Dropped After Retry`（重传耗尽后的真实二层丢包）** 监控。
   - **双向 `Tx + Rx MCS` + 频宽坍塌(`80MHz -> 20MHz`) + 双 SNR（`Last_ACK_SNR` 20MHz 控制帧 vs `Last_Rx_SNR` 宽频数据帧）**：直接量化“终端听得见 AP 但上行回不去”的功率不对称。
   - **802.11 PowerSave DTIM 休眠唤醒延迟消歧**：自动识别息屏省电手机因 DTIM 信标缓冲产生的 50–200ms Ping RTT（0% 丢包且射频极佳），不再误判为无线射频劣化。
5. **频谱四象限细分与精确 5GHz/2.4GHz 信道几何**：
   - 硬件级 `max(client_airtime, ap_radio_airtime)` 下界保护 + 三层 BSSID→Radio 信道匹配（兼容 `36E`/`36`），杜绝假性外部干扰。
   - 修复 `ch144` / `ch165E` 等 UNII 频段绑定边界，直接识别 Aruba `E(80MHz)/S(160MHz)/+/-(40MHz)` 信道后缀；将外部拥塞细分为 **① 非 Wi-Fi L1 物理干扰（高底噪 + 高 PHY/PLCP 错帧）、② 40/80MHz 主副信道错位碰撞（OBSS Primary-on-Secondary / 2.4G 非 1-6-11 ACI）、③ 标准同频争用（CCI）、④ 多 VAP 信标空口税膨胀（SSID Bloat）**，并采集本地 `show ap arm history` 无需 MM 即可溯源调频历史。
6. **认证/握手/门户日志语义解码 + 因果链推理 + Aruba 专家处方（Playbook）**：
   - 深度解码 `auth-tracebuf`、`user-table mac log`、`trail-info Alerts/Deauth`、`client-match history` 内容（精准区分 WPA2/3 密码/MIC 错、802.1X EAP 超时、RADIUS `Access-Reject`、802.11w PMF 不兼容、DHCP 超时告警）。
   - 内置**因果链优先级图（Causal Graph）**：例如“弱信号粘滞 (`SNR<=15dB`) → 重传爆表 → 触发 AP Kickout/Deauth”自动将根因归位至射频覆盖粘滞而非认证故障；“滞留 `logon` 门户角色 → 触发会话 `D/R`”自动归位至 Captive Portal 待登录而非防火墙配错；并自动输出 `P0/P1/P2` ArubaOS 8 可执行排障与优化处方。

## v4.0.1 真机联调追修（P0 × 4 / P1 × 9 / P2 × 4 全部修复）

> 修复原则：**只提取对因果定界有决定性作用的信号，拒绝堆砌采集数据**。完整审计单见 [缺陷清单.md](缺陷清单.md)，逐条改动与前后实测对照见 [FIX_NOTES.md](FIX_NOTES.md)。

| 级别 | 修复要点（全部已在 AOS 8.13 现场报文 + 34 项回归验证） |
| :--- | :--- |
| **P0-1** | **拆分 `Rx PHY Events` 与真实错帧**：`phy_err_per_s` 只计 `CRC/FCS/PLCP/PHY Err`（2.4G 由虚高 `540.5/s` 修正为 **`22.3/s`**），新增 `rx_err_ratio_pct` 与独立 `phy_events_per_s`，不再污染非 Wi-Fi L1 干扰判定 |
| **P0-2** | **接入 8.13 硬件 CCA 三分法**（`our bss / other bss / interference`），解锁 `n_strong == 0` 逻辑死锁——干扰占比 ≥20% 即可独立判 `NON_WIFI_L1`；`CCA our_bss ≥15%` 且数据空口极低时精准识别多 VAP 管理帧空口税 `SSID_BLOAT` |
| **P0-3** | **消除无终端时的虚假 `OK（已排除）`**：未指定 `victim_mac` 时 `ACCESS` 判 `UNKNOWN`；`POLICY_UPSTREAM` 仅在 `datapath session` / `role_rights` 实采到时才可声明“无 ACL 拦截/无限速” |
| **P0-4** | **解析 `system-status` 四张高因果结构化表**：有线口降速 `low_eth_speed`、PoE 受限供电（`POE-AF` / `LLDP 0.0W`）、GRE MTU 外层分片（`1500` 通而 `1578/1598` 全丢）、AP CPU 峰值 |
| **P1** | 处方按 `band` 分流（2.4G 给 1/6/11 + 禁 40MHz + Band Steering，5G 才谈 DFS）· 所有 ISSUE 分支置信度收敛（缺失维度 ≥2 自动降 `MEDIUM`）· 无终端时 AIRTIME 显式标注频段并附另一射频健康对照 · ARM 历史真调频（排除 `Old=0` 开机与功率事件、近 15 分钟窗）· `SystemExit` → `ValueError` 防 App 任务槽死锁 · App 默认 `max_stations=15` · AP 名支持 UTF-8/括号并自动安全加引号 · 黑名单探针失败记 `unknown` · 首轮单次 `radio-summary`（`NF/U/I`、`TD/TM/TC`）交叉校验 |
| **P2** | MCS 总计行 `reported_total` / `sum_mismatch` 完整性校验 · Excel 公式注入（`= + - @ \t \r` 前缀转义）· 拆分 `ArubaCommandError` 与 `ArubaAuthError`（仅 401/403 触发重登） |
| **真机追修** | 过滤 2×2 AP 未装配天线链的 `92` 哨兵值（消除“42dB 极化不均”假告警）· 轻载周期性 DTIM 省电消歧（0% 丢包 + P95 25–220ms 判为休眠缓冲）· Windows 防火墙禁 ICMP 时自动切 TCP SYN/RST 探测测真实 L3 RTT · 报告降噪（正常漫游/`STA has left` 不再标红）· 活跃下载场景因果优先级收口（微突发降 `WARN`，不压制上游 DNS 黑洞） |

**验证基线**：`python3 tests/test_regression.py` → **34 项通过（1 项真机数据集回放用例在无 `raw/` 时自动 skip）**；现场复跑主结论由虚假 `HIGH / 空口与频谱层异常（CCI）` 收敛为 **`[2.4GHz r1 ch11] CCI（另有 4/6 维证据缺失未核验）` / `MEDIUM`**。

## 目录结构

| 文件 | 作用 |
| :--- | :--- |
| `aruba_ro.py` | Aruba REST **只读**客户端与 `ArubaSessionPool` 多 AC 会话复用池：4343/443 自适应、`^show\s+` 代码级白名单、长采样会话过期自动续期 |
| `locate.py` | **Cluster 全节点自动发现 + UAC/AAC 双平面分离定位 + Bridge/Tunnel 转发模式感知 + 多 AC 离线历史取证** |
| `collect.py` | **UAC+S-UAC+AAC 全栈数据链只读采集器**：并发双路 Ping、双向 Tx/Rx MCS & 双 SNR、A-MPDU 聚合率与多天线链 `CTL0..3` SNR、频谱底噪/PHY 错帧/RTS 隐藏节点统计、双向五元组 Datapath 会话精确列宽解析与噪音剥离、`aaa cluster essid`、`user-table standby`、`datapath cluster/tunnel heartbeat`、`arm history` & `arm rf-summary`、`bss-config` & `bss-stats`、`ap association (phy vs phy_cap)`、`datapath user`、`arp` |
| `analyze.py` | **v4.0.1 6 维因果归因引擎**：链路预算对称性、终端网卡能力 vs VAP 特性对账、Cluster 主备锚点与心跳审计、采样前 15 分钟掉线回溯、DTIM 省电延迟消歧、频谱四象限细分、认证流水语义解码、卡顿打点闭环验证、因果链消歧与 Aruba 专家处方生成 |
| `report.py` | 交付物生成：多 sheet Excel（优先 `openpyxl`，**无第三方库时自动回退纯标准库 OpenXML `.xlsx` 引擎**）+ Aruba Central 浅色风格单文件自包含 HTML（含因果链、处方表与上下行双 MCS 图） |
| `app/` | macOS / Windows 桌面与 Web 工作台（`server.py` 支持实时取证与 **`/api/import` 离线 JSON 一键导入复盘**） |
| `tests/` | `test_regression.py`：34 项安全边界、AOS 8.13 大集群真机报文结构、射频物理、DTIM 省电消歧、双向会话黑洞、Cluster 双平面与因果链回归测试 |
| `缺陷清单.md` | **P0 ×4 / P1 ×9 / P2 ×4 全量缺陷审计单**（真机校验 + 802.11/AOS8 专家复核，含位置、现状证据、专家修正与修复方案） |
| `FIX_NOTES.md` | **v4.0.1 逐条修复说明与修复前后实测对照**（PHY Events 拆分、CCA 三分法、四张 system-status 表、真机追修复盘） |

Python 依赖：**100% 纯标准库即可完整运行（含 `.xlsx` 与 `.html` 导出）**；若安装 `openpyxl` 则自动启用增强表格样式。

## 桌面 App 快速使用（推荐）

1. 启动 App：`open app/build/空口归因.app`（或本地调试：`python3 app/server.py --port 8765`）。
   Windows：从 [Releases](https://github.com/maxiaoleking/user-wireless-analyzer/releases) 下载 `AirtimeAnalyzer-4.0.1-Win10-x64.zip` 解压后双击 `空口归因.exe`（或 `启动空口归因.vbs`）。
   macOS 发布包为 `AirtimeAnalyzer-4.0.1.dmg`（本仓库 `app/build.sh` 本地产物文件名为 `空口归因-4.0.1.dmg`，同一内容；GitHub Release 资产名统一为 ASCII）。
2. **现场实时取证**：填写「故障终端 MAC」和/或「指定 AP 名称」、任一或全部 AC IP、只读账号密码，点击**「开始一键 6 维因果取证」**。
3. **离线 JSON 导入复盘**：在新建页点击**「选择 JSON 文件导入分析…」**，无需连接控制器即可对异地采集的 `collect_*.json` / `offline_evidence.json` 运行 v4.0.1 因果分析并导出 Excel / HTML 报告。
4. 采集中可随时点击**「★ 标记此刻游戏卡顿」**做打点闭环验证（引擎自动判定该瞬间是命中空口微突发/丢包还是实证排除无线侧）。

## CLI 快速开始

```bash
PY=python3

# 1) Cluster 自动发现 + UAC/AAC 双平面定位
$PY locate.py --hosts <任一或多台AC_IP> --user <只读账号> --password "$PASS" \
    --mac <故障MAC> --outdir raw --json out/locate.json

# 2) 双平面多轮 6 维全量采集（--host 填 AAC collect_host，--user-host 填 UAC uac_host）
$PY collect.py --host <AAC_IP> --user <只读账号> --password "$PASS" \
    collect --ap <AP名> --rounds 12 --interval 6 --max-stations 15 \
    --tag case1 --outdir raw --victim-mac <故障MAC> --user-host <UAC_IP>

# 3) 6 维因果归因分析 + Excel/HTML 交付物
$PY analyze.py --input raw/collect_case1.json --json out/analysis_case1.json
$PY report.py --analysis out/analysis_case1.json \
    --xlsx out/报告.xlsx --html out/报告.html

# 4) 运行全栈回归测试
$PY tests/test_regression.py
```

## 支持版本矩阵与数据边界

- **支持平台**：ArubaOS 8.x（MD / Mobility Conductor 架构集群、VMC 与独立 AC，完整兼容 8.6–8.13+ LSR）。
- **发布包**：`v4.0.1` Release 资产 `AirtimeAnalyzer-4.0.1.dmg`（macOS 11+ universal，89,631,667 B，sha256 `8142be16…9cb762`）与 `AirtimeAnalyzer-4.0.1-Win10-x64.zip`（Windows 10/11 x64，12,311,398 B，sha256 `c6b1affc…69be8`）。
- **数据边界**：仓库不含任何真实采集数据（`raw/`、`out/`、`app/build/` 均在 `.gitignore` 中）；运行时密码仅驻留任务内存，结束即清空。

## License

[MIT](LICENSE) © 2026 Leo Ma
