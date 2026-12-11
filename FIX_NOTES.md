# Fix Notes — user-wireless-analyzer (v4.0.1 · 2026-12-11)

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

---

## 四、验证结果

1. **自动化回归测试**：`python3 tests/test_regression.py` — **34/34 通过（1 项真机数据集回放用例在无 `raw/` 时自动 skip）**，含覆盖上述全部 P0/P1/P2 修复的回归用例。
2. **真机报文复跑**（现场采集 JSON，AOS 8.13.0.1 / AP-503；原始报文不入库）：

| 观测项 | 修复前 | 修复后 |
| :--- | :--- | :--- |
| 2.4G `phy_err_per_s` | `540.5/s`（混入 PHY Events） | **`22.3/s`**（`phy_events_per_s = 518.2/s` 独立记录） |
| 硬件 CCA 三分法 | 缺失（`interference_peak_pct = None`） | **`CCA(本BSS 8%/他BSS 40%/非Wi-Fi干扰 2%)`** |
| 主结论 & 置信度 | `空口与频谱层异常（CCI）` / `HIGH` | **`[2.4GHz r1 ch11] 空口与频谱层异常（CCI）（注意：另有 4/6 维证据缺失未核验）`** / **`MEDIUM`** |
| 同 AP 5G 对照 | 缺失 | **`5GHz(r0 ch149E 均值 6.5% 正常)`** |
| 处方 | 误推“启用 DFS 扩充 5GHz 容量” | **2.4G 1/6/11 规划 + 禁 40MHz + 引导至 5GHz** |
| ARM 历史 | 误报 4 条（2 天前开机/功率调整） | **0 条误报** |
| 无终端时 `ACCESS` / `POLICY` | 虚假 `OK（已排除）` | 诚实标为 **`UNKNOWN（证据缺失）`** |
