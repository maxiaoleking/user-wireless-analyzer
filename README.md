<div align="center">

# 空口归因 · User Wireless Analyzer `v4.1.5`

**面向 Aruba AOS 8.x 的纯只读单终端无线故障法医取证工作台（CLI + macOS / Windows 桌面 App）**

[![AOS](https://img.shields.io/badge/ArubaOS-8.6%20~%208.13%2B-FF8300?style=flat-square)](https://www.arubanetworks.com/)
[![Security](https://img.shields.io/badge/Mode-Read--Only%20(%5Eshow)-16A34A?style=flat-square)](#安全边界与北极星原则)
[![Architecture](https://img.shields.io/badge/Cluster-UAC%20%2B%20AAC%20Dual--Plane-147D9B?style=flat-square)](#双平面取证架构)
[![Tests](https://img.shields.io/badge/Regression-39%2F39%20Passing-16A34A?style=flat-square)](#验证基线与质量保证)
[![Platform](https://img.shields.io/badge/Platform-macOS%20%7C%20Windows%2010%2F11%20%7C%20CLI-202938?style=flat-square)](#桌面-app-与-cli-快速开始)
[![License](https://img.shields.io/badge/License-MIT-667085?style=flat-square)](LICENSE)

[核心能力](#-核心能力矩阵) · [工作台与报告预览](#-工作台与报告预览) · [双平面与因果架构](#-双平面取证与因果定界架构) · [快速开始](#-桌面-app-与-cli-快速开始) · [发版说明](RELEASE_NOTES.md)

</div>

---

## 🎯 解决什么痛点？（北极星指标）

> **输入一个 Client MAC，在 60–90 秒内通过 Aruba Controller / AP 纯只读 HTTPS REST API（`showcommand` 白名单，零 SSH、零配置下发），精准定位终端故障根因——拒绝数据堆砌，宁可诚实输出 `UNKNOWN` 也绝不臆测根因。**

传统无线排障往往陷入**“指标堆砌 + 因果倒置”**：看到 Ping 抖动就怪 Wi-Fi（实际是 802.11 PowerSave DTIM 休眠），看到会话被拦截 `D` 就查防火墙（实际是 Captive Portal 未登录或 Windows mDNS/NetBIOS 噪音），只连 1 台控制器就把漂移在兄弟 MD 上的在线终端误判离线，甚至把 106 天累计 `0.02%` 的 Cluster 心跳基线误报为 `P0` 断网故障。

**空口归因（user-wireless-analyzer）** 对齐 HPE ArubaOS 8 官方架构、IEEE 802.11 物理层机制与 4,766 AP 超大校园/园区集群实战，把**客户端体验问题精准定界到 6 个独立因果维度**：

1. **接入、认证与门户（ACCESS）**：4-Way / 802.1X / RADIUS / 802.11w PMF 语义解码、Captive Portal 围栏识别、`Bridge/Tunnel` 转发感知、`client-match`/乒乓漫游与结构化 **Roaming Timeline**。
2. **终端射频与链路预算（CLIENT_RF）**：双向 `Tx + Rx MCS 0–13`、**双 SNR 不对称（20MHz ACK SNR vs 宽频 Data Rx SNR）**、重传耗尽真实丢包、`80MHz → 20MHz` 坍塌，以及 `client-stats` 0 字节时**按需触发 `client-info` 驱动层兜底 + 随机 MAC IE OUI 穿透**。
3. **空口与频谱四象限（AIRTIME）**：硬件 CCA 三分法（`our bss / other bss / non-Wi-Fi interference`）、`100ms` 微突发曲线、独立真错帧率（拆分 `Rx PHY Events`）、`OBSS 主副信道错位碰撞 (ACI)` vs `同频争用 (CCI)` vs `多 VAP 空口税`。
4. **AP 硬件与隧道（AP_TUNNEL）**：`system-status` 四张结构化表（有线口 `10/100M` 降速、`POE-AF` 受限供电、GRE MTU 分片、CPU 峰值）+ GRE 窗口增量（指定受害者时自动过滤无关客户端 `+1` 分片噪音）。
5. **Cluster 与策略（POLICY_UPSTREAM）**：UAC / S-UAC 热备同步（`Bucket / User / PTK`）、目标作用域心跳失效率归一化（免疫百日开机 `0.02%` 历史基线）、剥离广播/NetBIOS/mDNS 背景噪音后的真实业务 ACL 阻断与 Role 限速。
6. **上游网络定界（UPSTREAM）**：双向五元组正反配对（`Fwd ≥ 2` 且 `Rev = 0` 且跨首末双快照持续存在 → 实锤 DNS 53 / 业务出口单通黑洞）；已根据生产实网复盘**永久移除运维机 ICMP Ping 探测**，彻底杜绝禁 Ping / 隔离网段导致的 100% 假丢包误报。

---

## 📸 工作台与报告预览

> 下方截图均使用完全脱敏的实验网模拟报文（RFC 5737 `192.0.2.x` / `198.51.100.x` 测试网段），直接渲染自 `v4.1.0` 真实前端与报告引擎。

### 1. Wireless Client Forensics Workbench（单 MAC 入口工作台）
- **单 MAC 主入口**：输入故障终端 MAC 即可自动校验格式并自动定位关联 AP、UAC 与 AAC，无需工程师手动理解 UAC/AAC 分面；高级 AP 约束默认折叠。
- **连接透明与 3 秒预检**：`Aruba Controller Connection` 如实标注 `HTTPS REST API (TCP 4343) · 无 SSH`，凭证仅驻留当次任务内存；点击 `Test Connection` 即刻返回逐项状态（REST、认证、只读权限、Cluster 成员发现、TLS 证书策略）。
- **默认标准取证**：默认选中 `标准取证（12 轮 × 6s）`，明确区分采样窗口与预计总耗时，支持快速 / 深度切换与独立拖拽式 **离线 JSON 复盘**。

![Wireless Client Forensics Workbench](docs/images/workbench-home.png)

### 2. 取证结果工作台：Root Cause + Evidence Chain + Cluster 拓扑 + 终端画像
- **Evidence Chain 事实摘要**：首屏即给出主定界结论、因果链推导（Causal Interpretation）以及 RF / Airtime / Policy 三列关键硬指标。
- **Aruba Cluster Discovery & Client Identity Profile**：直观还原 `UAC / S-UAC / AAC / AP` 拓扑与 `Bucket` 归属；展示厂商（含随机 MAC 穿透识别）、Device Type、Declared/Negotiated/Current 空间流与频宽，以及严格三态 **`Supported` / `Unsupported` / `Unknown`** 的 `802.11k/v/r/w`。
- **可下钻六维状态卡**：统一使用 `PASS / WARNING / FAIL / UNKNOWN`，缺失证据绝不伪装成正常，点击卡片直接跳转到对应原始证据表。

![Forensic Investigation Results](docs/images/workbench-results.png)

### 3. 100ms 空口微突发闭环时间轴 & 双向 Tx/Rx MCS 对照图
- 现场点击 **「★ 标记此刻卡顿」** 后，红线与 1s Channel Busy（青蓝）/ 100ms 微突发峰值（Aruba 橙虚线）精确按轮次时间戳对齐，直观实锤“卡顿瞬间究竟是否发生空口微突发”。
- 左右并列展示**下行 `Tx MCS`（高阶 MCS9 正常）vs 上行 `Rx MCS`（退化至 MCS1 低阶）**，一眼锁定上行链路预算受限或功率不对称。

![AirTime Microburst Timeline and Dual MCS](docs/images/report-timeline-mcs.png)

---

## 🧭 双平面取证与因果定界架构

### 1. Cluster 双平面自动定位与按需兜底流水线

```mermaid
flowchart LR
    A["输入故障 Client MAC"] --> B["种子 MD · show lc-cluster<br/>自动发现全集群节点"]
    B --> C{"双平面权威路由<br/>UAC vs AAC"}
    C -->|"UAC · 用户/会话锚点"| D["show user mac / log<br/>show datapath session / rights<br/>show aaa cluster essid"]
    C -->|"AAC · AP/射频锚点"| E["show ap active / bss-table<br/>radio-stats / client-table / client-stats<br/>trail-info / auth-tracebuf"]
    E --> F{"victim client-stats<br/>是否返回 0 字节?"}
    F -->|"有细粒度数据"| G["双向 MCS + CCA 三分法<br/>+ 窗口增量统计"]
    F -->|"0 字节 / assoc 缺失"| H["按需驱动兜底 ×2 (start/end)<br/>show ap debug client-info"]
    D --> I["6 维因果图 + Evidence Chain"]
    G --> I
    H --> I
    I --> J["Workbench + Excel(.xlsx) + HTML 报告"]
```

### 2. 因果优先级消歧图（Causal Precedence Graph）

当同一现象触发多个维度告警时，引擎按物理因果先后而非简单计数器大小定界：

```mermaid
flowchart TD
    S["多维异常并发"] --> R1{"滞留 logon 门户角色<br/>或触发会话 R 重定向?"}
    R1 -->|"是"| A1["根因: ACCESS (门户未登录)<br/>压制 POLICY 防火墙 D 误报"]
    R1 -->|"否"| R2{"窗口内发生 DFS 雷达<br/>或实时信道切换?"}
    R2 -->|"是"| A2["根因: AIRTIME (实时调频)<br/>解释伴随的断流与重传"]
    R2 -->|"否"| R3{"严重弱信号粘滞 SNR≤16dB<br/>并伴随 Kickout/Deauth?"}
    R3 -->|"是"| A3["根因: CLIENT_RF (弱覆盖粘滞)<br/>排除 ACCESS 认证误判"]
    R3 -->|"否"| R4{"双快照持续零回包<br/>Fwd≥2 & Rev=0?"}
    R4 -->|"是 (且无线无 ISSUE)"| A4["根因: UPSTREAM (DNS/网关黑洞)"]
    R4 -->|"否"| A5["按独立维度最高严重度输出 + 显式标注 UNKNOWN 缺失项"]
```

---

## 📊 核心能力矩阵

| 维度 | 核心采集机制（纯只读 `^show\s+`） | 关键消歧与误报免疫 |
| :--- | :--- | :--- |
| **1. Authentication & Roaming** | `user-table mac log`、`auth-tracebuf`、`trail-info`、`ap association`、`bss-config` | 严格校准 `assoc` MAC 防同 AP 串台；识别 30 分钟内同 AP 跨频段乒乓漫游；不伪造单点日志漫游毫秒数；`Bridge (fm=B)` 免报假性无 IP |
| **2. RF & PHY (+ 驱动兜底)** | `client-table`、`client-stats advanced`；0 字节时按需 `client-info client-mac <MAC>` | 拆分 `20MHz ACK SNR` vs `宽频 Data Rx SNR`；过滤 2×2 AP 天线链 `92`/`0` 哨兵；`Tx Dropped After Retry` 真实丢包；穿透随机隐私 MAC 识别 IE OUI |
| **3. Airtime & Microburst** | `radio-stats advanced`（含硬件 CCA 三分法 + 100ms 微突发）、`monitor ap-list`、`arm history` | 拆分 `Rx PHY Events` 与真实 `CRC/PLCP Err`；`CCA non-Wi-Fi ≥20%` 独立判 `NON_WIFI_L1`；过滤 `YYYY-MM-DD` 旧 ARM 与 `Pruned Intv:` 假雷达；跳过 4,766 AP 全局 `radio-summary` |
| **4. AP Datapath & Hardware** | `ap debug system-status`、`ap debug gre-tun-stats`（首末双快照） | 结构化解析网口降速、`POE-AF`、GRE MTU 探测与 Peak CPU；指定受害者时过滤同 AP 无关终端 `+1` 偶发 IP 分片 |
| **5. Cluster & Policy** | `aaa cluster essid`、`user-table standby`、`datapath cluster/tunnel heartbeat` | 仅聚焦目标 AP 与 Peer UAC 隧道（过滤 2,000+ 无关 AP）；失效率 `<1%` 免疫百日累计心跳基线；剥离 NetBIOS/mDNS/广播噪音 `D` |
| **6. Traffic Path & Upstream** | `datapath session table <Client_IP>`（首末双快照） | 双向五元组正反配对 + 必须跨首末快照持续存在才判 `ISSUE`；单快照瞬态 SYN 降 `WARN`；永久取消 ICMP Ping 消除禁 Ping 误报 |

---

## 🔒 安全边界与北极星原则

- **纯只读 HTTPS REST（TCP 4343）**：所有命令经 [aruba_ro.py](aruba_ro.py) 代码级 `^show\s+`（REST `showcommand`）正则白名单与危险元字符拦截校验，绝不使用 SSH 写通道、绝不下发配置、绝不执行 `write memory`。
- **凭据零落盘**：密码仅驻留当次任务进程内存，任务结束或中止后立即清空；仓库严格 `.gitignore` 真实抓包与产物，不含任何生产环境数据。
- **宁可 `UNKNOWN`，绝不臆测**：当 `client-stats` 0 字节且驱动兜底窗口样本不足、或未指定终端 MAC 时，报告与桌面端如实标注 `UNKNOWN` 与缺失证据，并将主定界置信度收敛为 `MEDIUM / LOW`。

---

## 🚀 桌面 App 与 CLI 快速开始

### 方式一：桌面 App（macOS / Windows 10/11 零依赖推荐）

- 从 [GitHub Releases](https://github.com/maxiaoleking/user-wireless-analyzer/releases) 下载对应平台最新 `v4.1.5` 安装包，或本地一键构建（详细排障与签名说明见 [app/安装说明.md](app/安装说明.md)）：
  - **macOS 11+ (Apple Silicon & Intel Universal)**：`AirtimeAnalyzer-4.1.5.dmg`（本地 `app/build.sh` 产物名：`空口归因-4.1.5.dmg`）
  - **Windows 10/11 x64 便携包**：`AirtimeAnalyzer-4.1.5-Win10-x64.zip`（本地 `app/build_win10.sh` 产物名：`空口归因-4.1.5-Win10-x64.zip`）
- **本地源码直接启动 Web 工作台**：
  ```bash
  python3 app/server.py --port 8765
  ```
- **三种高频用法**：
  1. **连接测试预检**：在右侧 `Aruba Controller Connection` 填写任意 1 台 MD IP 与只读账号密码，点击 `Test Connection`（3 秒内完成 REST 连通性、只读权限、Cluster 节点数与证书检查）。
  2. **单 MAC 一键取证**：首页输入故障终端 MAC，默认选择「标准取证（12 轮 × 6s）」点击开始；故障复现瞬间点 **「★ 标记此刻卡顿」** 做微突发闭环验证。
  3. **离线 JSON 复盘**：点击左侧 **「离线 JSON 复盘」**，直接拖入异地/CLI 采集的 `collect_*.json` 或 `offline_evidence.json`，本地秒级出图与导出 Excel/HTML。

### 方式二：CLI 命令行工具链（100% Python 标准库可运行）

```bash
PY=python3

# 1) Cluster 自动发现 + UAC/AAC 双平面定位
$PY locate.py --hosts <任一或多台AC_IP> --user <只读账号> --password "$PASS" \
    --mac <故障MAC> --outdir raw --json out/locate.json

# 2) 双平面多轮 6 维采集（--host 填 AAC collect_host，--user-host 填 UAC uac_host）
$PY collect.py --host <AAC_IP> --user <只读账号> --password "$PASS" \
    collect --ap <AP名> --rounds 12 --interval 6 --max-stations 15 \
    --tag case1 --outdir raw --victim-mac <故障MAC> --user-host <UAC_IP>

# 3) 6 维因果归因分析 + Excel(.xlsx) / 单文件自包含 HTML 导出
$PY analyze.py --input raw/collect_case1.json --json out/analysis_case1.json
$PY report.py --analysis out/analysis_case1.json \
    --xlsx out/报告.xlsx --html out/报告.html
```

---

## 📁 目录结构与文档索引

| 文件 / 目录 | 说明 |
| :--- | :--- |
| [aruba_ro.py](aruba_ro.py) | Aruba HTTPS REST 只读客户端与 `ArubaSessionPool`（`^show\s+` 白名单、会话续期、`ArubaAuthError`/`ArubaCommandError` 分离） |
| [locate.py](locate.py) | Cluster 自动发现 + UAC/AAC 双平面定位 + `Bridge/Tunnel` 转发感知 + 多 AC 离线历史取证 |
| [collect.py](collect.py) | UAC + S-UAC + AAC 采集器（含按需 `show ap debug client-info` 驱动层兜底与目标作用域心跳过滤） |
| [analyze.py](analyze.py) | `v4.1.5` 6 维因果归因引擎（`NO_CONFIRMED_ROOT_CAUSE`、管理面流量全链路过滤、`Y(No-SYN)` 零包清洗、8×/5×5s Datapath 增量、CCI/ACI 子信道集合分类、漫游镜像去重） |
| [report.py](report.py) | 多 Sheet Excel（内置标准库 OpenXML 兜底，无 `openpyxl` 亦可生成）+ 自包含单文件 HTML 报告生成器 |
| [app/](app/) | `server.py`（含 `/api/test-connection`、`/api/import`）+ `web/`（Wireless Forensics Workbench）+ macOS Swift `WKWebView` 原生壳 + Win10 打包脚本 |
| [tests/test_regression.py](tests/test_regression.py) | 自动化回归测试套件（安全边界、AOS 8.13 大集群真机结构、4,766 AP 降噪、`client-info` 兜底、接口与报告导出） |
| [RELEASE_NOTES.md](RELEASE_NOTES.md) | `v4.1.5` 发版说明（含与历史版本差异总览） |
| [USER_GUIDE.md](USER_GUIDE.md) | `v4.1.5` 完整用户使用手册（安装、采样、反误报规则、产物说明与 FAQ） |
| [FIX_NOTES.md](FIX_NOTES.md) | 逐条问题修复清单与生产大网（脱敏） / Lab 前后对照 |
| [使用手册.md](使用手册.md) | 全量只读 CLI 清单、6 维判据与操作手册 |
| [缺陷清单.md](缺陷清单.md) | 历史 P0/P1/P2 全量缺陷审计单 |

---

## ✅ 验证基线与质量保证

```bash
python3 tests/test_regression.py
```

- **测试结果**：**45/45 项核心用例通过**（共 46 项，其中 1 项本地 `raw/` 实网目录回放用例在开源仓库无数据时自动 skip），已覆盖 `^show\s+` 安全拦截、AOS 8.10/8.13 真实报文、有线口活跃链路纠偏、Datapath 增量与管理面过滤、`RawShowRecorder`、CCI 同信道块分类与漫游镜像去重。
- **支持平台**：ArubaOS 8.x（MD / Mobility Conductor 集群、VMC 与独立 AC，兼容 AOS 8.6–8.13+）。
- **构建产物（`v4.1.5`）**：
  - `AirtimeAnalyzer-4.1.5.dmg`（macOS 11+ universal，87,668,692 B，sha256 `327edc10…7ec92d`）
  - `AirtimeAnalyzer-4.1.5-Win10-x64.zip`（Windows 10/11 x64，12,349,413 B，sha256 `8d0034dc…1ed85e`）

## License

[MIT](LICENSE) © 2026 Leo Ma
