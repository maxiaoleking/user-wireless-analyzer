# Aruba 无线全栈 6 维取证工具链（user-wireless-analyzer v3.1.0）

面向 Aruba AOS 8.x 控制器（无需 MM 地址）的**纯只读**无线故障取证与 **6 维全栈实证定界**工具链（CLI + macOS / Windows 10 桌面 App）。对齐 HPE ArubaOS 8 官方 CLI 排障手册与一线实战体系，聚焦回答：

> 某终端在 Aruba 无线环境中出现**游戏卡顿、高延迟抖动、掉线或无法连接**，问题究竟出在 **1. 接入与认证（L2/L3 分离、AAA、Kickout）、2. 终端射频与端到端延迟（双路 Ping RTT/抖动/丢包、MCS 窗口降速、上下行重传）、3. 空口微突发与干扰（Channel Busy 均值/P95、100ms 微突发、DFS 雷达、2.4G/5G 同频）、4. AP 硬件与隧道（GRE 窗口增量、有线口协商）、5. Cluster 与策略防火墙（ACL D 持续拦截、VLAN 探针、Role 限速），还是 6. 上游网络（No-SYN Y 持续会话 + 有线基线）**？

**代码级强制只读 `^show\s+` 白名单，零配置下发，绝不执行 `write memory`。**

## 目录结构

| 文件 | 作用 |
| :--- | :--- |
| `aruba_ro.py` | Aruba REST **只读**客户端：4343/443 端口自适应、结构化 JSON 解析（`_meta` 驱动 + 空响应/幽灵行守卫） |
| `locate.py` | **L2+L3 双表 MAC→AP 定位 + 多 AC 离线历史取证**：对比 `show station-table` 与 `show user-table` 自动识别 `L2_ONLY_NO_IP`（DHCP/L3 实锤）、cluster UAC/AAC 路由、`resolve_ap_host()`、`offline_evidence()`（含 `user-table mac log`、`aaa server-group`、`lc-cluster`） |
| `collect.py` | **全栈 6 维只读采集器**：多轮差分采集、高密 AP 聚焦采样（`--max-stations`）、卡顿打点与中止、2.4G/5G 同频扫描、`show clock` 校时、`datapath session table`（提取 `D`/`Y` 标志）、`user-table mac log`、`aaa server-group`、`lc-cluster`（成员与 VLAN 探针）、`ap debug client-kickout-logs` / `radar-logs` / `gre-tun-stats` / `system-status`、`ap remote debug association-failure`、`auth-tracebuf` 降级、`blacklist-clients`、`show rights` |
| `analyze.py` | **6 维全栈实证分析引擎**：逐轮正向差分（防重连归零）、MCS 0–11 速率降速画像、AP EIRP >21 dBm 功率非对称告警、100ms 微突发与 DFS 雷达、Datapath `D`/`Y` 合并定界、WMM/省电超时、上/下行重传率（50 包门限）、2.4G+5G 同频邻居（兼容 LAA BSSID）、卡顿打点对齐、离线与 24h 历史 AP 合并、MM 手工指引 |
| `report.py` | 交付物生成：多 sheet Excel（含 `会话与上游(D-Y)`、MCS 与 EIRP 列）+ Aruba Central 浅色风格单文件自包含 HTML（6 维健康矩阵 + MCS 分布柱状图） |
| `app/` | macOS 桌面应用（`server.py` + Aruba Central 浅色风格 Web UI 6 维矩阵与 6 Tab 下钻 + Swift 原生窗口壳 + `build.sh`） |
| `raw/` / `out/` | 原始采集落盘与历史实测分析产物 |

Python 依赖：**仅标准库**（`report.py` 的 Excel 需 `openpyxl`）。

## 桌面 App 快速使用（推荐）

桌面端采用**单一入口、一键全量取证**（无模式三选一、无中间确认停顿），配色参照新版 HPE Aruba Networking Central 浅色风格：

1. 启动已构建的 App：`open app/build/空口归因.app`（或本地浏览器调试：`/usr/local/bin/python3 app/server.py --port 8765`）。
   Windows：解压 `空口归因-3.1.0-Win10-x64.zip` 后双击根目录 `空口归因.exe`（或 `启动空口归因.vbs`）。
2. 填写「故障终端 MAC」和/或「指定 AP 名称」、AC IP（支持多台 cluster）、只读账号密码，点击**「开始一键 6 维取证」**：
   - **MAC 在线（含 `L2_ONLY_NO_IP`）**：自动定位 UAC/AAC → 同步启动后台双路 Ping（AC 有线基线 vs 终端无线）→ 多轮采集 6 维证据 → 输出 6 维健康矩阵与 6 Tab 报告。
   - **MAC 离线**：自动跨 AC 拉取 `trail-info` / `user-log` / 降级 `auth-tracebuf` / 黑名单 / AAA / Cluster 健康；若 24h 内有历史关联 AP（或用户填了 AP 名），自动补采该 AP 空口基线并合并出报告。
   - **仅填 AP 名**：直接执行该 AP 全量空口与硬件/隧道体检。
3. 采集中可随时点击**「★ 标记此刻游戏卡顿」**打点对齐微突发与 Ping RTT 时间轴，或点击**「中止采集」**用已采轮次出报告。
4. 重新打包分发镜像：`bash app/build.sh`（macOS）与 `bash app/build_win10.sh`（Windows 10/11 x64）。

## CLI 快速开始

```bash
PY=/usr/local/bin/python3

# 1) L2+L3 双表 MAC -> AP 定位（单 AC 或 cluster 逗号分隔）
$PY locate.py --hosts <AC1>,<AC2> --user <只读账号> --password "$PASS" \
    --mac <故障MAC> --outdir raw --json out/locate.json

# 2) 多轮 6 维全量采集（--host 填 locate 输出的 collect_host，--user-host 填 UAC）
$PY collect.py --host <collect_host> --user <只读账号> --password "$PASS" \
    collect --ap <AP名> --rounds 12 --interval 6 --max-stations 15 \
    --tag case1 --outdir raw --victim-mac <故障MAC> --user-host <UAC_IP>

# 3) 6 维全栈定界分析 + 交付物
$PY analyze.py --input raw/collect_case1.json --json out/analysis_case1.json
$PY report.py --analysis out/analysis_case1.json \
    --xlsx out/报告.xlsx --html out/报告.html
```

## v3.1.0 专家级加固与射频物理升级

1. **三级证据体系（强证据 / 疑似异常 / 已排除 / 证据缺失）**：收紧单点推测——`L2_ONLY_NO_IP`、单次快照 Datapath `D`/`Y`、单次 Deauth/漫游均降级为「疑似异常」并附复核指引；仅多证据交叉或首末快照持续命中时升格为「强证据」。
2. **双路 Ping 端到端延迟/抖动/丢包实测**：采样期间后台每 2s 并发探测 `AC IP`（有线基线）与 `终端 IP`（无线端到端），计算 `无线附加 P95 延迟 / 抖动 / 丢包` 并自动识别禁 Ping（ICMP 无响应），同时将延迟尖峰对齐至玩家卡顿打点时间轴。
3. **射频物理与空口数学纠偏**：移除独立 `EIRP > 21 dBm` 与 `2.4GHz 关联` 误报；严禁累计 MCS 分布触发告警（仅基于窗口增量且样本 ≥50 帧）；废弃 `Channel Busy - 本AP空口` 异量纲减法，改为并列呈现 `Busy 均值/P95/最大`、`100ms 微突发` 与 `本 AP 数据空口%` 做方向性归因；GRE 隧道改为首末窗口增量对比。
4. **代码级安全边界与版本溯源**：`ArubaClient.run()` 强制执行 `^show\s+` 白名单与参数注入校验；新增可选严格 TLS 校验开关（`--verify-tls`）；任务 `finally` 强制清零内存密码；报告首页自动采集并展示 `show version`（AC 型号 / AOS 版本）与命令成功率。

## 支持版本矩阵

| 平台 / 版本 | 支持状态 | 说明 |
| :--- | :--- | :--- |
| **ArubaOS 8.x（MD / Standalone AC）** | 已实测支持 | 已在 Aruba7008 / AOS 8.10.0.16 LSR 全量验证，兼容主流 8.6–8.12 |
| **Aruba Instant (IAP) / AOS 10 / Central** | 暂不支持 | REST 端点与 `show` 表结构不同，暂未适配 |

详细命令清单、环境铁律与故障排查见 `使用手册.md` 与 `app/安装说明.md`。

## 数据边界（重要）

- 本仓库**不含任何真实采集数据**：`raw/`（原始采集 JSON）、`out/`（分析结果与报告）、`app/build/`（构建产物）全部列在 `.gitignore` 中，不进入版本历史。
- 源码中出现的一切 IP / MAC 均为**文档占位符**：`10.0.0.x`、`aa:bb:cc:dd:ee:ff`，与任何真实环境无关。
- 凭证不落盘：运行时填写的只读账号密码仅驻留任务内存，任务结束即清空。

## 自行构建

```bash
# macOS 通用包（arm64 + x86_64 自包含 Python 3.12 + openpyxl），产出 .app 与 .dmg
# 依赖：Xcode Command Line Tools（swiftc / lipo / iconutil）、hdiutil
bash app/build.sh
#   → app/build/空口归因.app
#   → app/build/空口归因-3.1.0.dmg

# Windows 10/11 x64 零依赖绿色包，产出 ZIP（内含官方嵌入式 Python 3.12 + openpyxl）
bash app/build_win10.sh
#   → app/build/空口归因-3.1.0-Win10-x64.zip

# 运行全栈回归测试
python3 tests/test_regression.py
#   可选：若 PATH 中存在 mingw-w64 或 llvm-mingw（x86_64-w64-mingw32-clang/gcc），
#         脚本会自动额外编译单文件 GUI 启动器「空口归因.exe」（无控制台、不依赖 VBS）。
#         未安装时自动跳过，仅保留 VBS/BAT 启动器，不影响功能。
```

> `app/build/pydeps` 需先准备 `openpyxl`（架构无关）：
> `python3 -m pip install --target app/build/pydeps "openpyxl>=3.1"`

## 分发

预构建包发布在 GitHub Releases（`.dmg` 与 Windows `.zip`），不进入 git 历史。

## License

[MIT](LICENSE) © 2026 Leo Ma
