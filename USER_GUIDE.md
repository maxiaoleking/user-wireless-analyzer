# 空口归因（user-wireless-analyzer）用户使用手册 · v4.1.5

> 面向 **Aruba AOS 8.x** 控制器（Standalone / Cluster，**无需 MM 地址**）的纯只读无线故障因果取证工具。
> 回答的不是「无线有没有问题」，而是**证据支持哪一层、哪些还只是观察项、哪些数据缺失**。

---

## 1. 安全边界（不可协商）

- **全程只读**：`aruba_ro.py` 的 `ArubaClient.run()` 内置 **`^show\s+` 代码级白名单**与命令注入字符拦截，拒绝一切配置、重启、`write memory` 类命令。
- **零业务中断**：仅通过控制器 HTTPS REST（自适应 `4343` / `443` 端口）调用 `showcommand`，不修改任何设备状态。
- **凭证不落盘**：密码仅驻留当前任务内存，任务结束（含异常/中止）在 `finally` 块清零；`raw/` 与 `collect_run.json` 不含密码。
- **数据本地留存**：每次任务的所有产物保存在本机应用数据目录（macOS：`~/Library/Application Support/AirtimeAnalyzer/runs/<task_id>/`）。

---

## 2. 安装与启动

### 2.1 macOS（Apple Silicon / Intel Universal）

- 安装包：`app/build/空口归因-4.1.5.dmg`（或直接使用 `app/build/空口归因.app`）。
- 打开 DMG 将 `空口归因.app` 拖入 `Applications`，首次启动如遇未公证提示，在「系统设置 → 隐私与安全性」点击「仍要打开」。
- 包内已自包含 Python 3.12（arm64 + x86_64）与 `openpyxl`，目标机**无需联网、无需安装 Python**。

### 2.2 Windows 10 / 11 (x64)

- 便携包：`app/build/空口归因-4.1.5-Win10-x64.zip`。
- 解压后双击 **`空口归因.exe`**（无控制台 GUI 启动器）或 `启动空口归因.vbs`，无需管理员权限、无需安装 Python。

### 2.3 CLI 命令行模式

```bash
# 1) 定位终端所属 UAC / AAC
python3 locate.py --hosts 192.0.2.10 --user admin --password '<pwd>' --mac aa:bb:cc:dd:ee:ff

# 2) 多轮全量只读采集（自动保存全部原始 show 响应到 <outdir>/raw/）
python3 collect.py collect --host 192.0.2.10 --user admin --password '<pwd>' \
  --ap ap-test-01 --victim-mac aa:bb:cc:dd:ee:ff --rounds 12 --interval 6 --outdir ./out/run1

# 3) 6 维因果分析 + 生成报告
python3 analyze.py ./out/run1/collect_run.json --out ./out/run1/analysis.json
python3 report.py ./out/run1/analysis.json --html ./out/run1/report.html --xlsx ./out/run1/report.xlsx
```

---

## 3. 三个使用入口

1. **故障终端 MAC 入口（推荐）**：填写任意集群 AC IP、只读账号/密码及终端 MAC。工具自动发现 Cluster 兄弟节点，分离 **UAC**（用户面）与 **AAC**（射频面），执行全量采集与 6 维分析。
2. **AP 体检入口**：仅填 AP 名称，执行该 AP 的空口、底噪、邻居、硬件、有线口协商与隧道体检。
3. **离线 JSON 复盘**：在 Web 界面导入异网采集的 `collect_run.json`，无需再次登录控制器即可重新分析并导出 HTML/Excel 报告。

---

## 4. 采集内容与原始数据留存

| 采集阶段 | 核心命令/动作 | 说明 |
| --- | --- | --- |
| 跨集群定位 | `show lc-cluster group-membership` / `show user mac` / `show user-table` | 自动识别 Tunnel / Bridge 与 UAC / AAC 分离 |
| AP 硬件与隧道 | `show ap debug system-status` / `show ap debug gre-tun-stats` | 仅评估已协商出有效速率且处于 `RUNNING` 的有线口，过滤未连接口的 `Unknown/Half` 假告警 |
| 射频与微突发 | `show ap debug radio-stats ... advanced` / `show ap monitor ap-list` | 12 轮快照，含 Channel Busy、CCA 三分法、100ms 微突发、底噪与邻居频谱集合 |
| 单终端射频 | `show ap debug client-table` / `client-stats` / 按需 `client-info` 兜底 | 下行 MCS 分布、双向 PHY Rate、双 SNR（ACK/Rx）、重传率、WMM 丢包、链间 SNR |
| **单终端 Datapath（8 次）** | `show datapath session table <IP>` | **`start (1/8)` + 采样轮均匀分布 `6` 次 (`2/8`–`7/8`) + `end (8/8)`**，支持五元组增量分析 |
| **全局 Datapath（5×5s）** | `show datapath session` + `show user-table` | **5 次、间隔 5s** 增量采样，识别全网/同 AP 高流量客户端 Top 20（自动剔除 AC 管理 IP） |
| 原始 `show` 全量落盘 | `RawShowRecorder` | 每次 `show` 完整 JSON 保存到 `<outdir>/raw/NNNN_<host>_<cmd>.json`，索引写入 `raw/index.jsonl`（含 `ok`/`empty`/`error`/`blocked`）；Web UI 支持一键下载 **`raw_show.zip`** |

---

## 5. v4.1.5 核心诊断逻辑与状态语义

### 5.1 诊断结论与徽标语义

| 状态 | 报告徽标 | 含义 |
| --- | --- | --- |
| `ISSUE` | `◆ 强证据` | 存在多证据交叉确认的真实异常 |
| `WARN` | `▲ 疑似异常` | 有异常迹象但缺少完整因果闭环，需进一步核实 |
| `OK` | `● 未见异常` | **当前采样窗口内未观察到异常**（不再误写为“已排除”，因短窗口无法证明历史完全无故障） |
| `UNKNOWN` | `○ 证据缺失` | 数据为空、命令不支持或未采集到有效样本 |
| `NO_CONFIRMED_ROOT_CAUSE` | `主定界` | 无强证据 `ISSUE`、仅存在观察项或候选时，**不强制指认故障域** |

### 5.2 关键消歧与反误报规则（v4.1.x 演进）

- **AP 有线口速率识别**：结合 `ifconfig output for <iface>` 的 `RUNNING` 状态和 `Speed (Mbps) > 0` 校验活跃链路，避免 AOS 8.10 未接线的 `eth1–eth4`（`Unknown/Half`）导致 `eth0: 1000Mbps/Full` 被误报降速。
- **采集器自身管理流量全链路过滤**：当诊断程序运行在目标终端上时，自动剥离发往/来自控制器管理 IP（`host`/`user_host`/`uac_host`）的 `4343`/`443`/`22` 管理面会话，禁止其进入 `bw_policed`、`unanswered`、`nosyn`、`deny`、`business_deny` 与 `top_delta_flows`；`bw_policed` 同时交叉核验 `role_rights.has_bw_contract`。
- **取消上游零回包黑洞误报**：已移除将 `Fwd >= 2, Rev == 0` 直接判定为上游黑洞的逻辑；UDP 单向流量（尤其是同 AP 无线客户端间的 UDP 会话）仅作“单向未回包候选”。
- **`Y(No-SYN)` 严格清洗与降级**：
  1. 剔除 `noise=true`（如 SMB `445`、NetBIOS `137`、mDNS `5353`）与管理面流量；
  2. **真实剥离 `pkts==0 && bytes==0` 的零包占位记录**（单独统计为 `nosyn_zero_placeholder_count`）；
  3. 拆解方向（`LAN→终端` / `终端→WAN` / `WAN→终端`）并比对 `session_delta` 识别正在正常传输字节的中途建流/漫游延续会话；
  4. 无丢包/阻断佐证时仅作 **观察项**，不将 `upstream_net` 升级为 `WARN/疑似异常`。
- **WMM 丢包与天线链 SNR 差值**：
  - WMM 丢包需同时满足绝对量阈值（`VO >= 10` / `VI >= 10` / `BE >= 50`）与丢包率 `>= 1.0%`（或总量 `>= 100`）；像 `VO=2 (0.017%–0.066%)` 仅作观察项，不将 `client_rf` 升级为 `WARN` 或 `ISSUE`。
  - 整体 SNR / PHY Rate / 重传均良好时，天线链间 SNR 差值（`>= 12dB`）仅作观察项。
- **5GHz 80MHz 频谱分类**：占用完全相同的 20MHz 子信道块（如 `149E/80MHz` 与 `153E/80MHz` 同占 `[149,153,157,161]`）归类为 **`cochannel_diff_primary`（同信道块 CCI）**，仅在**部分子信道重叠且主信道落入本 AP 副信道**时才判为 `pri_on_sec_collision` (ACI)。
- **SSID 密度基线**：仅当 `BSSID >= 6` 且信道繁忙度 `>= 25%`（或管理帧空口 `>= 15%`）时告警；低繁忙度下仅作基线信息，**绝不输出 `—%` 占位符参与判断**。
- **漫游 Trail 镜像去重**：按无向 `(timestamp, sorted([src_bssid, dst_bssid]))` 去重，合并同一秒的正反向镜像记录。
- **报告口径透明**：
  - 第 03 节标题诚实标注为 **“下行 MCS、双向 PHY Rate 与双 SNR”**（当前 AOS 未可靠采集上行 MCS 时不虚构）。
  - 第 01 节图表显式标注 **“（12 轮采样 → 11 个差分区间 R1–R11）”**。

---

## 6. 输出产物说明

| 文件 | 说明 |
| --- | --- |
| `collect_run.json` | 完整采集数据（含 `meta`、`snaps`、`datapath_samples`、`global_datapath_samples`、`global_user_map`） |
| `analysis.json` | 6 维因果分析结果、`diagnosis`、`datapath_summary`、`global_datapath_top`、`roaming_chain` |
| `report.html` | 单文件自包含 HTML 报告（零外部依赖） |
| `report.xlsx` | 多 Sheet Excel 报告（无 `openpyxl` 时自动使用标准库 OpenXML 兜底） |
| `raw/` & `raw/index.jsonl` | 每次 `show` 命令的原始完整 JSON 响应与审计索引（含 `ok`/`empty`/`error`/`blocked`） |
| `locate.json` & `locate_raw/` | 跨集群定位过程与原始响应 |
| `log.txt` & `meta.json` | 任务日志与任务元信息（含 `has_raw_show`、`raw_show_count`） |

---

## 7. 验证与构建命令

```bash
# 运行全部回归测试（当前 45 项，无 raw/ 时回放用例自动 skip）
python3 tests/test_regression.py

# 构建 macOS universal App + DMG（产物位于 app/build/）
bash app/build.sh

# 交叉打包 Windows 10/11 x64 ZIP（产物位于 app/build/）
bash app/build_win10.sh
```

---

## 8. 已知边界与注意事项

- **已验证版本**：Aruba 7008（AOS `8.10.0.16`）、Aruba 9240 / VMC（AOS `8.13.0.1`）。**Instant (IAP) / AOS 10 / Central** 未适配。
- **短窗口局限性**：`NO_CONFIRMED_ROOT_CAUSE` / `未见异常` 仅代表本次采样窗口内未捕获到强证据异常，若为偶发故障需在故障复现期间采集或配合业务侧/交换机/防火墙双端抓包。
- **历史日志缺失**：`auth-tracebuf` 无匹配记录或 `kickout-logs` 返回空响应时，工具会保留在 `missing` 中，不能直接排除历史认证或踢出事件。
- **原始审计数据**：`collect_run.json` 保留未过滤的 `bw_policed_samples` 供追溯审计；分析层与报告层均已统一剥离采集器自身 `4343`/`443`/`22` 流量。
