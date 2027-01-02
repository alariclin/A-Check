<div align="center">
  <img src="icon.webp" width="230" alt="A-Check">
  <h1>A-Check</h1>
  <p><b>IP 纯净度与出口质量检测工具</b> — 住宅还是机房、代理/VPN/Tor、风险评分 · 自检本机或查任意 IP</p>
  <p>
    <img src="https://img.shields.io/badge/license-MIT-blue" alt="license">
    <img src="https://img.shields.io/badge/Rust-orange" alt="rust">
    <img src="https://img.shields.io/badge/platform-macOS%20%7C%20Windows%20%7C%20Linux-orange" alt="platform">
  </p>
  <p>
    <a href="README.md">English</a> ·
    <a href="README.zh.md">简体中文</a> ·
    <a href="README.zh-TW.md">繁體中文</a> ·
    <a href="README.ja.md">日本語</a> ·
    <a href="README.ru.md">Русский</a> ·
    <a href="README.fa.md">فارسی</a>
  </p>
</div>

- **多源聚合**：30+ 公开数据源交叉核对，冲突明示不隐藏
- **双模式**：本机自检（流媒体/DNS/测速）或被动查询（不向目标发包）
- **六种语言**，macOS / Windows / Linux，零依赖

---

## 界面预览

主菜单（横幅实时显示系统 / 硬件 / 网络状态，13 项功能四组排布）：

![主菜单](docs/showcase-menu-zh.png)

IP 检测报告（示例输出——对公共 DNS 地址 8.8.8.8 的实际查询）：

![检测报告](docs/showcase-report-zh.png)

IPv6 报告（前缀粒度：地理 / ASN / 类型 / 逐源信誉信号 + 同权重同阈值评分，威胁/声誉按 IPv6 数据源较少校准（前缀级估计））：

![IPv6 报告](docs/showcase-ipv6-zh.png)

本机自检范围选择（自动双栈 / 仅 IPv4 / 仅 IPv6）：

![自检范围选择](docs/showcase-scope-zh.png)

批量节点测速优选：

![批量测速](docs/showcase-batch-zh.png)

## 这是什么

A-Check 是一个单文件 Rust 二进制（`acheck-rs`，零运行时依赖），用于评估一个 IP 地址的**信誉与纯净度**，并检测本机网络的**出口质量**。它向 34 个公开数据源查询并交叉核对，汇总为一份报告。评分均为多源聚合，但单个高危信号仍可改变结论——例如 Scamalytics 欺诈分很高，或命中恶意 IP 名单（强制至少判为轻微风险）；这是刻意设置的安全底线，不是投票。

## 双模式

| 模式 | 用途 | 行为 |
|---|---|---|
| **本机自检（主动）** | 检查你当前的出口 IP 与本机网络 | 检测出口 IP 全量信誉、本机系统/硬件、流媒体实测解锁、DNS 测试与推荐、25 端口连通、多地区测速 |
| **查询任意 IP（被动）** | 买 VPS / 租代理前先查对方 IP 干不干净 | 只调用公开情报接口，**不向目标 IP 发送任何数据包** |

## 报告结构

被动报告按编号章节输出：

- **[1] 基础信息** — 归属地、ISP / 组织、AS 号；**IP 类型属性**（机房 / 住宅 / 移动 / 代理 / VPN / Tor 等多源标记）；**地理位置组**（国家码徽章打头：位置、时区、坐标、地图链接、经纬度反查识别、多源位置对比——每个不同结论单独一行且都带标题）；主动模式附本机系统信息
- **[2] 风险因子** — 代理 / VPN / Tor / 服务器 / 黑名单 / 恶意记录 六个因子逐个给出「命中源占比」进度条，一眼看清哪些源把该 IP 判为风险
- **[3] 欺诈与维度评分** — 欺诈评分、威胁行为、历史声誉、平台兼容、综合评分逐项成条，末行给出**纯净度**与风险等级（综合评分越低，IP 越干净）
- **[4] 流媒体与平台可用性** — 本机自检为**实测**解锁结果；查任意 IP 时为基于信誉信号的**推测**（明确标注置信度）
- **[5] DNS 服务器推荐** — 按 IP 归属地推荐就近 DNS（被动模式）
- **[6] 数据完整度与置信度** — 本次实际拿到多少源的数据、核心源是否齐全，据此给出置信度，数据不足时会在报告中如实标注

上列为 IPv4 被动报告（[1]–[6]；IP 类型属性是 [1] 的无编号子节，[4] 在被动模式只有推测，流媒体实测属于本机自检）。IPv6 被动报告更短：[1] 基础信息、[2] 风险因子、[3] 逐源信誉信号、[4] 欺诈与维度评分、[5] 数据完整度——无流媒体推测、无 DNS 推荐。

自检模式同样按编号输出：IPv4 为 **[1]–[7]**（流媒体实测 [4]、完整 DNS 测试（26 个 UDP / 15 个 DoH / 12 个 DoT，带延迟排名与最快推荐）与推荐 [5]、测速 [6]、25 端口与 DNSBL 检测 [7]）；检测到 IPv6 出口时，其后是双栈判定 [8] 与完整的 IPv6 章节 **[9]–[16]**（含逐源信誉信号的 IPv6 报告、IPv6 流媒体、IPv6 DNS 测试（UDP / DoH / DoT，带最快推荐）、IPv6 测速与 25 端口/DNSBL 检测），并对比双出口给出泄漏判定；完整度收尾：IPv4 [17]、IPv6 [18]。

## 主菜单 13 项功能

| # | 功能 | 说明 |
|---|---|---|
| 1 | 本机自检 (出口 IP 全检) | 主动模式全量检测；有 IPv6 出口时双栈检测 |
| 2 | 查询任意 IP | 输入公网 IPv4 或 IPv6 出被动报告，查完自动返回主菜单 |
| 3 | 流媒体解锁检测 | 单独实测 18 个平台的解锁状态 |
| 4 | 系统信息与 IO 测试 | 系统 / CPU / 内存 / 磁盘信息与磁盘读写测速 |
| 5 | 切换语言 / Language | 简体中文 / 繁體中文 / English / 日本語 / Русский / فارسی |
| 6 | 检查更新 | 对比 GitHub 最新 Release 提示新版本 |
| 7 | 代理诊断 (SOCKS5) | 六步：握手 → 代理出口 IP → 出口信誉 → DNS 出口一致性 → TCP 延迟 → 经代理吞吐（5 个地区枢纽取最快） |
| 8 | DNS 出口一致性检测 | 对比系统解析器出口 ASN 与直连出口 ASN（仅 DNS 出口一致性；不测代理内 DNS、UDP、IPv6 或 WebRTC）。WebRTC/DNS 泄漏检测请用浏览器工具复核。 |
| 9 | TCP 延迟测试 | 对任意 host:port 测延迟 / 抖动 / 丢包（min / avg / max） |
| 10 | 评分规则说明 | 评分维度、扣分项与等级划分的完整说明 |
| 11 | 批量节点测速优选 | 粘贴多个 host:port 或 SOCKS5 代理，并发测延迟与可用性，排名输出、最优标绿，并对最优代理实测下载吞吐 |
| 12 | 网络测速（多地区） | 28 个地区节点下载测速表（多连接峰值口径） |
| 13 | 管理命令入口 | 安装 / 查看 / 改名 / 移除 `acheck` / `ac` 命令入口（`--shortcut`，`--names` / `--old-name` / `--new-name`） |

流媒体实测覆盖 18 个平台：AI（ChatGPT / Gemini / Claude / Grok / DeepSeek / GitHub）、视频（TikTok / Disney+ / Netflix / YouTube / Amazon Prime Video / Apple TV+）、社交及其他（Facebook / Instagram / Reddit / X / WhatsApp / Line），仅当平台直接认可出口 IP 时才报原生解锁；DNS 解锁与合法多 PoP GeoDNS 无法区分时报未知，绝不下 DNS 解锁结论。

- Linux musl 静态版同样可在 Debian 10 等旧发行版上运行；所有平台均无需 Python 或其他运行时。

## 快速开始

从 [Releases](https://github.com/alariclin/A-Check/releases) 下载对应系统的压缩包，解压后运行启动器：

- **macOS**：双击 `run.command`（或终端 `bash run.command`）
- **Windows**：双击 `run.bat`
- **Linux / VPS**：`bash run.sh`
- **macOS（Homebrew）**：`brew tap alariclin/a-check https://github.com/alariclin/A-Check && brew trust alariclin/a-check && brew install a-check`

**一键运行**（复制粘贴即可，自动下载当前发布包并启动）：

macOS (Apple Silicon):
```
curl -fsSL https://github.com/alariclin/A-Check/releases/download/v4.17.16/A-Check-v4.17.16-mac-arm64.zip -o acheck.zip && unzip -q -o acheck.zip && cd acheck-mac-arm64 && chmod +x acheck-rs run.command && bash run.command
```

macOS (Intel):
```
curl -fsSL https://github.com/alariclin/A-Check/releases/download/v4.17.16/A-Check-v4.17.16-mac-x64.zip -o acheck.zip && unzip -q -o acheck.zip && cd acheck-mac-x64 && chmod +x acheck-rs run.command && bash run.command
```

macOS 应用（通用二进制，双击运行）：
```
curl -fsSL https://github.com/alariclin/A-Check/releases/download/v4.17.16/A-Check-v4.17.16-mac-app.zip -o acheck-app.zip && ditto -x -k acheck-app.zip . && open A-Check.app
```

Linux / VPS (x64):
```
curl -fsSL https://github.com/alariclin/A-Check/releases/download/v4.17.16/A-Check-v4.17.16-linux-x64.zip -o acheck.zip && unzip -q -o acheck.zip && cd acheck-linux-x64 && chmod +x acheck-rs run.sh && bash run.sh
```

Linux / VPS (arm64):
```
curl -fsSL https://github.com/alariclin/A-Check/releases/download/v4.17.16/A-Check-v4.17.16-linux-arm64.zip -o acheck.zip && unzip -q -o acheck.zip && cd acheck-linux-arm64 && chmod +x acheck-rs run.sh && bash run.sh
```

Windows（PowerShell 5.1+）：
```
Invoke-WebRequest https://github.com/alariclin/A-Check/releases/download/v4.17.16/A-Check-v4.17.16-windows-x64.zip -OutFile acheck.zip; Expand-Archive acheck.zip -DestinationPath . -Force; cd acheck-windows-x64; .\run.bat
```

也可以直接运行二进制本体：

```
./acheck-rs            # 进入交互菜单
./acheck-rs 8.8.8.8    # 直接查一个 IP
```

## 命令行用法

```
./acheck-rs [IP] [选项]
```

| 选项 | 说明 |
|---|---|
| `IP` | 被动查询指定公网 IP（支持 IPv4/IPv6） |
| `--active` | 主动模式：本机出口全量自检 |
| `--ipv4-only` | 配合 `--active`：只测 IPv4（跳过 IPv6） |
| `--ipv6-only` | 配合 `--active`：只测 IPv6 |
| `--proxy HOST:PORT` | 代理诊断（可配 `--proxy-user` / `--proxy-pass`） |
| `--proxy-pass-env NAME` | 代理诊断；从环境变量 NAME 读取代理密码，而非命令行（避免 shell 历史/进程列表暴露） |
| `--batch 列表` | 批量节点测速优选（逗号分隔 host:port 或 socks5:// 代理） |
| `--speed` | 多地区测速表 |
| `--no-speed` | 配合 `--active`：跳过网速测试（交互自检默认先询问） |
| `--with-speed` | 配合 `--active`：强制进行网速测试（交互自检默认先询问） |
| `--shortcut install/status/change/remove` | 管理命令入口（安装时加 `--names`，改名时加 `--old-name` / `--new-name`；`--system` 为系统级位置） |
| `--accept-ac-risk` | 接受 ac 已知命名风险 (非交互安装 ac 时必填) |
| `--explain` | 输出评分规则说明 |
| `--json` | 以 JSON 输出（可与 IP / --active / --proxy / --speed / --batch / --explain 组合；--shortcut 仅 status 支持） |
| `--geo-update` | 强制同步刷新一次离线 Geo 数据 |
| `--no-geo-update` | 禁用离线 Geo 数据自动更新 |
| `-h` / `--help` | 显示帮助 |
| `--zh / --zh-tw / --en / --ja / --ru / --fa` | 指定输出语言 |

### 面向脚本与 AI 代理的 JSON 输出

`acheck-rs --json <IP>` 输出一个 JSON 对象，schema v1。顶级键： `schema_version`, `tool_version`, `ip`, `ip_version`, `profile`, `sources` （逐源原始结果）, `scores`, `completeness`, `verdict` （本地化显示文本）, `verdict_code` （稳定枚举： `insufficient` | `strong_signal` | `clean` | `low` | `medium` | `high`), `summary`, `strong_signal`, `assessment`, `ts`. 优先使用 `summary` — `combined_risk` （越低越干净）, `cleanliness` (= 100 − combined_risk), `verdict_code`, `ip_type` (`residential` | `datacenter` | `unknown`), `native`, `operator` （代理/VPN 运营商归属）, `attribution_conflict`, `certainty`, `confidence`, `completeness_pct`, `sources_ok`/`sources_total` — 不要解析本地化的 `verdict` 字符串。数据稀薄时给出 `verdict_code: "insufficient"`, 绝不误报 "clean"。当 `verdict_code` 为 `insufficient` 时，`summary.combined_risk` 与 `summary.cleanliness` 为 `null`（未知不等于干净），且 `assessment.uncertain` 为 `true`。 退出码：0 = 至少一个数据源有响应，1 = IP 无效/非公网或全部数据源失败（仍输出 JSON），2 = 用法冲突，或交互菜单无 TTY。另见 [`llms.txt`](llms.txt).

## 数据来源

多源聚合、逐源署名，主要包括：

计数：共 34 个启用数据源（注册 35 个；ip-api.com 因免费端点仅 HTTP 已禁用）。IPv4 完整度分母为 33（GreyNoise 不计入分母）；IPv6 子集 26 个。

- **地理与归属**：ipwho.is、ipwhois.app、ipinfo.io、FreeIPAPI、ipapi.is、ip.guide、GeoJS、DB-IP、RIPEstat、iplocate.io、ipquery.io、ipapi.co、2ip.io、HackerTarget、country.is、RDAP、PTR/FCrDNS 反查
- **信誉与欺诈**：Scamalytics、proxycheck.io、Shodan InternetDB、GreyNoise、SANS ISC、StopForumSpam、urlscan.io、AlienVault OTX、blocklist.de, Blackbox (beta)
- **离线地理兜底**：IP Geolocation by DB-IP (https://db-ip.com)，仅用于补全在线结果缺失的国家代码或 ASN，不覆盖已有值。备用源为 RIR delegated 统计（APNIC、RIPE NCC、ARIN、AFRINIC、LACNIC）。
- **威胁与名单**：Spamhaus DROP、Feodo Tracker、Emerging Threats、Tor 出口节点名单、IPsum、X4BNet VPN ranges, X4BNet Datacenter Ranges

因子与分数均为多源聚合，只有一个刻意的例外：单个高危信号（Scamalytics 欺诈分很高，或命中恶意名单）可凭一己之力抬高结论，作为安全底线；因此单一来源的误报也可能影响结论，请核对报告中的逐源证据。

## 隐私

A-Check 无账号、无遥测、无分析统计。打开交互菜单、在选功能之前，横幅就会探测你自己的出口：先查出口 IP 回显服务（api4.ipify.org / api6.ipify.org、4.ipw.cn / 6.ipw.cn、ipv4.icanhazip.com / ipv6.icanhazip.com、checkip.amazonaws.com、ipinfo.io），再向 ipwho.is 查出口归属地；离线地理数据库还可能在后台从 DB-IP / RIR 镜像刷新（可用 `--no-geo-update` 禁用）。生成报告时，它会把被查询的 IP 地址发送给上列第三方数据源（地理定位、信誉与威胁名单 API）；自检模式下发送的是你自己的出口 IP，该 IP 同样会被它探测的流媒体、DNS 与测速端点看到。被动查询不向目标 IP 发任何包，但你自己的出口 IP 仍会作为源地址被它查询的每个 API 看到。这些来源给出的坐标会经 Nominatim（OpenStreetMap）逆地理编码，地名可能向 Wikidata 查询。分功能的外发：DNS 出口一致性检查经系统解析器解析 whoami.akamai.net，代理诊断经代理连接 clients3.google.com:80，本机自检会查 DNSBL 黑名单区（把反转的出口 IP 拼到各黑名单区下经 DNS 查询）并向各邮局 MX 服务器的 25 端口发起 TCP 连接。检查更新只读 GitHub Releases API 比对版本号，不下载、不安装任何东西。被查询 IP 的 ASN 还会发送给 PeeringDB（peeringdb.com）做网络类型判定；你自己指定的目标（批量节点、代理主机、TCP ping 主机）以及 DoH/DoT/系统 nameserver 会在对应功能中被联系。以上就是全部外发流量——若某个 IP 不宜如此披露，就不要查询它。

## 注意事项

- 被动查询支持公网 IPv4 与 IPv6；内网 / 保留地址会被拒绝并说明原因。IPv6 为前缀/运营商粒度报告（地理/ASN/类型/名单、逐源信誉信号与同权重同阈值评分，威胁/声誉按 IPv6 数据源较少校准（前缀级估计））。本机自检为双栈：检测到 IPv6 出口时与 IPv4 一并检测，两出口不在同一网络时给出泄漏警告
- 推测模式（查任意 IP 的流媒体可用性）基于信誉信号推断，与实测可能有出入，请以报告标注的置信度为准
- 测速为多连接峰值口径，反映链路峰值能力，不等同于单连接持续速度
- 测速会产生真实下载流量：交互自检会先询问确认，单节点上限 200 MiB，每段结束打印实际流量，`--no-speed` 可完全跳过
- 终端宽度建议 ≥ 60 列；纯文本环境（管道 / 无颜色）会自动降级为无色输出
- 本工具仅用于自查与运维评估，请遵守各数据源服务条款

## 首次打开被系统拦截时

- **macOS**：A-Check.app 未做苹果开发者签名，首次打开可能提示「来自身份不明的开发者」无法打开。到「系统设置 → 隐私与安全性」里点「仍要打开」，只需操作一次；旧版 macOS（Sequoia 之前）也可右键点击 `A-Check.app`（或 `run.command`）→「打开」→ 在弹窗里再点一次「打开」
- **macOS 控制 Terminal 权限（自动化 Automation / TCC）**：`A-Check.app` 通过 Apple Events 打开 Terminal，首次启动 macOS 会询问是否允许 A-Check 控制 Terminal，请点「好/允许」。若误点「不允许」，之后双击会像没反应一样；到「系统设置 → 隐私与安全性 → 自动化 → A-Check → Terminal」重新打开即可。`run.command` 不需要自动化权限，可作备选。
- **macOS 终端宽度**：英文/波斯文主菜单宽 82 列，而 Terminal 默认窗口只有 80 列，菜单行会折行。把窗口拉宽到至少 82 列（Terminal → 设置 → 窗口 → 列数，或直接拖宽）。
- **Windows**：首次运行 `run.bat` 可能弹出 SmartScreen 提示，点「更多信息」→「仍要运行」

## 许可

MIT License
