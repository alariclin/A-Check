<div align="center">
  <img src="icon.webp" width="230" alt="A-Check">
  <h1>A-Check</h1>
  <p><b>IP 純淨度與出口品質檢測工具</b> — 住宅還是機房、代理/VPN/Tor、風險評分 · 自檢本機或查任意 IP</p>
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

- **多源聚合**：30+ 公開資料源交叉核對，衝突明示不隱藏
- **雙模式**：本機自檢（串流/DNS/測速）或被動查詢（不向目標發包）
- **六種語言**，macOS / Windows / Linux，零依賴

---

## 介面預覽

主選單（橫幅即時顯示系統 / 硬體 / 網路狀態，13 項功能四組排布）：

![主選單](docs/showcase-menu-zh-TW.png)

IP 檢測報告（示例輸出——對公共 DNS 位址 8.8.8.8 的實際查詢）：

![檢測報告](docs/showcase-report-zh-TW.png)

IPv6 報告（前綴粒度：地理 / ASN / 類型 / 逐源信譽信號 + 同權重同閾值評分，威脅/聲譽按 IPv6 資料源較少校準（前綴級估計））：

![IPv6 報告](docs/showcase-ipv6-zh-TW.png)

本機自檢範圍選擇（自動雙棧 / 僅 IPv4 / 僅 IPv6）：

![自檢範圍選擇](docs/showcase-scope-zh-TW.png)

批次節點測速優選：

![批次測速](docs/showcase-batch-zh-TW.png)

## 這是什麼

A-Check 是一個單檔案 Rust 二進位（`acheck-rs`，零執行時依賴），用於評估一個 IP 位址的**信譽與純淨度**，並檢測本機網路的**出口品質**。它向 34 個公開資料來源查詢並交叉核對，彙總為一份報告。評分均為多源聚合，但單個高危訊號仍可改變結論——例如 Scamalytics 欺詐分很高，或命中惡意 IP 名單（強制至少判為輕微風險）；這是刻意設置的安全底線，不是投票。

## 雙模式

| 模式 | 用途 | 行為 |
|---|---|---|
| **本機自檢（主動）** | 檢查你目前的出口 IP 與本機網路 | 檢測出口 IP 全量信譽、本機系統/硬體、串流實測解鎖、DNS 測試與推薦、25 連接埠連通、多地區測速 |
| **查詢任意 IP（被動）** | 買 VPS / 租代理前先查對方 IP 乾不乾淨 | 只呼叫公開情報介面，**不向目標 IP 發送任何封包** |

## 報告結構

被動報告按編號章節輸出：

- **[1] 基礎資訊** — 歸屬地、ISP / 組織、AS 號；**IP 類型屬性**（機房 / 住宅 / 行動 / 代理 / VPN / Tor 等多源標記）；**地理位置組**（國家碼徽章打頭：位置、時區、座標、地圖連結、經緯度反查識別、多源位置對比——每個不同結論單獨一行且都帶標題）；主動模式附本機系統資訊
- **[2] 風險因子** — 代理 / VPN / Tor / 伺服器 / 黑名單 / 惡意紀錄 六個因子逐個給出「命中源占比」進度條，一眼看清哪些來源把該 IP 判為風險
- **[3] 欺詐與維度評分** — 欺詐評分、威脅行為、歷史信譽、平台相容、綜合評分逐項成條，末行給出**純淨度**與風險等級（綜合評分越低，IP 越乾淨）
- **[4] 串流與平台可用性** — 本機自檢為**實測**解鎖結果；查任意 IP 時為基於信譽訊號的**推測**（明確標註信心度）
- **[5] DNS 伺服器推薦** — 按 IP 歸屬地推薦就近 DNS（被動模式）
- **[6] 資料完整度與信心度** — 本次實際拿到多少來源的資料、核心來源是否齊全，據此給出信心度，資料不足時會在報告中如實標註

上列為 IPv4 被動報告（[1]–[6]；IP 類型屬性是 [1] 的無編號子節，[4] 在被動模式只有推測，串流實測屬於本機自檢）。IPv6 被動報告更短：[1] 基礎資訊、[2] 風險因子、[3] 逐源信譽訊號、[4] 欺詐與維度評分、[5] 資料完整度——無串流推測、無 DNS 推薦。

自檢模式同樣按編號輸出：IPv4 為 **[1]–[7]**（串流實測 [4]、完整 DNS 測試（26 個 UDP / 15 個 DoH / 12 個 DoT，帶延遲排名與最快推薦）與推薦 [5]、測速 [6]、25 連接埠與 DNSBL 檢測 [7]）；偵測到 IPv6 出口時，其後是雙棧判定 [8] 與完整的 IPv6 章節 **[9]–[16]**（含逐源信譽訊號的 IPv6 報告、IPv6 串流、IPv6 DNS 測試（UDP / DoH / DoT，帶最快推薦）、IPv6 測速與 25 連接埠/DNSBL 檢測），並對比雙出口給出洩漏判定；完整度收尾：IPv4 [17]、IPv6 [18]。

## 主選單 13 項功能

| # | 功能 | 說明 |
|---|---|---|
| 1 | 本機自檢 (出口 IP 全檢) | 主動模式全量檢測；有 IPv6 出口時雙棧檢測 |
| 2 | 查詢任意 IP | 輸入公網 IPv4 或 IPv6 出被動報告，查完自動返回主選單 |
| 3 | 串流解鎖檢測 | 單獨實測 18 個平台的解鎖狀態 |
| 4 | 系統資訊與 IO 測試 | 系統 / CPU / 記憶體 / 磁碟資訊與磁碟讀寫測速 |
| 5 | 切換語言 / Language | 簡體中文 / 繁體中文 / English / 日本語 / Русский / فارسی |
| 6 | 檢查更新 | 對比 GitHub 最新 Release 提示新版本 |
| 7 | 代理診斷 (SOCKS5) | 六步：握手 → 代理出口 IP → 出口信譽 → DNS 出口一致性 → TCP 延遲 → 經代理吞吐（5 個地區樞紐取最快） |
| 8 | DNS 出口一致性檢測 | 對比系統解析器出口 ASN 與直連出口 ASN（僅 DNS 出口一致性；不測代理內 DNS、UDP、IPv6 或 WebRTC）。WebRTC/DNS 洩漏檢測請用瀏覽器工具複核。 |
| 9 | TCP 延遲測試 | 對任意 host:port 測延遲 / 抖動 / 丟包（min / avg / max） |
| 10 | 評分規則說明 | 評分維度、扣分項與等級劃分的完整說明 |
| 11 | 批次節點測速優選 | 貼上多個 host:port 或 SOCKS5 代理，並發測延遲與可用性，排名輸出、最優標綠，並對最優代理實測下載吞吐 |
| 12 | 網路測速（多地區） | 28 個地區節點下載測速表（多連接峰值口徑） |
| 13 | 管理命令入口 | 安裝 / 查看 / 改名 / 移除 `acheck` / `ac` 命令入口（`--shortcut`，`--names` / `--old-name` / `--new-name`） |

串流實測覆蓋 18 個平台：AI（ChatGPT / Gemini / Claude / Grok / DeepSeek / GitHub）、影片（TikTok / Disney+ / Netflix / YouTube / Amazon Prime Video / Apple TV+）、社交及其他（Facebook / Instagram / Reddit / X / WhatsApp / Line），僅當平台直接認可出口 IP 時才報原生解鎖；DNS 解鎖與合法多 PoP GeoDNS 無法區分時報未知，絕不下 DNS 解鎖結論。

- Linux musl 靜態版同樣可在 Debian 10 等舊發行版上執行；所有平台均無需 Python 或其他執行時。

## 快速開始

從 [Releases](https://github.com/alariclin/A-Check/releases) 下載對應系統的壓縮包，解壓後執行啟動器：

- **macOS**：雙擊 `run.command`（或終端 `bash run.command`）
- **Windows**：雙擊 `run.bat`
- **Linux / VPS**：`bash run.sh`
- **macOS（Homebrew）**：`brew tap alariclin/a-check https://github.com/alariclin/A-Check && brew trust alariclin/a-check && brew install a-check`

**一鍵運行**（複製貼上即可，自動下載目前發行包並啟動）：

macOS (Apple Silicon):
```
curl -fsSL https://github.com/alariclin/A-Check/releases/download/v4.17.14/A-Check-v4.17.14-mac-arm64.zip -o acheck.zip && unzip -q -o acheck.zip && cd acheck-mac-arm64 && chmod +x acheck-rs run.command && bash run.command
```

macOS (Intel):
```
curl -fsSL https://github.com/alariclin/A-Check/releases/download/v4.17.14/A-Check-v4.17.14-mac-x64.zip -o acheck.zip && unzip -q -o acheck.zip && cd acheck-mac-x64 && chmod +x acheck-rs run.command && bash run.command
```

macOS 應用程式（通用二進位，雙擊執行）：
```
curl -fsSL https://github.com/alariclin/A-Check/releases/download/v4.17.14/A-Check-v4.17.14-mac-app.zip -o acheck-app.zip && ditto -x -k acheck-app.zip . && open A-Check.app
```

Linux / VPS (x64):
```
curl -fsSL https://github.com/alariclin/A-Check/releases/download/v4.17.14/A-Check-v4.17.14-linux-x64.zip -o acheck.zip && unzip -q -o acheck.zip && cd acheck-linux-x64 && chmod +x acheck-rs run.sh && bash run.sh
```

Linux / VPS (arm64):
```
curl -fsSL https://github.com/alariclin/A-Check/releases/download/v4.17.14/A-Check-v4.17.14-linux-arm64.zip -o acheck.zip && unzip -q -o acheck.zip && cd acheck-linux-arm64 && chmod +x acheck-rs run.sh && bash run.sh
```

Windows（PowerShell 5.1+）：
```
Invoke-WebRequest https://github.com/alariclin/A-Check/releases/download/v4.17.14/A-Check-v4.17.14-windows-x64.zip -OutFile acheck.zip; Expand-Archive acheck.zip -DestinationPath . -Force; cd acheck-windows-x64; .\run.bat
```

也可以直接執行二進位本體：

```
./acheck-rs            # 進入互動選單
./acheck-rs 8.8.8.8    # 直接查一個 IP
```

## 命令列用法

```
./acheck-rs [IP] [選項]
```

| 選項 | 說明 |
|---|---|
| `IP` | 被動查詢指定公網 IP（支援 IPv4/IPv6） |
| `--active` | 主動模式：本機出口全量自檢 |
| `--ipv4-only` | 配合 `--active`：只測 IPv4（跳過 IPv6） |
| `--ipv6-only` | 配合 `--active`：只測 IPv6 |
| `--proxy HOST:PORT` | 代理診斷（可配 `--proxy-user` / `--proxy-pass`） |
| `--proxy-pass-env NAME` | 代理診斷；從環境變數 NAME 讀取代理密碼，而非命令列（避免 shell 歷史/程序清單暴露） |
| `--batch 列表` | 批次節點測速優選（逗號分隔 host:port 或 socks5:// 代理） |
| `--speed` | 多地區測速表 |
| `--no-speed` | 配合 `--active`：跳過網速測試（互動自檢預設先詢問） |
| `--with-speed` | 配合 `--active`：強制進行網速測試（互動自檢預設先詢問） |
| `--shortcut install/status/change/remove` | 管理命令入口（安裝時加 `--names`，改名時加 `--old-name` / `--new-name`；`--system` 為系統級位置） |
| `--accept-ac-risk` | 接受 ac 已知命名風險 (非互動安裝 ac 時必填) |
| `--explain` | 輸出評分規則說明 |
| `--json` | 以 JSON 輸出（可與 IP / --active / --proxy / --speed / --batch / --explain 組合；--shortcut 僅 status 支援） |
| `--geo-update` | 強制同步重新整理一次離線 Geo 資料 |
| `--no-geo-update` | 停用離線 Geo 資料自動更新 |
| `-h` / `--help` | 顯示說明 |
| `--zh / --zh-tw / --en / --ja / --ru / --fa` | 指定輸出語言 |

### 面向腳本與 AI 代理的 JSON 輸出

`acheck-rs --json <IP>` 輸出一個 JSON 物件，schema v1。頂層鍵： `schema_version`, `tool_version`, `ip`, `ip_version`, `profile`, `sources` （逐源原始結果）, `scores`, `completeness`, `verdict` （本地化顯示文字）, `verdict_code` （穩定枚舉： `insufficient` | `strong_signal` | `clean` | `low` | `medium` | `high`), `summary`, `strong_signal`, `assessment`, `ts`. 優先使用 `summary` — `combined_risk` （越低越乾淨）, `cleanliness` (= 100 − combined_risk), `verdict_code`, `ip_type` (`residential` | `datacenter` | `unknown`), `native`, `operator` （代理/VPN 營運商歸屬）, `attribution_conflict`, `certainty`, `confidence`, `completeness_pct`, `sources_ok`/`sources_total` — 不要解析本地化的 `verdict` 字串。資料稀薄時給出 `verdict_code: "insufficient"`, 絕不誤報 "clean"。退出碼：0 = 至少一個資料來源有回應，1 = IP 無效/非公網或全部資料來源失敗（仍輸出 JSON），2 = 用法衝突，或互動選單無 TTY。當 `verdict_code` 為 `insufficient` 時，`summary.combined_risk` 與 `summary.cleanliness` 為 `null`（未知不等於乾淨），且 `assessment.uncertain` 為 `true`。另見 [`llms.txt`](llms.txt).

## 資料來源

多源聚合、逐源署名，主要包括：

計數：共 34 個啟用資料來源（註冊 35 個；ip-api.com 因免費端點僅 HTTP 已停用）。IPv4 完整度分母為 33（GreyNoise 不計入分母）；IPv6 子集 26 個。

- **地理與歸屬**：ipwho.is、ipwhois.app、ipinfo.io、FreeIPAPI、ipapi.is、ip.guide、GeoJS、DB-IP、RIPEstat、iplocate.io、ipquery.io、ipapi.co、2ip.io、HackerTarget、country.is、RDAP、PTR/FCrDNS 反查
- **信譽與欺詐**：Scamalytics、proxycheck.io、Shodan InternetDB、GreyNoise、SANS ISC、StopForumSpam、urlscan.io、AlienVault OTX、blocklist.de, Blackbox (beta)
- **離線地理兜底**：IP Geolocation by DB-IP (https://db-ip.com)，僅用於補全線上結果缺失的國家代碼或 ASN，不覆蓋已有值。備用源為 RIR delegated 統計（APNIC、RIPE NCC、ARIN、AFRINIC、LACNIC）。
- **威脅與名單**：Spamhaus DROP、Feodo Tracker、Emerging Threats、Tor 出口節點名單、IPsum、X4BNet VPN ranges, X4BNet Datacenter Ranges

因子與分數均為多源聚合，只有一個刻意的例外：單個高危訊號（Scamalytics 欺詐分很高，或命中惡意名單）可憑一己之力抬高結論，作為安全底線；因此單一來源的誤報也可能影響結論，請核對報告中的逐源證據。

## 隱私

A-Check 無帳號、無遙測、無分析統計。打開互動選單、在選功能之前，橫幅就會探測你自己的出口：先查出口 IP 回顯服務（api4.ipify.org / api6.ipify.org、4.ipw.cn / 6.ipw.cn、ipv4.icanhazip.com / ipv6.icanhazip.com、checkip.amazonaws.com、ipinfo.io），再向 ipwho.is 查出口歸屬地；離線地理資料庫還可能在背景從 DB-IP / RIR 鏡像刷新（可用 `--no-geo-update` 禁用）。產生報告時，它會把被查詢的 IP 位址傳送給上列第三方資料來源（地理定位、信譽與威脅名單 API）；自檢模式下傳送的是你自己的出口 IP，該 IP 同樣會被它探測的串流、DNS 與測速端點看到。被動查詢不向目標 IP 發任何封包，但你自己的出口 IP 仍會作為源位址被它查詢的每個 API 看到。這些來源給出的座標會經 Nominatim（OpenStreetMap）逆地理編碼，地名可能向 Wikidata 查詢。分功能的外發：DNS 出口一致性檢查經系統解析器解析 whoami.akamai.net，代理診斷經代理連接 clients3.google.com:80，本機自檢會查 DNSBL 黑名單區（把反轉的出口 IP 拼到各黑名單區下經 DNS 查詢）並向各郵件服務商 MX 伺服器的 25 連接埠發起 TCP 連接。檢查更新只讀 GitHub Releases API 比對版本號，不下載、不安裝任何東西。被查詢 IP 的 ASN 還會傳送給 PeeringDB（peeringdb.com）做網路類型判定；你自己指定的目標（批次節點、代理主機、TCP ping 主機）以及 DoH/DoT/系統 nameserver 會在對應功能中被聯繫。以上就是全部外發流量——若某個 IP 不宜如此揭露，就不要查詢它。

## 注意事項

- 被動查詢支援公網 IPv4 與 IPv6；內網 / 保留位址會被拒絕並說明原因。IPv6 為前綴/營運商粒度報告（地理/ASN/類型/名單、逐源信譽信號與同權重同閾值評分，威脅/聲譽按 IPv6 資料源較少校準（前綴級估計））。本機自檢為雙棧：偵測到 IPv6 出口時與 IPv4 一併檢測，兩出口不在同一網路時給出洩漏警告
- 推測模式（查任意 IP 的串流可用性）基於信譽訊號推斷，與實測可能有出入，請以報告標註的信心度為準
- 測速為多連接峰值口徑，反映鏈路峰值能力，不等同於單連接持續速度
- 測速會產生真實下載流量：互動自檢會先詢問確認，單節點上限 200 MiB，每段結束印出實際流量，`--no-speed` 可完全跳過
- 終端寬度建議 ≥ 60 列；純文字環境（管道 / 無顏色）會自動降級為無色輸出
- 本工具僅用於自查與維運評估，請遵守各資料來源服務條款

## 首次打開被系統攔截時

- **macOS**：A-Check.app 未做蘋果開發者簽名，首次打開可能提示「來自身分不明的開發者」無法打開。到「系統設定 → 隱私權與安全性」裡點「仍要打開」，只需操作一次；舊版 macOS（Sequoia 之前）也可右鍵點擊 `A-Check.app`（或 `run.command`）→「打開」→ 在彈窗裡再點一次「打開」
- **macOS 控制 Terminal 權限（自動化 Automation / TCC）**：`A-Check.app` 透過 Apple Events 打開 Terminal，首次啟動 macOS 會詢問是否允許 A-Check 控制 Terminal，請點「好/允許」。若誤點「不允許」，之後雙擊會像沒反應一樣；到「系統設定 → 隱私權與安全性 → 自動化 → A-Check → Terminal」重新打開即可。`run.command` 不需要自動化權限，可作備選。
- **macOS 終端機寬度**：英文/波斯文主選單寬 82 列，而 Terminal 預設視窗只有 80 列，選單行會折行。把視窗拉寬到至少 82 列（Terminal → 設定 → 視窗 → 欄數，或直接拖寬）。
- **Windows**：首次執行 `run.bat` 可能彈出 SmartScreen 提示，點「更多資訊」→「仍要執行」

## 授權

MIT License
