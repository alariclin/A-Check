<div align="center">
  <img src="icon.webp" width="230" alt="A-Check">
  <h1>A-Check</h1>
  <p><b>IP のクリーンさと出口品質チェッカー</b> — 住宅かデータセンターか、プロキシ/VPN/Tor、リスクスコア · 自己チェック／任意 IP 検索</p>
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

- **マルチソース**：30+ の公開ソースを照合、矛盾は隠さず表示
- **デュアルモード**：自己チェック（配信/DNS/速度）または受動検索（対象へ送信なし）
- **6 言語**、macOS / Windows / Linux、依存なし

---

## 画面プレビュー

メインメニュー（バナーにシステム / ハードウェア / ネットワーク状態をリアルタイム表示、13 機能を 4 グループに配置）：

![メインメニュー](docs/showcase-menu-ja.png)

IP レポート（出力例 — 公共 DNS アドレス 8.8.8.8 への実際のクエリ）：

![レポート](docs/showcase-report-ja.png)

IPv6 レポート（プレフィックス単位：地理 / ASN / 種別 / ソース別評価信号＋IPv4 と同じ重み・閾値のスコア、脅威／評判は IPv6 ソースが少ない分を校正（プレフィックスレベルの推定））：

![IPv6 レポート](docs/showcase-ipv6-ja.png)

セルフチェック範囲の選択（自動デュアルスタック / IPv4 のみ / IPv6 のみ）：

![範囲選択](docs/showcase-scope-ja.png)

ノード一括スピードテストとランキング：

![一括テスト](docs/showcase-batch-ja.png)

## 概要

A-Check は単一ファイルの Rust バイナリ（`acheck-rs`、実行時依存ゼロ）で、IP アドレスの**レピュテーションとクリーン度**を評価し、自機ネットワークの**出口品質**をチェックします。34 の公開データソースへ照会し、相互に検証して 1 つのレポートにまとめます。スコアは複数ソースの集約ですが、単一の高リスク信号で結論が変わることがあります。例えば Scamalytics の詐欺スコアが高い場合や、悪意ある IP リストに一致した場合（少なくとも軽微なリスクと判定）です。多数決ではなく、安全側に倒すための意図的な下限です。

## デュアルモード

| モード | 用途 | 動作 |
|---|---|---|
| **セルフチェック（アクティブ）** | 現在の出口 IP と自機ネットワークを確認 | 出口 IP のレピュテーション全体の確認、システム/ハードウェア情報、ストリーミングの実測によるロック解除確認、DNS テストと推奨、25 番ポート疎通、地域別スピードテスト |
| **任意 IP 照会（パッシブ）** | VPS 購入 / プロキシ契約前に相手 IP のクリーン度を確認 | 公開情報 API のみを呼び、**対象 IP へパケットを一切送らない** |

## レポート構成

パッシブレポートは番号付きセクションで出力されます：

- **[1] 基本情報** — 所在地、ISP / 組織、AS 番号。**IP タイプ属性**（データセンター / 住宅 / モバイル / プロキシ / VPN / Tor など複数ソースのフラグ）。**位置情報のグループ**（国コードバッジを先頭に：位置、タイムゾーン、座標、地図リンク、緯度経度からの逆引き、複数ソースの位置比較——判定が異なる場合はラベル付きで別行に表示）。アクティブ時は自機のシステム情報も追加
- **[2] リスク因子** — プロキシ / VPN / Tor / サーバー / ブラックリスト / 悪性記録の 6 因子について、その IP にフラグを立てたソースの割合をバーで表示
- **[3] 詐欺・項目別スコア** — 詐欺スコア、脅威レベル、過去の評価履歴、プラットフォーム対応状況、総合スコアを並べ、最後に**クリーン度**とリスクレベルを表示（総合スコアが低いほど、その IP はクリーン）
- **[4] ストリーミング＆プラットフォーム可用性** — セルフチェックでは**実測**のアンロック結果。任意 IP 照会ではレピュテーション信号からの**推定**（信頼度を明記）
- **[5] DNS サーバー推奨** — IP の所在地に応じた近傍 DNS（パッシブモード）
- **[6] データの網羅性と信頼度** — 実際に回答したソース数とコアソースの有無から信頼度を算出。「データ不足なのに断定」を避けるための指標

上記は IPv4 パッシブレポート（[1]–[6]。IP タイプ属性は [1] の番号なし小節で、[4] はパッシブでは推定のみ、ストリーミング実測はセルフチェック側）です。IPv6 パッシブレポートは短く、[1] 基本情報、[2] リスク因子、[3] ソース別レピュテーション信号、[4] 詐欺・項目別スコア、[5] データ完全性のみで、ストリーミング推定も DNS 推奨もありません。

セルフチェックも番号付きです。IPv4 は **[1]–[7]**（ストリーミング実測 [4]、DNS のフルテスト（UDP 26 / DoH 15 / DoT 12、遅延ランキングと最速表示付き）と推奨 [5]、速度テスト [6]、25 番ポートと DNSBL [7]）。IPv6 出口がある場合はデュアルスタック判定 [8] と IPv6 の完全なスタック **[9]–[16]**（ソース別レピュテーション信号付き IPv6 レポート、IPv6 ストリーミング、IPv6 DNS テスト（UDP / DoH / DoT、最速表示付き）、IPv6 速度、25 番ポートと DNSBL チェック）が続き、両出口のリーク判定も行います。完全性は IPv4 が [17]、IPv6 が [18] で締めくくります。

## メインメニュー 13 機能

| # | 機能 | 説明 |
|---|---|---|
| 1 | セルフチェック（出口 IP の総合確認） | アクティブモードのフルチェック。IPv6 出口があればデュアルスタック |
| 2 | 任意 IP 照会 | 公開 IPv4 または IPv6 を入力してパッシブレポート、終了後は自動でメインメニューへ戻る |
| 3 | ストリーミングのロック解除確認 | 18 プラットフォームのアンロック状態を単独で実測 |
| 4 | システム情報と IO テスト | システム / CPU / メモリ / ディスク情報とディスク読み書き速度 |
| 5 | 言語切替 / Language | 简体中文 / 繁體中文 / English / 日本語 / Русский / فارسی |
| 6 | アップデート確認 | GitHub の最新 Release と比較して新バージョンを通知 |
| 7 | プロキシ診断 (SOCKS5) | 6 ステップ：ハンドシェイク → プロキシ出口 IP → 出口レピュテーション → DNS 出口一致性 → TCP レイテンシ → プロキシ経由スループット（5 地域ハブの最速） |
| 8 | DNS 出口一致性確認 | システムリゾルバ出口 ASN と直接出口 ASN を比較（DNS 出口一致性のみ。プロキシ内 DNS、UDP、IPv6、WebRTC は測定しません）。WebRTC/DNS リークの検出はブラウザツールで再確認してください。 |
| 9 | TCP レイテンシテスト | 任意の host:port への遅延 / ジッタ / パケットロス（min / avg / max） |
| 10 | スコアリングルール | スコアの項目、減点、レベル区分の詳しい説明 |
| 11 | ノード一括速度ランキング | 複数の host:port や SOCKS5 プロキシを貼り付け、遅延と可用性を並行測定。ランキング表示、最速ノードを緑で表示し、そのプロキシの実測ダウンロード速度も表示 |
| 12 | ネットワーク速度（地域別） | 28 地域ノードのダウンロード表（複数接続ピーク方式） |
| 13 | コマンドショートカットの管理 | `acheck` / `ac` コマンド入口のインストール / 状態確認 / 改名 / 削除（`--shortcut`、`--names` / `--old-name` / `--new-name`） |

ストリーミング実測は 18 プラットフォームに対応：AI（ChatGPT / Gemini / Claude / Grok / DeepSeek / GitHub）、動画（TikTok / Disney+ / Netflix / YouTube / Amazon Prime Video / Apple TV+）、SNS その他（Facebook / Instagram / Reddit / X / WhatsApp / Line）。プラットフォームが出口 IP を直接認めた場合のみネイティブ解除と報告し、DNS 解除と正規のマルチ PoP GeoDNS を区別できない場合は不明と報告します（DNS 解除とは結論しません）。

- Linux musl 静的ビルドは Debian 10 などの古いディストリビューションでも動作します。どのプラットフォームでも Python などのランタイムは不要です。

## クイックスタート

[Releases](https://github.com/alariclin/A-Check/releases) からお使いのシステム向けパッケージをダウンロードし、解凍してランチャーを実行：

- **macOS**：`run.command` をダブルクリック（または `bash run.command`）
- **Windows**：`run.bat` をダブルクリック
- **Linux / VPS**：`bash run.sh`
- **macOS（Homebrew）**：`brew tap alariclin/a-check https://github.com/alariclin/A-Check && brew trust alariclin/a-check && brew install a-check`

**ワンクリック実行**（コピー＆ペーストで現在のリリースをダウンロードして起動）：

macOS (Apple Silicon):
```
curl -fsSL https://github.com/alariclin/A-Check/releases/download/v4.17.16/A-Check-v4.17.16-mac-arm64.zip -o acheck.zip && unzip -q -o acheck.zip && cd acheck-mac-arm64 && chmod +x acheck-rs run.command && bash run.command
```

macOS (Intel):
```
curl -fsSL https://github.com/alariclin/A-Check/releases/download/v4.17.16/A-Check-v4.17.16-mac-x64.zip -o acheck.zip && unzip -q -o acheck.zip && cd acheck-mac-x64 && chmod +x acheck-rs run.command && bash run.command
```

macOS アプリ（ユニバーサル、ダブルクリック）：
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

バイナリを直接実行することもできます：

```
./acheck-rs            # 対話メニュー
./acheck-rs 8.8.8.8    # 1 つの IP を照会
```

## コマンドライン

```
./acheck-rs [IP] [オプション]
```

| オプション | 説明 |
|---|---|
| `IP` | 指定した公開 IP をパッシブ照会（IPv4/IPv6 対応） |
| `--active` | アクティブモード：自機出口のフルセルフチェック |
| `--ipv4-only` | `--active` と併用：IPv4 のみ測定（IPv6 をスキップ） |
| `--ipv6-only` | `--active` と併用：IPv6 のみ測定 |
| `--proxy HOST:PORT` | プロキシ診断（`--proxy-user` / `--proxy-pass` と併用可） |
| `--proxy-pass-env NAME` | プロキシ診断。コマンドラインではなく環境変数 NAME からプロキシのパスワードを読み込む（シェル履歴／プロセス一覧への露出を防ぐ） |
| `--batch リスト` | ノード一括ランキング（カンマ区切りの host:port または socks5:// プロキシ） |
| `--speed` | 地域別スピード表 |
| `--no-speed` | `--active` と併用：速度テストを省略（対話型セルフチェックでは既定で先に確認） |
| `--with-speed` | `--active` と併用：速度テストを強制実行（対話型セルフチェックでは既定で先に確認） |
| `--shortcut install/status/change/remove` | コマンドショートカットの管理（インストール時は `--names`、改名時は `--old-name` / `--new-name`、システム全体では `--system`） |
| `--accept-ac-risk` | ac の既知の命名リスクを受け入れる (非対話で ac を入れる場合に必須) |
| `--explain` | スコアリングルールを出力 |
| `--json` | JSON 出力（IP / --active / --proxy / --speed / --batch / --explain と組合せ可；--shortcut は status のみ） |
| `--geo-update` | オフライン Geo データを強制的に同期更新 |
| `--no-geo-update` | オフライン Geo データの自動更新を無効化 |
| `-h` / `--help` | ヘルプを表示 |
| `--zh / --zh-tw / --en / --ja / --ru / --fa` | 出力言語を指定 |

### スクリプトおよび AI エージェント向けの JSON 出力

`acheck-rs --json <IP>` は 1 つの JSON オブジェクト（schema v1）を出力します。最上位のキーは： `schema_version`, `tool_version`, `ip`, `ip_version`, `profile`, `sources` （ソースごとの未加工の結果）, `scores`, `completeness`, `verdict` （ローカライズされた表示テキスト）, `verdict_code` （安定した列挙型： `insufficient` | `strong_signal` | `clean` | `low` | `medium` | `high`), `summary`, `strong_signal`, `assessment`, `ts`. 優先するのは `summary` — `combined_risk` （低いほどクリーン）, `cleanliness` (= 100 − combined_risk), `verdict_code`, `ip_type` (`residential` | `datacenter` | `unknown`), `native`, `operator` （プロキシ/VPN 事業者の帰属）, `attribution_conflict`, `certainty`, `confidence`, `completeness_pct`, `sources_ok`/`sources_total` — ローカライズされた `verdict` 文字列は解析しないでください。データが薄い場合は `verdict_code: "insufficient"`, を返し、誤って "clean" とは判定しません。終了コード：0 = 少なくとも 1 つのソースが応答、1 = 無効/非公開 IP または全ソース失敗（JSON は出力される）、2 = 使用法の競合、または対話メニューに TTY がない。`verdict_code` が `insufficient` の場合、`summary.combined_risk` と `summary.cleanliness` は `null`（不明はクリーンではない）で、`assessment.uncertain` は `true` です。参照： [`llms.txt`](llms.txt).

## データソース

マルチソース集約・ソース明記。主なもの：

件数：有効なソースは合計 34（登録 35。ip-api.com は無料エンドポイントが HTTP のみのため無効）。IPv4 の完全性は分母から GreyNoise を除くため 33 が満点で、IPv6 サブセットは 26 ソースです。

- **位置情報と所有者情報**：ipwho.is、ipwhois.app、ipinfo.io、FreeIPAPI、ipapi.is、ip.guide、GeoJS、DB-IP、RIPEstat、iplocate.io、ipquery.io、ipapi.co、2ip.io、HackerTarget、country.is、RDAP、PTR/FCrDNS 逆引き
- **レピュテーションと詐欺**：Scamalytics、proxycheck.io、Shodan InternetDB、GreyNoise、SANS ISC、StopForumSpam、urlscan.io、AlienVault OTX、blocklist.de, Blackbox (beta)
- **オフライン位置情報のフォールバック**：IP Geolocation by DB-IP (https://db-ip.com) — オンライン結果に欠けている国コードまたは ASN の補完にのみ使用し、既存の値を上書きしません。代替ソースは RIR の委任統計（APNIC、RIPE NCC、ARIN、AFRINIC、LACNIC）。
- **脅威とリスト**：Spamhaus DROP、Feodo Tracker、Emerging Threats、Tor 出口ノードリスト、IPsum、X4BNet VPN ranges, X4BNet Datacenter Ranges

因子とスコアは複数ソースの集約ですが、意図的な例外が一つあります。単一の高リスク信号（Scamalytics の高い詐欺スコア、または悪性リストへの該当）は安全側の下限として単独で判定を引き上げることがあるため、単一ソースの誤検知も結論に影響し得ます。レポートのソース別の根拠を確認してください。

## プライバシー

A-Check にはアカウントもテレメトリも解析もありません。対話メニューを開くと、機能を選ぶ前にバナーが自分の出口を調べます：出口 IP エコーサービス（api4.ipify.org / api6.ipify.org、4.ipw.cn / 6.ipw.cn、ipv4.icanhazip.com / ipv6.icanhazip.com、checkip.amazonaws.com、ipinfo.io）を照会し、次に ipwho.is で出口の所在地を調べ、オフライン位置情報データベースが DB-IP / RIR ミラーからバックグラウンドで更新される場合があります（`--no-geo-update` で無効化）。レポート生成のため、照会対象の IP アドレスを上記の第三者データソース（位置情報・評判・脅威リストの API）へ送信します。セルフチェックでは自分の出口 IP が対象となり、探査するストリーミング・DNS・速度テストの各エンドポイントからも見えます。パッシブ照会は対象 IP へパケットを送りませんが、自分の出口 IP は送信元アドレスとして照会先の各 API から見えます。それらのソースが返す座標は Nominatim（OpenStreetMap）で逆ジオコーディングされ、地名は Wikidata で照会される場合があります。機能別の通信：DNS 出口チェックはシステムリゾルバで whoami.akamai.net を解決し、プロキシ診断はプロキシ経由で clients3.google.com:80 へ接続し、セルフチェックは DNSBL ゾーン（反転した出口 IP を各ブラックリストゾーンの下に置いた DNS 照会）を調べ、メール事業者の MX サーバーの 25 番ポートへ TCP 接続します。更新チェックは GitHub Releases API を読み取りバージョン番号を比較するだけで、何もダウンロードもインストールもしません。対象 IP の ASN はネットワーク種別判定のため PeeringDB（peeringdb.com）にも送信されます。自分で指定した対象（バッチノード、プロキシホスト、TCP ping ホスト）と DoH/DoT/システム nameserver へは各機能で接続します。外部への送信は以上がすべてです——開示が問題になる IP は照会しないでください。

## 注意事項

- パッシブ照会は公開 IPv4 と IPv6 に対応。プライベート / 予約アドレスは理由付きで拒否されます。IPv6 レポートはプレフィックス／事業者単位です（地理/ASN/種別/ブロックリスト、ソース別の評価信号とIPv4 と同じ重み・閾値のスコア、脅威／評判は IPv6 ソースが少ない分を校正（プレフィックスレベルの推定））。セルフチェックはデュアルスタックで、IPv6 出口がある場合は IPv4 と併せて測定し、両出口が異なるネットワークの場合はリーク警告を表示します
- 推定モード（任意 IP のストリーミング可用性）はレピュテーション信号からの推論であり、実測と異なる場合があります。レポート記載の信頼度を目安にしてください
- スピードテストは複数接続でのピーク速度であり、回線のピーク性能を示すものであり、単一接続の持続速度とは異なります
- スピードテストは実際のダウンロードトラフィックを発生させます：対話型セルフチェックでは先に確認し、各ノード上限 200 MiB、実トラフィックをスタックごとに表示、`--no-speed` で完全省略できます
- ターミナル幅は 60 列以上を推奨。プレーンテキスト環境（パイプ / 無色）では自動で無色出力に切り替わります
- 本ツールは自己チェックと運用上の評価のためのものです。各データソースの利用規約を守ってください

## 初回起動がブロックされたら

- **macOS**：A-Check.app は Apple Developer 署名がないため、初回起動時に「開発元を確認できないため開けない」と表示される場合があります。「システム設定 → プライバシーとセキュリティ」から許可してください。必要なのは初回のみです。古い macOS（Sequoia より前）では、`A-Check.app`（または `run.command`）を右クリック →「開く」→ 確認ダイアログでもう一度「開く」でも開けます
- **macOS Terminal 制御の許可（オートメーション Automation / TCC）**：`A-Check.app` は Apple Events で Terminal を開くため、初回起動時に A-Check が Terminal を制御することを許可するか聞かれます。「OK/許可」を選んでください。「許可しない」を押すと、その後ダブルクリックしても反応しないように見えます。「システム設定 → プライバシーとセキュリティ → オートメーション → A-Check → Terminal」で再度有効にしてください。`run.command` はオートメーション許可なしで使える代替手段です。
- **macOS ターミナルの幅**：英語/ペルシャ語のメインメニューは 82 列幅で、Terminal のデフォルトウィンドウ（80 列）では行が折り返します。ウィンドウを 82 列以上に広げてください（Terminal → 設定 → ウィンドウ → 列数、またはドラッグで拡大）。
- **Windows**：`run.bat` の初回実行時に SmartScreen が表示される場合があります。「詳細情報」→「実行」を選んでください

## ライセンス

MIT License
