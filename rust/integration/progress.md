# Phase2 integration progress
- 2026-12-10 23:26 PST start; only integration/ + replay/ writable; baseline v4.15.2; stop before switch default.
- legs read: scoring(27/27), i18n(219x6,176 inline), network(32 providers,Transport inject), update-pack(ed25519/shortcut).
- plan: workspace root package acheck-rs path-dep 4 legs; reqwest blocking+rustls manual roots Transport; pool 14 passive; CLI contract; menu; report; geo l10n extract; replay mock diff; musl zigbuild x86_64+aarch64; test/clippy/fmt; container smoke; perf.

## 完成记录（2026-12-10 23:26–23:55 PST）
- 编译修复：geo_tables 生命周期、providers from_str 类型、DNS_DOH6/DOT 元组序。
- 回放首跑 99.1–99.2%：两 Diff 根因=提取器漏 `.update()` 城市补表（Mountain View→山景城）、coordgeo 走 _urlopen_deadline 未 mock（py 实连 nominatim）。修复后四案 100%，en/ja/ru 亦 100%。
- CLI 对比首跑 27/40：差 Python json 分隔符空格，加 py_dumps 后 40/40 逐字节。
- cargo test 5/5、clippy -D warnings 干净、fmt OK；四腿 test 27/9/12/13 复跑全过。
- musl zigbuild：x86_64 3.7M、aarch64 3.3M，file 验静态 stripped；gnu release 3.9M。
- 14 系统容器 smoke（S1 docker 缓存镜像）：14/14 PASS，日志 replay/results/container-smoke.log。
- 性能：help 60x、explain 52x、回放被动 rs 11.0ms vs py 进程内 19.9ms。
- 未切默认，未动四腿目录与基线。偏差清单见 README。

## 补未达标轮（2026-12-10 23:46 PST 启动）
- 基线核实：streaming method=native(ul True)/unknown，status 为本地化 T()；dns_leak=whoami.akamai.net 系统解析器+ipwho.is ASN/国家三态；proxy throughput rows={region,down_mbps} round2 4s/3流、best=max 非空、speed 门禁；batch best 同 proxy_speed_regions+出口族探测，batch_tp_ok 参数序 (mbps,region)。

## 补未达标轮完成（2026-12-11 PST）
- 文本：report.rs 基线重写（basic/type/matrix/scores/streaming inference/completeness/v6 signals、streaming表/DNS/mail/speed/system/batch），golden `../replay/run_text_golden.py` 12/12 逐字（NO_COLOR、ts/进度行归一）；横幅渐变 Logo+系统/硬件/网络/状态行、菜单 82 列预算、菜单13 基线文本/流程、shortcut CLI status/install/change/remove 基线文本+JSON 空格。横幅有意偏差：系统行 "Rust" 代替基线 "Python x.y.z"（不冒称 Python 运行时），版式/预算一致；横幅地理文本未移植（只显出口 IP）。
- 语义：streaming status 本地化、method native(解锁且 DNS 前缀重叠)/unknown；dns_leak whoami.akamai.net 系统解析器 3 并发+补探、ipwho.is ASN/国家三态；proxy throughput 5 hub/4s/3流/round2/stage-dead 短路、batch best 同算法+出口族探测；direct speed 流式计数修复（超时部分字节计数，原 reqwest 整请求超时致全 null，真网络发现并修复）；batch/proxy JSON 字段对齐（tcp total_ms/error_kind、socks error null、proxy tcp 10 次、分数原类型）。
- Wikidata：同端点/触发/5s/20 次预算/类型+上下文校验/标签优先级/缓存，JSON profile 与文本 basic jobs 接入；残留：jobs 串行（基线并行4）、geo-extra 上下文过滤简化。ru 复数浮点路径+测试。
- replay：Cargo feature `replay` 默认关；feature 构建回放 100%（254/231/222/118 叶）+文本 golden；正式构建 strings ACHECK_REPLAY_FILE=0。
- skipped/sources：started 集合区分迟到 timeout vs 未启动 skipped；sources 完成序插入、close-out 注册序补齐。
- 门禁：cargo test scoring27/i18n10/network12/update-pack13/integration5；clippy --all-targets -D warnings 全腿+integration replay feature 干净；fmt --check 全腿；CLI 40/40；musl x86_64 4.0M/aarch64 3.5M 静态 stripped；14 容器 smoke 14/14（S1）；性能 help py413.9ms/rs7.6ms=54.7x、explain 413.8/7.4=56.1x、回放被动 rs 12.9ms。
- 真网络（2026-12-11 UTC，S1 为主）：passive v4 8.8.8.8 json 29/31 ok（ipwhois.app 429 停该源、ipapi.co 失败）combined4；passive v6 19/24 combined4；passive 文本 en 1.1.1.1 76 行；active ipv4-only no-speed json rc0（streaming 18 项 native/unknown、DNS plain46/50 doh15/15 dot12/12、mail DNSBL valid26/clean26、PTR 活 UDP）；speed json 28 节点 7 节点测速后 1GiB 预算耗尽余 latency-only（最佳 JP Osaka 486.93Mbps）；proxy 本地 SOCKS5 mock（S1）json 无速/有速 throughput 5 hub best US Los Angeles 255.03、dns_leak ASN mismatch 三态、py 同条件结构一致；batch mock json rs/py 结构一致、文本 with-speed best 88.6Mbps；shortcut 临时 HOME install/status/change/remove 全周期+菜单13 PTY；update 菜单6 PTY "Already the latest version (v4.15.2)" 只读；横幅/菜单 PTY 六语抽样（help/explain/golden）。本机沙箱：passive 直连被出口代理限制 1/31（PTR ok），菜单/update/shortcut 本机可跑；活 UDP 在 S1 验（DNS plain/PTR/DNSBL）。
- 残留：streaming 分类器 unknown 覆盖弱于基线；get_unlock_type 无 IPv4 出口族判定简化；dns_leak ASN 查询串行；proxy chunked 计数含帧长可能；direct speed latency 串行探（基线并发14）；Wikidata 串行/context 简化；横幅地理文本/Python 行有意偏差；mac/win 真机、签名公证、生产 keyring、aarch64 真机未验。未切默认/未发版/未合并生产。

## Neon 第三轮 Rust 腿（2026-12-11 PST）
- 备份：`../integration-backup-neon3-20261211-123151/`（src/tests/tools/Cargo.toml/README/progress，diff 核对一致）。
- 1) Geo 后台线程/Windows 锁残留：main 改返回 `ExitCode`（全仓无 process::exit 调用）；Windows 锁由 create_new+Drop 删文件改为 LockFileEx 独占+立即失败（OS 随进程死亡释放，旧残留锁文件被打开重锁即回收，不 unlink 防竞态）；非 unix/windows 回退保留 create_new+15 分钟陈旧锁回收；持锁后清理 >1h 的 `.geo-v1-*.tmp` 孤儿临时文件。单测 3 项（互斥/释放、旧残留锁不阻塞、陈旧临时清理不误删）。Windows 锁代码抽出以 x86_64-pc-windows-gnu 目标 rustc 类型检查通过；全量 windows check 卡 C 依赖缺 mingw，未做链接/真机验证。
- 2) Wikidata 文本路径死代码：全部文本报告入口传 `Some(wd_fetch)`——main 被动文本、menu 查询、active v4/v6/v6-only 三处、proxy 一处；`print_passive` 签名加 fetch 参数，`fetch: None` 只剩 ReportOpts::default。回放夹具实证：ipinfo 城市改 Testville+Wikidata 路由，文本多源位置行显「测试城」，无路由对照显 Testville。
- 3) 串行慢点：streaming 解锁判定改为每服务一线程并行+10s 总截止（单查超时被剩余时间截断，迟到丢弃判 unknown；公共 DNS 对亦并行，系统 NS 仍按基线顺序首个响应）；print_banner v4/v6 出口探测 thread::scope 并行（各 6s 预算不变）。单测 2 项（锁定/无域名不发查、过期截止立即 None）。
- 门禁：cargo test 5 单元+5 CLI 全过；clippy --all-targets -D warnings（默认+replay feature）干净；fmt --check OK；离线回放 50 案 12133 叶 diffs=0 全 100%、positive hit-rate 33/33；文本 golden 6 案×6 语 rc=0；CLI 对比 40/40。未切默认。
