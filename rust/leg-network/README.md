# A-Check 腿C 网络/Providers（独立 crate）

基线 `旧 Python 基线 acheck.py（已删除）` v4.17 系列基线 + 契约 `acheck-cli.md`/`acheck-egress.md`。
唯一依赖 serde_json。HTTPS/TLS 开流经 `transport::Transport` 注入
（集成腿接 Phase1 reqwest+rustls：严格验证、地址族钉栈、环境代理分流）；
DNS-UDP、SOCKS5、TCP ping、邮件 TCP/25 为本 crate 真 socket 代码。

## 覆盖
- providers：33 注册/32 启用（ipapi 禁用零外发）、v6 子集 24、25 家 per-IP
  API URL 原文、6 家威胁名单整表下载本地匹配（CIDR/Feodo JSON/IPsum）、
  PTR/FCrDNS、stopforumspam/urlscan/ripestat/scamalytics/blocklist.de/
  hackertarget 专用解析，其余 JSON 保留 raw+通用字段抽取；
  http_get 语义（429/5xx 重试、体上限、TTL300/256 FIFO 缓存、UA 分流）。
- egress 双栈：v4 五源 6s/源 30s 总、v6 三源 6s/源 18s 总、族钉栈、
  公网单播校验（含 TEST-NET/CGNAT/文档段拒绝）、迟到结果丢弃。
- streaming 18（3 类×6，顺序同基线）：ChatGPT trace+api、Netflix 双标题、
  锁区 URL/拒绝短语、reachable-only 三家、地区提示。
- DNS：plain 26 家/50 IP、DoH v4 15、DoT v4 12、v6 解析器 13、DoH v6 7
  全表；wire 编解码（压缩指针）、响应校验（QR/opcode/rcode/TC/问题段）、
  UDP 查询、DoH GET ?dns=、DoT 长度帧交换。
- mail/DNSBL：29 zone 全表、127.0.0.x/PBL/127.255 拒查判定、v6 仅 zen；
  25 端口双目标、MX 全遍历 12s 预算/隐式 MX/截短返未知。
- speed：v4 28 区 + v6 11 端点全表、200MiB/节点、1GiB/段、8192 最小样本、
  代理 5 枢纽（v4/v6）、吞吐测量与预算耗尽后仅延迟。
- socks5 诊断：socks5h 恒 ATYP=3 远端解析、RFC1929 认证、单边账密拒绝、
  REP 可重试集、probe（clients3.google.com:80 generate_204）、auth_unused。
- batch：节点解析（socks5:// 账密 percent-decode、socks5h:// 拒绝）、
  脱敏标签/JSON、失败原因固定文案、TCP+probe 排名、--batch 逗号表。
- tcp_ping：解析一次轮转地址、loss/min/avg/max/pstdev jitter、错误分类。

## 未覆盖/集成腿待接
- 真 HTTPS/TLS 开流（reqwest/rustls、DoT SNI、代理 TLS 出口/测速下载流、
  pinned6 备用路、重定向安全策略、环境代理实际读取）——Transport 注入点已留。
- provider 逐家字段级解析与评分消费形状（现 raw+通用字段；scoring 腿对齐）、
  并发池（现顺序执行，池大小语义未移植）、singleflight。
- streaming 全量 HTML 可见文本/否定跨度判定（现关键信号版）。
- DNS 泄漏检查、get_unlock_type DNS 对比执行、系统 NS 读取、Geo/Nominatim/
  Wikidata/查更新（不在本腿清单）。
- 沙箱禁 UDP 发送（EPERM，连回环），query_udp 未能回环实测；wire 编解码+
  mock Resolver 已测，活 UDP 留集成/真机。

## 验证
`cargo test --offline` 12/12 PASS（离线 mock + 回环 TCP/SOCKS5）。
端点审计：src 内 84 个 URL host，81 个在 egress 契约 literal_url_hosts，
余 3 个（api6.ipify.org/ipv6.icanhazip.com/6.ipw.cn）为基线 egress v6
f-string 构造源、契约 egress.v6 条目内。零新增外发端点。
