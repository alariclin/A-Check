# Phase2 腿A 评分+缓存+Geo progress

- 日期: 2026-12-10 PST; 基线 acheck.py v4.15.2 (24263 行); 契约 contracts/acheck-cli.md
- 范围: 只写本目录独立 crate `acheck-leg-scoring`; 未改其他目录; 未切默认
- 选型: profile opt=s/LTO fat/strip/panic=abort; mimalloc 可选 feature `mimalloc-alloc`;
  本腿纯计算无 I/O, Tokio/rustls 属网络腿, 不引入死依赖; 依赖仅 serde_json + flate2
- 表格生成: src/tables.rs 由脚本从基线提取 (_GEO_CC_OK 250 码 / _CC_EN 373 条 /
  RESIDENTIAL_ISPS 103 / DATACENTER_KEYWORDS 65 / _STRONG_DC_KEYWORDS 17), 勿手改值

## 覆盖清单 (Python -> Rust)

### value.rs (L1572-L1761, L2648)
- _strip_cc/_clean_str/_strict_bool/_clamp_score/_coerce_score/_opt_score/
  _clean_coord/_as_dict+_source_dicts(访问器形态)/_safe_nonneg_int/_resp_ip_ok/
  _valid_country/_lucene_escape/_json_safe/_parse_asn; Python 真值/truthy;
  Score 保留 int/float 区分, 证据串格式化与 Python f-string 一致 (43.0 等);
  py_round = 银行家舍入

### ip.rs (L2587-L2665, L10462)
- validate_ip / _q_ip / parse_any_ip / _is_public_unicast
- CPython ipaddress is_global/is_private/is_reserved 特殊网段表逐段复刻
  (含 100.64/10 双假、192.0.0.9/.10 例外、2001::/23 例外组、mapped/NAT64 解包)

### profile.rs (L6794-L6998)
- _build_unified_profile 全融合逻辑 (isp/org/asn 链、名码成组、同名借码、
  CONF-7.1 同国过滤 region/city/坐标/时区、ZZ 码丢弃)
- 离线 Geo 兜底经 GeoLookup trait 注入 (GeoDb 已实现); geo=None 即 Python ip=None 路径

### scoring.rs (L7195-L7716 + 聚合尾巴)
- _sfs_num/_sfs_vote/_sfs_effective_count/_shodan_vuln_count/_sfs_hit
- score_threat / score_fraud / score_reputation / score_platform
  (共识票、弃权、asn_type/usage_type 回退、Tor 名单事实 vs 共识)
- _calibrate_v6_dims / _combined_score (封顶优先于保底) / _confidence
- _term_in / is_datacenter_heuristic / is_residential_isp (强词>家宽白名单>弱词)
- _verdict_label (枚举 + 6 语言标签) / _is_rate_limited_err
- score_all_v4 / score_all_v6: run_passive L8266-L8320、run_passive6 L9650-L9695
  聚合尾巴纯函数化 (malicious 判定、floor/cap 证据行、完整度 greynoise 抑制/
  na 移出分母、failed/rate_limited/skipped、core_ok、置信度、verdict)

### cache.rs (L1921-L1930, L2470-L2585)
- http_get 缓存状态机: TTL 300s、键=(url, 排序合并头, cap)、过期探针删除、
  FIFO 淘汰循环逐字复刻 (头未过期且 len<256 才停; 满时淘汰至 255 再入)、
  同键重入保原序 (dict 语义); _http_cache_evict 按 (url,头) 扫全部 cap 变体
- _per_key_lock singleflight 注册表 (不 pruning); _get_threat_list 状态
  (空集可缓存、解析失败驱逐原始缓存不缓存、抓取失败不动缓存)
- _threat_net_index_for/_net_index_lookup: collapse (重叠+相邻合并) + 二分查找
- 时钟可注入 (f64 monotonic 秒), 网络抓取本身不在本腿

### geo.rs (L22079-L22500)
- _norm_cc (ß 防护) / _ipv4int (严格) / _ipv6int / _ipint / _ym / _merge (first-wins)
- _gunzip_limited (多成员 gzip + 64MiB 上限) / parse_dbip_country / parse_dbip_asn
  (csv 引号语义、逐行容错、csv 级损坏整份 fail-closed) / _rir_uint / parse_rir
  (allocated/assigned、IPv6 前缀对齐、/0 全段)
- _pack_section / build_geo_bytes / _unpack_section (长度预检、CC ISO 校验含 ZZ
  哨兵、starts 严格递增/不重叠/不倒置) / GeoDB country/asn 查询
- 二进制与 Python 逐字节一致 (实测 sha256 e5ef48dc… 同输入双算相同;
  meta 键序手动序列化, 因 serde_json Map 默认排序)

## 测试结果

- cargo test (debug): 27/27 通过; --release: 27/27; --features mimalloc-alloc: 27/27
- 差分 oracle (Python 原版同输入对照, 临时 harness 在 /tmp/oracle, 未入仓):
  - 随机 sources 3000 例: threat/fraud/rep/platform 证据串 + profile 全字段 0 不一致
  - IP 1064 例 (特殊网段边界 + 随机 v4/v6): validate/parse_any/public_unicast 0 不一致
  - parse_rir 随机 2000 行: 三段输出完全一致
  - build_geo_bytes 同输入逐字节一致

## 未覆盖 / 已知差异

- 网络抓取 (http_get 本体、威胁表下载、Geo 下载/更新/后台线程) 属网络腿;
  本腿只给缓存/解析状态机, singleflight 组装待集成腿接线
- GeoDB 文件路径读取: 提供 from_gzip/from_bytes, 读盘由调用方
- _safe_nonneg_int 的 Decimal 分支: JSON 输入无 Decimal, 不适用;
  Unicode 数字串 (如阿拉伯数字) 只认 ASCII (Python int() 认 Unicode 数字)
- py_format_float 指数形式未复刻: 本腿格式化值均钳制在 [0,100], 不可达
- build_geo_bytes built_ts: None=现在, Some(t) 原样用; Python 的 t=0 亦当现在
  (本腿 Some(0) 用 0, 该入参实际无人传 0)
- _factor_rows/_risk_bar 等展示层、SCORING_RULES 文本属 i18n/展示腿, 未移植
- profile 本地化 (_localize_profile_copy) 属 i18n 腿
