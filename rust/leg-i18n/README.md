# leg-i18n — A-Check Rust 重写 腿B (i18n 六语言)

基线: `../../旧 Python 基线 acheck.py（已删除）`（仓库根）
(v4.17 系列基线, 24263 行, sha256 `e6ea918c…09b4`, 与契约 `contracts/acheck-cli.md` 一致)。
语言: zh / zh-TW / en / ja / ru / fa, 默认 zh, T() 回退 en。

## 交付物

| 路径 | 内容 |
|---|---|
| `assets/i18n.json` | 结构化资源 (439,785 B): STR 键表、T() 调用元数据、内联 `_L` 条目、help、explain |
| `src/lib.rs` | `acheck-i18n` crate: Lang/t/t_format/pct_format/inline/help/explain/ru_plural |
| `build.rs` | 构建期 zstd-19 压缩嵌入 (59,790 B, 原文 13.6%), 运行时 OnceLock 解压解析 |
| `tools/extract_i18n.py` | AST 提取器 (不 import 基线), 幂等重生成 assets/i18n.json |
| `tools/validate_i18n.py` | 键集全等+占位符+协议名+逐字比对校验, 失败 exit 1 |
| `tests/i18n_contract.rs` | 9 个契约测试 (独立于 Python 校验复核同一资源) |
| `progress.md` | 本腿进度与缺口 |

## 覆盖 (实测)

- STR/T(): **219 键 × 6 语**, 六语键集全等, 值与基线逐字一致; 字面 T() 调用
  563 处覆盖 218 键, 余 `private_ip` 经 `parse_any_ip` 动态错误键到达
  (`T(ver)` @24087/@24223, 另一动态键 `invalid_ip`), 有效覆盖 **219/219**。
- 内联 `_L()`: **176 条** (const 79 / pct_format 95 / conditional 1 /
  starred_tuple 1=`_L(*SHORTCUT_AC_RISK)`), 每条六语模板 + %-参数表达式源码
  (逐语记录, 6 条参数含本地化子表达式); 10 条无 zh-TW, 按基线回退 zh 物化
  并以 `zhtw_fallback_zh` 标记。
- help: 6 语模板 (`{title}`/`{version}` 占位符); explain: SCORING_RULES 6 语原文。
  回放验证: 基线实跑六语 `--help`/`--explain`/`--explain --json` 输出与资源
  渲染 (+print 尾换行) **逐字一致**。
- 占位符: STR 与 _L 的 `{field}` 集合、%-转换序列六语一致, 唯一例外
  `speed_ask`/ru 多 `{u4}`/`{u6}` (俄语复数单位, 调用点恒供, 他语忽略多余
  kwargs) — 校验脚本与 Rust 测试均以文档化例外放行, 其余不一致即失败。
- 协议名不译: en 含 SOCKS5/VLESS/REALITY/Reality/Vision/Hysteria/Shadowsocks/
  XHTTP/TUIC/AnyTLS/ShadowTLS/WARP/Trojan/Trojan-Reality/CDN/DNSBL/IPv4/IPv6/
  TCP/UDP 时, 同条目其余五语必须原样含该词。唯一基线例外: zh/zh-TW 两处
  `_L` 把 DNSBL 写成「IP地址黑名单数据库」(@15024/@15210), 提取保真不改译,
  校验以文档化例外记录。

## 语义对齐

- `t(lang,key)`: 本语 → en → 键名本身 (基线 T 无参)。
- `t_format`: 本语字段齐全用本语; 否则 en 字段齐全用 en; 否则逐字段部分
  格式化缺字段 `<?>` (基线 _T_BAD_FIELD); 多余 args 忽略。
- `pct_format`: `%s`/`%r`/其他转换按序位置替换, `%%`→`%`; 数值格式
  (如 `%.1f`, 仅 STR 模板) 由调用方 format! 预格式化 (_L 模板只有 %s/%r)。
- `help(lang,version)` 渲染后调用方 println! 复现基线尾换行;
  `explain(lang)` 原文以 `\n` 开头, 同理。
- `ru_plural`: 基线 `_ru_plural` 整数路径 (浮点/非有限路径未移植, 见缺口)。

## 运行

```sh
python3 tools/extract_i18n.py     # 重生成资源 (幂等)
python3 tools/validate_i18n.py    # 校验, OK/FAIL + exit code
PATH=$HOME/.cargo/bin:$PATH RUSTUP_TOOLCHAIN=stable cargo test --offline
```

## 缺口 / 未覆盖 (交集成腿)

1. 基线其他本地化表不在本腿范围: 地理名本地化表 (约 L3822 起国家/地区名)、
   测速地区名 (约 L13928)、菜单语言名 (L24119/L24132)、L5264 等 lang-keyed
   dict — 属 geo/功能腿, 集成时需另行提取, 否则这些路径仍为英文/中文。
2. `_ru_plural` 浮点路径 (小数返 few、非有限返 many) 未移植, 仅整数路径;
   调用点若传 float 需补。
3. `format_fields` 不实现 Python format spec 二次格式化 (`{x:.2f}` 等):
   基线 STR/help 模板无非空 spec (实测 62 处字段 spec 全空), 无现行影响。
4. DNSBL zh/zh-TW 描述性译法为基线原文, 是否改回原名待用户/集成裁决,
   本腿不擅自改译 (回放保真优先)。
