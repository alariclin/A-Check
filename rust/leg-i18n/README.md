# leg-i18n — A-Check 六语言资源

语言：zh / zh-TW / en / ja / ru / fa，默认 zh，`t()` 回退 en。
Python 基线已于 v4.17 系列删除；本目录是现行唯一资源真源，
旧提取/校验脚本（tools/extract_i18n.py 等）已随 Python 版删除，
不再存在，不要照旧文档运行。

## 交付物

| 路径 | 内容 |
|---|---|
| `assets/i18n.json` | 结构化资源（465,195 B）：STR 键表、内联条目、help、explain |
| `src/lib.rs` | `acheck-i18n` crate：Lang/t/t_format/pct_format/inline/help/explain/ru_plural |
| `build.rs` | 构建期 zstd 压缩嵌入，运行时 OnceLock 解压解析 |
| `tests/i18n_contract.rs` | 契约测试：键集/占位符/协议名/help/explain 六语一致 |

## 覆盖（契约测试断言）

- STR：**232 键 × 6 语**，六语键集全等且非空。
- 内联条目：**185 条**，其中 10 条 zh-TW 回退 zh 并标记。
- help / explain：六语齐全。
- 占位符 `{field}` 与 %-转换序列六语一致，唯一文档化例外
  `speed_ask`/ru 的 `{u4}`/`{u6}`。
- 协议名不译（SOCKS5/VLESS/Reality/Vision/Hysteria/Shadowsocks/
  XHTTP/TUIC/AnyTLS/ShadowTLS/WARP/Trojan/Trojan-Reality/CDN/
  DNSBL/IPv4/IPv6/TCP/UDP 等）；唯一文档化例外 zh/zh-TW 两处
  DNSBL 描述性译法。

## 语义

- `t(lang,key)`：本语 → en → 键名本身。
- `t_format`：本语字段齐全用本语；否则 en；否则逐字段部分格式化，
  缺字段 `<?>`；多余 args 忽略。
- `pct_format`：`%s`/`%r` 等按序位置替换，`%%`→`%`。
- `ru_plural`：俄语复数规则。

## 运行

```sh
cargo test --locked -p acheck-i18n   # 在 rust/ 目录下
```
