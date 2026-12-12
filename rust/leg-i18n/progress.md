# Phase2 腿B i18n progress

- 2026-12-10 23:20 PST 开工, 只写 leg-i18n/; 基线 v4.15.2 sha e6ea918c 与契约一致。
- [x] AST 提取: STR 219 键×6 语键集全等; T() 字面 563 处/218 键 + 动态 T(ver)×2
      (private_ip/invalid_ip, 有效覆盖 219/219); _L 176 条六语 (10 条 zh-TW 回退 zh);
      help 6 语模板; explain SCORING_RULES 6 语。
- [x] assets/i18n.json 439,785 B; build.rs zstd-19 嵌入 59,790 B (13.6%)。
- [x] tools/extract_i18n.py 幂等; tools/validate_i18n.py 全过
      (键集/占位符/协议名/逐字比对; 例外: speed_ask ru {u4}/{u6}、
      DNSBL zh/zh-TW 基线描述性译法×2 条)。
- [x] 回放: 基线实跑六语 --help/--explain/--explain --json 与资源渲染逐字一致。
- [x] cargo test --offline (RUSTUP_TOOLCHAIN=stable, cargo 1.100.1): 9/9 过。
- 缺口: geo/测速地区等其他 lang-keyed 本地化表不在本腿 (见 README 缺口 1);
  _ru_plural 浮点路径未移植; format spec 二次格式化未实现 (基线无此用法)。
- 下一步 (集成腿): crate 并入 workspace, 调用点以 t/t_format/inline_template
  替换 T/_L, pct 参数表达式按条目 pct_args 逐语接线。
