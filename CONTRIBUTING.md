# 参与贡献与实战反哺 / Contributing & Community Flywheel

> **一句话使命**：一个人踩过的 AI 实战坑，让全社区所有模型、所有客户端都不再犯第二次。
> 完整图文指南与领域征集清单请读：**[实战反哺与集思广益指南 (docs/community-flywheel.md)](docs/community-flywheel.md)**。

---

## 一、三种零负担参与方式

1. **不懂正则也能贡献（2 分钟）**：直接提交 **[Share a Battle-Tested AI Mistake](../../issues/new?template=share-pitfall.yml)** Issue，贴出脱敏后的错误命令/代码/假完工话术和正确做法，由社区提炼为标准规则包并署名致谢。
2. **实战养蛊 → 一键体检提 PR（推荐）**：
   - 先在你仓库外的私有 `local-rules.toml` 跑几天真实项目（先 `action = "warn"` 观察误拦，稳定后升 `"deny"`）；
   - 运行一键脱敏体检与战绩卡生成命令：
     ```bash
     python ntw.py promote --rule YOUR-RULE-ID --config ~/nevertwice/nevertwice.toml --pack <pack-name>
     ```
   - 四道门禁（正反例与变异测试、零隐私扫描、中英双语提示、匿名实战拦截计数）全绿后，加 `--apply` 写入 `nevertwice/rulepacks/<pack-name>.toml` 并提交 PR。
3. **共享新客户端协议骨架（无需暴露任何 Prompt）**：
   - 如果你拥有尚未标记为 🟢 `Live-Verified` 的客户端会员（如 Cursor、Claude Code、Copilot、Windsurf、Trae、Devin 等），用 `python ntw.py probe --client <name>` 录制自动脱敏的 `<str:len>` JSON 结构样本提交 Issue/PR。

---

## 二、提交代码 / 规则的硬性门禁

1. **零个人信息**：`nevertwice/`、`docs/`、`examples/`、`tests/` 严禁包含个人磁盘路径、用户名、邮箱、内网地址、工作区私有项目名或密钥（CI 与 `ntw promote` 双重强制扫描）。
2. **每条规则自带反证**：必须提供 `counterexamples`（必命中）与 `negatives`（相近合法写法，不得误拦），以及 `title_en` / `fix_en` 中英双语纠偏说明。
3. **零第三方依赖 + 故障即放行（Fail-Open）**：核心只使用 Python ≥ 3.11 标准库；适配器在未命中或异常时必须输出对应客户端的中立结果，绝不越权输出显式 allow 绕过客户端沙箱（除非该客户端规范强制要求如 Cursor `beforeShellExecution`）。
4. **交卷前必跑双测试（退出码均为 0）**：
   ```bash
   python ntw.py selftest
   python -m unittest discover -s tests
   ```

---

## Contributing (English)

See **[docs/community-flywheel.md](docs/community-flywheel.md)** for the full playbook:
- **No regex needed**: Open a **[Share a Battle-Tested AI Mistake](../../issues/new?template=share-pitfall.yml)** Issue with a sanitized real failure and expected fix.
- **Battle-tested local rule**: Run `python ntw.py promote --rule YOUR-ID --config ~/nevertwice/nevertwice.toml --pack <pack>` to auto-verify counterexamples, mutation sensitivity, zero PII, bilingual hints, and generate an anonymous hit-count PR card.
- **New client contract**: Run `python ntw.py probe --client <name>` to record a redacted `<str:len>` JSON schema.
