# 参与贡献 / Contributing

## 最有价值的贡献：一条新规则

你的 AI 助手反复犯过的错，就是一条好规则的原料。提交规则请满足：

1. **放对规则包**：通用 shell/git 类放 `nevertwice/rulepacks/core-shell.toml`；平台/引擎特定的放对应包，或新建一个包（文件名即包名）。
2. **必填字段**：`id`（全大写短横线）、`kind`（`command` 或 `stop`）、`title`、`fix`（告诉模型正确做法，而不是只说“不许”）、`source`（这条规则从哪次真实事故来）。
3. **必须带反证**：
   - `counterexamples`：真实出过错的命令或回复，**必须**命中；
   - `negatives`：相近但合法的写法，**不得**命中。至少给 3 条，越像越好。
4. **先 warn 再 deny**：误拦风险不确定的规则，先用 `action = "warn"` 提交，附上你在真实日志上回放的命中率。
5. 跑 `python ntw.py selftest` 和 `python -m unittest discover tests`，两者都必须 exit 0。

## 新增客户端适配器

见 [docs/adapters.md](docs/adapters.md#新增客户端)。必须写明协议来源（官方文档 / 源码 / 实测），并在 `nevertwice/selftest.py` 的 `PAYLOADS` 中补一个样例载荷。**中立输出不得是 allow。**

## 硬性约定

- **零个人信息**：仓库内不得出现个人磁盘绝对路径、用户名、内网地址、账号或令牌。个人配置放在仓库外（见 `examples/nevertwice.example.toml`）。
- **零第三方依赖**：核心只用 Python 标准库。
- **fail-open**：任何新代码路径出错时必须走“不拦截 + 写错误日志”。
- 改动行为时同步更新 `CHANGELOG.md`。

## Contributing (English)

Best contribution: a rule for a mistake your agent keeps making, with real counterexamples and near-miss negatives.
Run `python ntw.py selftest` and `python -m unittest discover tests` (both exit 0). No personal paths, no third-party deps,
fail-open everywhere, and the neutral output of an adapter must never be an explicit allow.
