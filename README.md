# NeverTwice

**简体中文** | [English](README.en.md)

> 让 AI 编程助手的**每一类错误最多只犯一次** —— 跨工作区、跨模型，不论你用的是付费 IDE 客户端、免费 MCP 插件、纯 CLI 工具，还是裸接大模型 API。

---

## 要解决的问题

当你同时在多个项目里用多种模型或编程工具时，纠错成本会发生乘法爆炸：

- 一个模型会跨会话反复犯同一种错；
- 换一个工作区，再犯一遍；
- 换一个模型或客户端，又从头犯一遍（**工作区数 × 模型数 × 复发次数**）。

只靠往 `AGENTS.md` / `CLAUDE.md` 里追加文字警告有两个死穴：
1. **文字不等于执行**：作者实测数据中，一条“禁止用 `head -c` 截断中文输出”的规则写进全局文件后，第二天同一客户端仍违反 16 次（见 [docs/case-study.md](docs/case-study.md)）。
2. **不同开发者的接入形态千差万别**：有人买 Claude Code / Cursor / Codex，有人用无 Hook 的 Cline / Trae，有人只跑 Aider 等 CLI，还有人直接调 DeepSeek / OpenAI API 自建 Agent。

---

## 核心架构：1 个规则内核 × 5 个拦截平面（v0.2）

每一类错误在 TOML 规则包里**只登记一次**（支持 `command` 命令、`file_write` 写文件、`stop` 交卷证据三类规则 + 中英双语自适应提示 + **引用文件路径真实存在性核验**），同时投射到 **5 个正交拦截平面**：

```mermaid
flowchart TD
    K["TOML 规则内核<br/>command / file_write / stop<br/>双语自适应 + 磁盘路径实核"]
    K --> P1["平面 1 · 客户端原生 Hooks<br/>Antigravity / Codex / Claude Code / ZCode<br/>Cursor / Gemini CLI / Copilot + 自定义 JSON"]
    K --> P2["平面 2 · 零依赖 MCP Server (ntw mcp)<br/>拯救无 Hook 客户端：Cline / Roo / Trae / Continue / Zed"]
    K --> P3["平面 3 · CLI 包装 & Git 钩子<br/>ntw exec / shim / wrap / git-hook<br/>Aider / OpenCode / 终端脚本物理兜底"]
    K --> P4["平面 4 · Python SDK & 本地 API 网关<br/>from nevertwice import Guard + ntw proxy<br/>直调 OpenAI / DeepSeek / OpenRouter API 自动纠偏"]
    K --> P5["平面 5 · 多格式入口编译器 (ntw compile)<br/>AGENTS.md / .cursor/*.mdc / API system_prompt.txt"]
```

### 不管你怎么接入 AI，都有至少两道硬门禁兜底

| 你的接入方式 | 推荐使用的平面 | 一行接入命令 / 代码 |
|---|---|---|
| **有 Hook 的客户端**（Codex / Claude Code / Antigravity / ZCode / Cursor / Gemini CLI / Copilot） | 平面 1（`ntw hook`） | `python ntw.py install --client cursor --config ntw.toml --target ~/.cursor/hooks.json --apply` |
| **冷门 / 自研 Hook 客户端** | 平面 1（声明式 JSON 映射）+ `ntw probe` | 在 `nevertwice.toml` 写 4 行 `[adapters.my-ide]` 字段路径，零 Python 改动接入 |
| **无 Hook 但支持 MCP 的插件**（Cline / Roo Code / Trae / Continue / Zed / Cherry Studio） | 平面 2（`ntw mcp`） | `python ntw.py install --client mcp --config ntw.toml`（暴露受控执行与交卷证据核销 4 个工具） |
| **纯 CLI 工具 / 脚本**（Aider / OpenCode / Goose / 自动化流水线） | 平面 3（`exec` / `shim` / `wrap` / `git-hook`） | `python ntw.py shim --dir ~/.ntw-shims` + `python ntw.py git-hook install --repo .` |
| **只接裸 API / 自建 Agent**（Python LangGraph / Agents SDK / 自写循环） | 平面 4（Python SDK `Guard`） | `from nevertwice import Guard`（见 [examples/api_agent_loop.py](examples/api_agent_loop.py)） |
| **其他语言直调 API**（Node / Go / Rust 调 OpenAI / DeepSeek 兼容接口） | 平面 4（`ntw proxy` 本地网关） | `python ntw.py proxy --upstream https://api.openai.com` → `OPENAI_BASE_URL=http://127.0.0.1:18787/v1` |

---

## 快速开始

需要 Python ≥ 3.11，**零第三方依赖**。

```bash
git clone https://github.com/lxt15226996276/NeverTwice.git
cd NeverTwice
python ntw.py selftest                                              # 回放全部规则 × 7+1 客户端协议 + 变异测试

# 1. 试测命令、写文件密钥检测、以及空口“完成”拦截（自动识别中英文）
python ntw.py check "git reset --hard HEAD~1"
python ntw.py check --file-write "src/app.py::KEY='ghp_1234567890abcdefghijklmnopqrstuvwxyzAB'"
python ntw.py check --event Stop "Done, everything works now."

# 2. 纯 CLI 党：拦截危险命令 / 校验 CLI Agent 收尾输出 / 安装 Git 提交前密钥门禁
python ntw.py exec -- git status
python ntw.py wrap -- your-cli-agent --task "fix bug"
python ntw.py git-hook install --repo .

# 3. 无 Hook 插件党：启动 stdio MCP Server
python ntw.py mcp

# 4. 纯 API 党：启动本地 OpenAI 兼容护栏代理（违规 tool_call / 空口完成自动打回上游重试 1 次）
python ntw.py proxy --listen 127.0.0.1:18787 --upstream https://api.openai.com
```

---

## 客户端适配器验证分级（诚实标注）

没有买齐所有客户端会员也能保证质量：协议分为三级，并提供 `ntw probe` 脱敏录制器供社区贡献真实载荷夹具（见 [docs/adapters.md](docs/adapters.md)）：

| 客户端 / 平面 | PreToolUse（命令 + 写文件） | Stop（证据 + 真实路径核验） | 验证等级 |
|---|---|---|---|
| Antigravity | ✅ | ✅ | 🟢 **Live-Verified**（真机新会话实测） |
| Codex | ✅ | ✅ | 🟢 **Live-Verified**（真机实测 + `schema.rs` 钉死） |
| ZCode | ✅ | ✅ | 🟢 **Live-Verified**（真机新会话实测） |
| Claude Code | ✅ | ✅ | 🟡 **Spec-Pinned**（官方文档契约 + CI 夹具回放） |
| Cursor | ✅（`beforeShellExecution`） | ✅（`followup_message`） | 🟡 **Spec-Pinned**（官方文档契约 + CI 夹具回放） |
| Gemini CLI | ✅（`BeforeTool`） | ✅（`AfterAgent`） | 🟡 **Spec-Pinned**（官方文档契约 + CI 夹具回放） |
| GitHub Copilot | ✅（`preToolUse`） | — | 🟡 **Spec-Pinned**（官方文档契约 + CI 夹具回放） |
| `[adapters.<custom>]` | ✅ | ✅ | 🔧 **Config-Driven**（4 行 TOML 自定义任意客户端） |
| MCP / CLI / SDK / Proxy | ✅ | ✅ | 🟢 **Live-Verified**（端到端集成测试全覆盖） |

---

## 五条设计铁律

1. **进化单位 = 门禁，不是备忘录**：同类错误第二次出现，升级为带正反例的机器规则。
2. **防模型编造假证据 + 纯问答零打扰（Grounded Evidence & Dirty-Turn Awareness）**：开启 `verify_paths = true` 时，若模型在工程回合空口声称“已改好 `src/foo.py`”却无退出码/测试计数，且该路径在工作区磁盘上不存在，直接揭穿打回；当客户端传入真实会话转录且核实本轮未调用任何写文件/终端工具（纯问答聊天）时则静默免拦，日常沟通零摩擦。
3. **每条规则自带反证 + 变异测试**：缺 `counterexamples` / `negatives` 直接拒绝加载；`selftest` 会故意破坏正则验证反例确实敏感。
4. **绝不越权、故障即放行（Fail-Open）**：未命中或内部异常时严格返回对应客户端的中立输出，永不卡死会话、永不绕过客户端自有沙箱。
5. **零个人信息与零依赖**：纯 Python 标准库实现；`ntw probe` 自动脱敏所有字符串值，只录 JSON 骨架。

---

## 集思广益：把你的实战踩坑反哺给全社区

AI 在不同技术栈（Python、React/Next.js、Rust、Docker、SQL、Unity、微信小游戏……）下每天都在犯不同的重复错误。NeverTwice 内置了**“本地私有养蛊 → 一键脱敏反哺”**飞轮（详见 **[实战反哺与集思广益指南](docs/community-flywheel.md)**）：

1. **先护自己**：把日常遇到的新坑写进你本地私有的 `local-rules.toml`（不上传 Git），跑几天实战观察 `hits.jsonl` 确认零误报。
2. **一键脱敏体检（`ntw promote`）**：
   ```bash
   python ntw.py promote --rule YOUR-RULE-ID --config ~/nevertwice/nevertwice.toml --pack docker
   ```
   自动完成 **正反例与变异测试 + 个人路径/私有工作区零残留扫描 + 中英双语检查 + 匿名实战拦截计数卡生成**，合格后加 `--apply` 即可合入规则包提 PR。
3. **零代码随手贡献**：不想写正则？直接填一张 2 分钟的 **[实战踩坑卡 Issue](../../issues/new?template=share-pitfall.yml)**（贴出错误样本 + 正确做法），社区帮你变成全球共享门禁！
4. **点亮更多客户端**：用 `python ntw.py probe --client <name>` 录制自动抹除内容的 `<str:长度>` JSON 骨架，帮社区点亮更多 🟢 `Live-Verified` 客户端。

## 相关项目与许可证

- 姊妹项目：[AiAgentWorkflow](https://github.com/lxt15226996276/AiAgentWorkflow)（多客户端协作开发工作流框架） · [kit-ai-mech-coach](https://github.com/lxt15226996276/kit-ai-mech-coach)（零母仓可拔插现场 AI 机制导师插件包）。
- 许可证：[MIT](LICENSE)
