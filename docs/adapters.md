# 客户端适配器与五大接入平面 / Adapters & Planes

## 一、客户端 Hook 协议表（平面 1）

**铁律：不表态 = 该客户端要求的中立输出（绝不越权绕过客户端自有沙箱，也绝不因格式不符误触发拒绝）。**

| 客户端 | 配置文件 | 事件映射 | 拦截输出 | 中立输出 | 验证等级 |
|---|---|---|---|---|---|
| `antigravity` | `~/.gemini/config/hooks.json` | `PreToolUse` / `Stop` | `{"decision":"deny","reason":…}` / `{"decision":"continue","reason":…}` | **空 stdout**（`{}` 会被判拒绝） | 🟢 **实测 (Live)** |
| `codex` | `~/.codex/hooks.json` | `PreToolUse` / `Stop` | `hookSpecificOutput.permissionDecision="deny"` / `{"decision":"block","reason":…}` | 空 stdout | 🟢 **实测 (Live)** + 源码 |
| `zcode` | `~/.zcode/cli/config.json` | `PreToolUse` / `Stop` | `exit 2` + stderr 理由 | 空 stdout，`exit 0` | 🟢 **实测 (Live)** |
| `claude-code` | `~/.claude/settings.json` | `PreToolUse` / `Stop` | 同 `codex` | 空 stdout | 🟡 **文档钉死 (Spec)** |
| `cursor` | `~/.cursor/hooks.json` 或 `.cursor/hooks.json` | `beforeShellExecution` / `stop` | `{"permission":"deny","user_message":…,"agent_message":…}` / `{"followup_message":…}` | `{"permission":"allow"}` / `{}` | 🟡 **文档钉死 (Spec)** |
| `gemini-cli` | `~/.gemini/settings.json` | `BeforeTool` / `AfterAgent` | `{"decision":"deny","reason":…}`（两事件同构） | `{}` | 🟡 **文档钉死 (Spec)** |
| `copilot` | `.github/hooks/nevertwice.json` | `preToolUse` | `{"permissionDecision":"deny","permissionDecisionReason":…}` | `{"permissionDecision":"allow"}` | 🟡 **文档钉死 (Spec)** |

---

## 二、免改源码接入任意未知客户端（`[adapters.<name>]`）

如果你用的客户端不在上表，直接在 `nevertwice.toml` 声明 JSON 点号路径即可通过 `ntw.py hook --client my-ide` 运行：

```toml
[adapters.my-ide]
tool_path = "tool.name"
command_path = "tool.args.cmd"
file_path = "tool.args.path"
content_path = "tool.args.content"
final_text_path = "assistant.text"
session_path = "sessionId"
cwd_path = "cwd"
neutral_stdout = "{}"
deny_template = '{"decision": "deny", "reason": {reason_json}}'
deny_exit_code = 0
block_template = '{"decision": "block", "reason": {reason_json}}'
block_exit_code = 0
```

不知道新客户端发来的 JSON 长什么样？先挂脱敏探针录一次骨架（自动把命令与路径替换成 `<str:长度>`，零隐私泄漏）：

```bash
python ntw.py probe --client my-ide --event PreToolUse --out ./probes --neutral "{}"
```

---

## 三、没有 Hook 的客户端 / 纯 CLI / 裸 API 怎么接？

1. **无 Hook 但支持 MCP（Cline / Roo Code / Trae / Continue / Zed / Cherry Studio）**：
   - 运行 `python ntw.py install --client mcp --config ntw.toml` 生成 `mcpServers.nevertwice` 配置。
   - 在规则文件中加一句：“执行高风险命令使用 `nevertwice_guarded_exec`，声称任务完成前必须调用 `nevertwice_verify_completion` 核销证据文件。”
2. **纯 CLI 工具（Aider / OpenCode / 脚本）**：
   - `python ntw.py shim --dir ~/.ntw-shims --config ntw.toml`，将 `~/.ntw-shims` 放到 `PATH` 最前；
   - `python ntw.py git-hook install --repo . --config ntw.toml` 在 Git 提交前自动扫描暂存区新增行的硬编码密钥与禁写路径；
   - 单次批处理命令用 `python ntw.py wrap -- <cli-agent-cmd>` 包裹，对最终输出执行证据门禁。
3. **裸调大模型 API**：
   - Python 进程内：`from nevertwice import Guard`（见 `examples/api_agent_loop.py`）；
   - 跨语言 HTTP：`python ntw.py proxy --listen 127.0.0.1:18787 --upstream https://api.openai.com`，把客户端 `BASE_URL` 指向 `http://127.0.0.1:18787/v1`。
