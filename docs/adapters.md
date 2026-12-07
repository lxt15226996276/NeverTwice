# 客户端适配器与钩子协议 / Adapters

每个客户端的钩子载荷（stdin）和返回格式（stdout / 退出码）都不一样。适配器把它们统一成 `Event`，再把 `Decision` 渲染回客户端认识的格式。

**铁律：不表态 = 客户端的中立输出，绝不能是显式 allow。** 显式 allow 会绕过客户端自己的审批和沙箱。

## 协议表

| 客户端 | 挂载文件 | 事件 | 拦截输出 | 中立输出 | 证据来源 |
|---|---|---|---|---|---|
| Antigravity | `~/.gemini/config/hooks.json`（具名钩子组） | PreToolUse（matcher `run_command`） | stdout `{"decision":"deny","reason":…}` | **空 stdout** | 新会话实测 |
| Antigravity | 同上 | Stop | stdout `{"decision":"continue","reason":…}` | 空 stdout | 实测 |
| ZCode | `~/.zcode/cli/config.json` → `hooks.events` | PreToolUse（matcher `Bash`） | exit 2 + stderr 理由 | 空 stdout，exit 0 | 实测 |
| ZCode | 同上 | Stop（载荷字段 `responsePreview`） | exit 2 + stderr 理由 | 空 stdout，exit 0 | 实测 |
| Codex | `~/.codex/hooks.json` | PreToolUse | `hookSpecificOutput.permissionDecision="deny"` + `permissionDecisionReason` | 空 stdout | 客户端源码（schema.rs） |
| Codex | 同上 | Stop | `{"decision":"block","reason":…}` | 空 stdout | 客户端实测（社区） |
| Claude Code | `~/.claude/settings.json` → `hooks` | PreToolUse / Stop | 同 Codex | 空 stdout | 公开文档，待社区实测 |

> [!WARNING]
> **Antigravity 会把 stdout `{}` 当成拒绝。** 我们在实测中踩过：没命中规则时输出了 `{}`，结果新会话里所有终端命令都被拒绝。中立输出必须是空 stdout。

## 载荷字段

| 字段 | Antigravity | ZCode | Codex / Claude Code |
|---|---|---|---|
| 工具名 | `toolCall.name` | `toolName` | `tool_name` |
| 命令 | `toolCall.args.CommandLine` | `toolInput.command` | `tool_input.command` |
| 会话 | `conversationId` | `sessionId` | `session_id` |
| 模型 | `modelName` | （无，记为客户端名） | `model`（若有） |
| 最终回复（Stop） | 读 `transcriptPath` 最后一条 MODEL/PLANNER_RESPONSE | `responsePreview` | `last_assistant_message` |
| 续跑标记 | `continuationActive` | （无） | `stop_hook_active` |

没有续跑标记的客户端，引擎用账本里的 `stop-state.json` 做防循环：同一会话 10 分钟内只打回一次。

## 新增客户端

1. 在 `nevertwice/adapters.py` 写一个 `Adapter` 子类：`parse(event, payload) -> Event`，`render(event, decision) -> (stdout, exit_code, stderr)`。
2. 在 `ADAPTERS` 注册。
3. 在 `nevertwice/selftest.py` 的 `PAYLOADS`（以及 `STOP_PAYLOADS`）补一条真实载荷样例。
4. 在 `install.py` 的 `snippet()` 写出挂载配置。
5. 在本表补一行，并写明证据来源：官方文档 / 源码 / 实测。没实测过就写“未实测”。

## 实测方法（推荐）

1. 先挂一个**只记录、不表态**的探针，拿到真实载荷形状。
2. 用一个**新会话**让模型执行一条必然命中的无害命令（例如在非 git 目录执行 `git reset --hard HEAD`）和一条正常命令。
3. 同时核对：模型收到的工具结果、账本 `hits.jsonl`、错误日志 `errors.log`。
4. 改动中立输出时，用“开启 → 探针 → 自动关闭”的受控窗口测试，避免影响其它会话。
