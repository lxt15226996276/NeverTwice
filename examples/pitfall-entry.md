# 坑清单条目模板 / Pitfall entry template

复制到项目的坑清单（如 `Docs/Current/pitfalls-2026-12.md`）。`ntw inventory` 按 `id_pattern` 识别条目标题。

```markdown
## K-1207-SHORT-SLUG｜一句话现象

- 模型/客户端：GLM-5.4 @ ZCode        ← 必填：没有它就无法按模型统计复发
- 工作区：game-client
- 现象：看到了什么
- 根因：为什么会发生（证据：文件:行号 / 日志 / 截图路径）
- 失守的既有规则：哪条规则本该拦住却没拦住（没有就写“无”）
- 防再犯：
  - 能机检 → 规则 ID（例如 SHELL-BYTE-TRUNCATE-CJK），附反例命令
  - 不能机检 → 写进哪个知识文件 / 是否调整角色分工
- 第几次：1（同类第 2 次必须升级为门禁）
```
