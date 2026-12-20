# 路线图 / Roadmap

- [ ] Codex、Claude Code 的 Stop 门禁实测（欢迎社区提交实测记录）
- [x] 更多客户端适配器：Cursor、Gemini CLI、Copilot CLI（Spec-Pinned 契约 + 夹具回放；OpenCode 等持续欢迎社区 `ntw probe` 夹具）
- [x] 写文件类规则（`kind = "file_write"`，PreToolUse + `ntw git-hook` 拦截密钥与受保护写入）
- [ ] PostToolUse 字节检查：BOM / 换行风格被意外改变
- [ ] `ntw replay`：通用的历史载荷回放，计算规则命中率与误拦率
- [ ] 账本跨机器汇总（只汇总规则 ID 与计数，不上传命令原文）
- [ ] 入口文件编译器：按任务关键词在会话开始时注入相关知识（SessionStart / PreInvocation）
- [ ] 社区规则包索引
