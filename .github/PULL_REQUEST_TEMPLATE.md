## What does this PR contribute? / 本次 PR 贡献什么？

- [ ] New rule or rule pack (`nevertwice/rulepacks/*.toml`) — 新增防错规则或技术栈规则包
- [ ] New or live-verified client adapter (`nevertwice/adapters.py` / `ntw probe` schema) — 新增或真机验证客户端适配器
- [ ] Core engine / plane improvement (Hooks / MCP / CLI / SDK / Proxy / Compiler) — 核心或接入平面改进

## Automated Gate Evidence / 门禁验证结果

> If contributing a rule from local battle-testing, paste the output of `python ntw.py promote --rule <ID>` below:

```text
Paste `ntw promote` scorecard or `ntw selftest` + `python -m unittest discover -s tests` output here
```

## Checklist / 自检清单

- [ ] `python ntw.py selftest` exits `0`
- [ ] `python -m unittest discover -s tests` exits `0`
- [ ] Zero personal paths, usernames, internal IPs, workspace names, or tokens (`ntw promote` Zero-PII gate passed)
