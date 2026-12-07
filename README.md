# NeverTwice

**简体中文** | [English](README.en.md)

> 让 AI 编程助手的**每一类错误最多只犯一次**，跨工作区、跨模型、跨客户端都算数。

---

## 要解决的问题

你同时用好几个 AI 编程客户端（Codex、Claude Code、Gemini/Antigravity、ZCode/GLM……），开了好几个工作区。

- 一个模型会反复犯同一种错；
- 换一个工作区，同一个模型再犯一遍；
- 换一个模型，又从头犯一遍。

于是你要纠正的次数是 **工作区数 × 模型数 × 复发次数**。

常见做法是把教训写进 `AGENTS.md` / `CLAUDE.md` / `GEMINI.md`。但这有两个问题：

1. **文字不等于执行**。在作者的真实数据里，一条“禁止用 `head -c` 截断中文输出”的规则写进全局文件后，第二天同一个客户端仍然违反了 16 次（见 [docs/case-study.md](docs/case-study.md)）。
2. **文件越写越长，模型越不读**。多份全局文件手工同步，很快就互相不一致，体积膨胀到 100 KB 以上。

## NeverTwice 怎么做

把每一类错误在**一个地方登记一次**，然后尽量变成**机器拦截**，让所有客户端共用：

| 组件 | 作用 |
|---|---|
| **规则包** `nevertwice/rulepacks/*.toml` | 每条规则 = 检测模式 + 正确做法 + **必须命中的反例** + **不得误拦的样本** |
| **钩子引擎** `ntw hook` | 一份规则，适配多个客户端的 PreToolUse / Stop 钩子；命中就拦下，并把正确做法告诉模型 |
| **证据门禁** `evidence` 规则包 | 模型说“完成了 / 修好了”却拿不出命令、退出码、文件路径等证据时，打回让它补证据 |
| **入口文件编译器** `ntw compile` | 一个分节库 → 多份 `AGENTS.md`/`GEMINI.md`：常用规则内联，长尾知识变成按需读取的索引，强制体积预算 |
| **坑清单盘点** `ntw inventory` | 把散落在各项目的“踩坑记录”整理成索引 + 错误类型 × 工作区 × 客户端矩阵 |
| **命中账本与周报** `ntw report` | 记录每次拦截（规则 × 模型 × 工作区），提示哪些规则该从“提醒”升级为“拦截” |

```mermaid
flowchart LR
    R["nevertwice/rulepacks/*.toml<br/>一类错误登记一次"] --> H["ntw hook"]
    H --> A1[Codex]
    H --> A2[Claude Code]
    H --> A3[Antigravity]
    H --> A4[ZCode]
    H --> L["ledger/hits.jsonl"]
    L --> P["ntw report<br/>升级 / 复核建议"]
    P -->|"漏出 ≥2 次"| R
    S["分节库"] --> C["ntw compile"]
    C --> E["AGENTS.md / GEMINI.md …<br/>≤ 预算"]
    C --> K["knowledge/*.md 按需读"]
```

## 快速开始

需要 Python ≥ 3.11（用到标准库 `tomllib`），无第三方依赖。

```bash
git clone https://github.com/lxt15226996276/NeverTwice.git
cd NeverTwice
python ntw.py selftest                       # 回放所有规则样例 + 客户端协议契约

cp examples/nevertwice.example.toml ~/nevertwice/nevertwice.toml   # 改成你的工作区
python ntw.py check "git reset --hard HEAD~1"                       # 试一条命令
python ntw.py check --event Stop "好的，已经修复了，你再试试。"       # 试一句“完成声明”

# 生成某个客户端的钩子配置（默认只打印；--apply 前会自动备份）
python ntw.py install --client codex --config ~/nevertwice/nevertwice.toml --target ~/.codex/hooks.json
python ntw.py install --client codex --config ~/nevertwice/nevertwice.toml --target ~/.codex/hooks.json --apply
```

各客户端的挂载位置和协议细节见 [docs/adapters.md](docs/adapters.md)。

## 客户端支持

| 客户端 | PreToolUse 拦截 | Stop 证据门禁 | 验证状态 |
|---|---|---|---|
| Antigravity | ✅ | ✅ | 新会话实测 |
| ZCode | ✅ | ✅（exit 2） | 新会话实测 |
| Codex | ✅ | ✅ | 按客户端源码钉死协议，夹具测试 |
| Claude Code | ✅ | ✅ | 按公开文档实现，欢迎社区实测 |

新增客户端只需要写一个 adapter（约 30 行），见 [docs/adapters.md](docs/adapters.md#新增客户端)。

## 设计原则

1. **进化单位 = 门禁，不是备忘录**。同类错误第二次出现，必须变成带反例的机器检查。
2. **每条规则自带反证**。没有 `counterexamples` 和 `negatives` 的规则加载失败；`selftest` 还会做变异测试，确认测试本身有效。
3. **绝不越权放行**。没命中时输出客户端的“中立”结果，从不输出 allow，不绕过客户端自己的审批和沙箱。
4. **故障即放行（fail-open）**。钩子内部出错时一律不拦，并写入错误日志，永远不会因为 NeverTwice 本身的 bug 卡死你的客户端。
5. **证据分级，不确定就写出来**。分类统计标注“启发式（猜测级）”；没实测过的协议在文档里写明。

## 目录结构

```
nevertwice/            核心：config / rules / adapters / engine / compiler / inventory / report / install / selftest
nevertwice/rulepacks/  内置规则包：core-shell / windows-powershell / unity / evidence
examples/              配置样例、坑清单条目模板
docs/                  架构、规则编写、客户端协议、编译器、案例研究、路线图
tests/                 单元测试（python -m unittest）
ntw.py                 免安装启动器
```

## 相关项目

- [AiAgentWorkflow](https://github.com/lxt15226996276/AiAgentWorkflow)：多 AI 客户端协作开发工作流（单一规则源、交接体系、机器门禁）。NeverTwice 专注其中“错误不二犯”这一环，可以单独使用，也可以和它搭配。
- 思路参考：[rulesync](https://github.com/dyoshikawa/rulesync)、[ruler](https://github.com/intellectronica/ruler)（规则单源同步），[lefthook](https://github.com/evilmartians/lefthook)、[ast-grep](https://github.com/ast-grep/ast-grep)（确定性门禁）。

## 参与贡献

最有价值的贡献是**新规则**：你的 AI 助手反复犯过的错，加上真实的反例命令。见 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 许可证

[MIT](LICENSE)
