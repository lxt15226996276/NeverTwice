# 入口文件编译器 / Compiler

## 为什么需要

多个客户端各有一份全局指令文件（`~/.codex/AGENTS.md`、`~/.gemini/GEMINI.md`、`CLAUDE.md`……）。手工同步的结果是：

- 内容互相不一致；
- 每次踩坑都往后追加一段，文件涨到 80–100 KB 以上；
- 模型的注意力被稀释，部分客户端还会静默截断超长指令。

## 模型

```
sources/sections/*.md     分节库（单一事实源，每节带元数据：tier / clients / summary / origin）
sources/tiers.toml        手工钉住哪些节必须内联（core）、哪些一定外置（knowledge）
        │
        ▼  ntw compile build
<target> 文件             <!-- nevertwice:begin --> core 节全文 + 知识索引表 <!-- nevertwice:end -->
knowledge/*.md            knowledge 节的全文，一节一个文件，所有客户端共用
```

- **core**：每次会话都必须看到的规则，内联进入口文件。
- **knowledge**：长尾专题，入口文件里只留一行索引（主题 / 何时读 / 文件名），模型遇到相关任务再读。
- **预算**：`budget_kb`（默认 25）。超出时，从未钉住的 core 节里由大到小降级为 knowledge，直到达标。
- **客户端可见性**：只出现在某一份原文件里的节，默认只对那个客户端可见，保持迁移前“谁看到什么”不变。

## 命令

| 命令 | 作用 |
|---|---|
| `ntw compile adopt` | 首次：把现有入口文件按 `## ` 拆成分节库。完全相同的节合并；一份是另一份超集时取超集；真正有分歧的保留为各客户端变体，并列出来供人工统一。 |
| `ntw compile build` | 演练：输出到 `staging/`，打印每个目标的体积变化、core/knowledge 数量、降级清单和**丢失检查**。 |
| `ntw compile build --apply` | 先备份，再写入目标。如果目标文件在 adopt 之后被别人改过（sha256 不一致），**拒绝写入**。 |
| `ntw compile check` | 检查标记是否完整、是否超预算、索引是否指向不存在的文件、标记外有没有新追加的文字。 |
| `ntw compile adopt`（再次运行） | 目标已有标记时进入“吸收”模式：只把标记外新追加的文字收进分节库，下一次 build 会把它放回正确位置。 |

## 迁移建议

1. `adopt` 后先看分歧清单，决定是否统一。
2. 在 `tiers.toml` 里钉住安全红线类的节（例如删除、凭据、换绑命令），防止被预算降级。
3. `build` 演练后，用独立脚本确认：**原文件的每一节都能在新入口里逐字找到，或在某个 knowledge 文件里逐字找到且被索引引用**。再 `--apply`。
4. 其它 agent 以后还会往入口文件里追加内容，这没关系：标记外的文字会被保留，`check` 会提示你用 `adopt` 吸收。
