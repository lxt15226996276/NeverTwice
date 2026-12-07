# 实战反哺与集思广益指南 / Community Flywheel Playbook

> **核心理念**：一个人踩坑，全社区免疫。
> AI 编程助手每天在全球开发者的工作区里犯下成千上万次重复错误——有些与终端/Git 有关，有些与特定框架（Unity、React、Rust、Docker、微信小游戏、微信小程序、数据库迁移）有关，还有些是特定大模型“偷懒报假完工”的新话术。
> **NeverTwice 不靠拍脑袋编规则，每一条共享规则都来自真实开发者的实战伤口。**

---

## 一、双层工作流：先保护你自己，再自愿反哺社区

无论你通过哪种方式接入 NeverTwice（客户端 Hooks、MCP 插件、纯 CLI 垫片、Python SDK 或本地 API 网关），我们都推荐**“本地私有试验田 + 开源公共规则包”**双层结构：

```mermaid
flowchart LR
    A["1. 你在日常项目踩坑<br/>（同一错误出现第 2 次）"] --> B["2. 写入你私有的 local-rules.toml<br/>当场保护你本机所有模型与工作区"]
    B --> C["3. 实战跑 3~7 天<br/>ledger/hits.jsonl 自动统计真实拦截与误报"]
    C --> D{"是否属于跨开发者通用坑？"}
    D -->|"绑死你个人路径/私有业务"| E["永久保留在本地 local-rules.toml<br/>（绝不上传）"]
    D -->|"通用工具 / 语言 / 框架 / 假完工坑"| F["4. 跑 ntw promote 一键脱敏体检<br/>自动生成匿名实战战绩卡"]
    F --> G["5. 提交 Issue 或 PR 反哺 NeverTwice<br/>全世界接入用户同步免疫"]
```

---

## 二、三种参与反哺的方式（从“零代码随手贴”到“一键 PR”）

我们不想让“写正则表达式”或“买齐所有客户端会员”成为分享经验的门槛。你可以任选最顺手的一种方式参与集思广益：

### 方式 A：零代码门槛 · 提交一张「实战踩坑卡」（2 分钟，无需懂正则）

如果你在开发时被某个 AI 模型的重复错误折腾了，哪怕你不想自己写 TOML 规则，也欢迎直接在 GitHub 新建 **[Share a Battle-Tested AI Mistake](../../issues/new?template=share-pitfall.yml)** Issue，只需填 4 句话：
1. **哪个模型 / 客户端（或 API）** 犯的？
2. **什么技术栈 / 场景**（如 Windows PowerShell、Git、Unity、Next.js、PyTorch、SQL）？
3. **它当时干了什么蠢事**（贴一条脱敏后的真实错误命令、错误代码片段或假完工话术）？
4. **正确做法应该是什么**？

社区维护者（和其他贡献者）会把它提炼成带正反例与变异测试的标准规则包，并在规则的 `source` 字段致谢你的贡献。

---

### 方式 B：实战玩家推荐 · 本地养蛊 → `ntw promote` 一键脱敏提 PR

如果你已经在自己的 `local-rules.toml` 里写了一条规则，并在日常工作里真刀真枪跑了几天：

#### 第 1 步：在本地立规止血
在仓库外的私人 `local-rules.toml`（已在 `.gitignore` 默认忽略）写下规则。拿不准误拦率时，先设 `action = "warn"` 观察几天，确认命中全真后改成 `action = "deny"`（或 `"block"`）。

#### 第 2 步：运行 `ntw promote` 自动过四道体检门
```bash
python ntw.py promote --rule YOUR-RULE-ID --config ~/nevertwice/nevertwice.toml --pack core-shell
```

`ntw promote` 会在本地离线帮你完成 **4 项自动化检查**（绝不联网上传任何东西）：
1. **反证与变异门（Disproof & Mutation）**：验证 `counterexamples` 必命中、`negatives` 零误拦，且故意破坏正则后反例能敏锐察觉。
2. **零隐私脱敏门（Zero-PII Scan）**：自动扫描本地盘符与主目录绝对路径（如 `/Users/...`、`/home/...`、`AppData` 等）、邮箱、公网 IP、密钥特征以及你 `nevertwice.toml` 里配置的所有私有工作区名称——**只要残留一处个人痕迹，当场拦截提醒你泛化**。
3. **双语友好门（Bilingual Check）**：检查是否补齐了 `title_en` 与 `fix_en`，让中文和英文提示词环境下的模型都能看懂纠偏指令。
4. **匿名实战战绩卡（Anonymous Telemetry Card）**：从你本地 `hits.jsonl` 自动统计**纯聚合数字**（例如：`实战拦截 14 次 / 覆盖 2 个客户端 / 3 个工作区 / 活跃 5 天`），**绝不导出任何原始命令文本或会话 ID**，直接生成一段可复制粘贴到 GitHub PR 描述里的 Markdown 卡片！

#### 第 3 步：写入规则包并提交 PR
体检全绿后，加上 `--apply` 自动合入对应领域规则包（也可以新建领域包，如 `--pack rust`、`--pack docker`、`--pack react`、`--pack wechat-minigame`）：
```bash
python ntw.py promote --rule YOUR-RULE-ID --config ~/nevertwice/nevertwice.toml --pack docker --apply
python ntw.py selftest
```

---

### 方式 C：客户端生态共建 · 用 `ntw probe` 共享新客户端协议（无需暴露任何 Prompt）

一个人不可能买齐市面上所有 AI 客户端的会员（Cursor、Claude Code、Windsurf、Copilot、Trae、Zed、Devin、Kiro……）。如果你正在使用某个尚未标记为 🟢 `Live-Verified` 的客户端：

1. 把钩子临时指向脱敏探针运行一次命令：
   ```bash
   python ntw.py probe --client your-client --event PreToolUse --out ./probes --neutral "{}"
   ```
2. 打开生成的 `./probes/probe-your-client-*.json` 检查——你会看到所有具体命令、路径和提示词都已被自动抹成 `"<str:24>"` 这样的长度占位符，**只保留纯粹的 JSON 字段结构**。
3. 把这份结构样本和你的实测结论贴到 Issue 或 PR 里，就能帮所有使用该客户端的开发者点亮 🟢 `Live-Verified`！

---

## 三、我们最期待征集的“高频重灾区”规则包方向

目前内置了 `core-shell`、`file-safety`、`windows-powershell`、`unity`、`evidence` 五个规则包，非常欢迎大家按技术栈认领和扩充新规则包：

| 领域规则包（建议命名） | 典型“AI 屡教不改”案例举例 |
|---|---|
| `python.toml` | 乱用全局 `pip install` 污染系统环境而非虚拟环境/`uv`；在异步函数里调阻塞 `requests`/`time.sleep`；吞异常 `except: pass` |
| `node-frontend.toml` | 混用 `npm`/`pnpm`/`bun` 锁文件；在 Next.js Client Component 里直接引服务端密钥；手改自动生成的 OpenAPI/Prisma 产物 |
| `database-sql.toml` | 无 `WHERE` 的 `DELETE/UPDATE`；直接改历史已发布 migration 文件而非新建 migration；拼接原始 SQL 字符串 |
| `docker-infra.toml` | `docker system prune -a` 误清数据卷；Kubernetes 无 `--namespace` 直接 `kubectl delete`；把 `.env` 打进镜像层 |
| `unity.toml` / `gamedev.toml` | 手改 `.meta` GUID；误碰第三方插件目录；用 `renderer.enabled` 布尔值冒充画面实际可见 |
| `web-minigame.toml` | 微信小游戏/H5 混用浏览器 DOM API 与小游戏 Adapter；分包体积越界；未做窄屏安全区校验就报 UI 完成 |
| `evidence.toml` | 各国语言/各家模型新型“空口报完工、编造未运行测试结果”的典型话术样本与反例 |

---

## 四、什么规则应该进公共包，什么应该留本地？

- ✅ **适合反哺进公共规则包**：只要换一个开发者、换一台电脑，在同类技术栈下依然成立的错误（即使只针对某一种操作系统或某一个框架，也可以放进对应的技术栈包，用户按 `packs = [...]` 按需开启）。
- 🔒 **应该永远留在你私有的 `local-rules.toml`**：只针对你公司内部目录名（如 `OldProject_ReadOnly/`）、内部脚手架路径、个人服务器 IP 或特定业务命名规范的规则。

---

## English Summary: How Everyone Feeds Back Into NeverTwice

1. **Catch locally first**: Add recurring mistakes from your daily coding sessions to your private, git-ignored `local-rules.toml` (start with `action = "warn"`, promote to `"deny"` once proven false-positive-free).
2. **Audit & sanitize in one command**:
   ```bash
   python ntw.py promote --rule YOUR-RULE-ID --config ~/nevertwice/nevertwice.toml --pack <domain-pack>
   ```
   `ntw promote` verifies counterexamples + mutation sensitivity, blocks any accidental personal paths / workspace names / tokens, checks English + Chinese messages, and prints an **anonymous battle-test scorecard** from your local hit ledger (counts only, zero raw commands).
3. **No regex experience? No problem**: Open a **[Share a Battle-Tested AI Mistake](../../issues/new?template=share-pitfall.yml)** Issue with the raw mistake and expected fix — the community will turn it into a tested rule pack.
4. **Using a different IDE/CLI client?** Use `python ntw.py probe --client <name>` to capture a 100% redacted JSON schema (`<str:len>`) and help verify new client adapters without buying multiple subscriptions.
