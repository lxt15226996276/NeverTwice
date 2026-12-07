# 架构 / Architecture

```mermaid
flowchart TD
    subgraph Client["任一 AI 客户端"]
        T["工具调用 / 结束本轮"]
    end
    T -->|"stdin 载荷"| AD["adapters.py<br/>parse → Event"]
    AD --> EN["engine.evaluate<br/>纯函数"]
    RP["nevertwice/rulepacks/*.toml + 本地规则"] --> EN
    EN --> DE["Decision<br/>none / warn / deny / block"]
    DE --> RD["adapters.py<br/>render → stdout / exit code"]
    RD -->|"拦截理由 + 正确做法"| Client
    EN --> LG["ledger/hits.jsonl"]
    LG --> RE["ntw report"]
```

## 错误治理阶梯

| 等级 | 形态 | 何时用 |
|---|---|---|
| L0 | 项目坑清单的一条记录 | 第一次发生 |
| L1 | 知识文件 + 入口索引（`ntw compile`） | 判断类、方法类，无法机检 |
| L2 | `action = "warn"` | 能机检但误拦风险不确定 |
| L3 | `action = "deny"` / `"block"` | 能写成确定性检查 |
| L4 | 调整角色分工（把这类任务调离某个模型） | 某模型在某类错误上换了规则仍复发 |

**晋升规则**：同一类错误漏到人面前第 2 次，必须从 L0/L1 升到 L2 以上；做不成检测器的，写明原因。

## 模块

| 模块 | 职责 |
|---|---|
| `config.py` | 读取 `nevertwice.toml`：工作区、规则包、账本目录、编译/盘点配置 |
| `rules.py` | 规则解析与校验（缺反例即加载失败）、命令匹配、收尾匹配 |
| `adapters.py` | 各客户端载荷解析与输出渲染 |
| `engine.py` | 求值、账本、防循环、fail-open 钩子入口 |
| `selftest.py` | 规则样例 × 客户端、变异测试、协议契约、fail-open |
| `compiler.py` | 分节库 → 入口文件（标记、预算、吸收、漂移检查） |
| `inventory.py` | 坑清单 → 索引 + 矩阵 |
| `report.py` | 账本统计与升级建议 |
| `install.py` | 生成 / 合并各客户端钩子配置（默认只打印，写入前备份） |
