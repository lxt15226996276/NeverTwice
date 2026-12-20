# 编写规则 / Writing rules

规则写在 TOML 规则包里（`nevertwice/rulepacks/*.toml`，或你自己的文件，通过配置 `[rules] extra` 引入）。

## 命令规则（kind = "command"）

在 PreToolUse 时检查 shell 命令文本。

```toml
[[rule]]
id = "GIT-DESTRUCTIVE-UNSIGNED"         # 全大写短横线，全局唯一
kind = "command"
title = "未经用户放行执行不可逆 git 操作"
source = "哪次真实事故（必填，便于复盘）"
pattern = '\bgit\s+(reset\s+--hard|clean\s+-[a-zA-Z]*f)'   # Python 正则，忽略大小写
unless = 'optional-regex'               # 可选：命中它就放行
clients = ["antigravity"]               # 可选：只对部分客户端生效
strip_quotes = true                     # 可选：匹配前去掉引号内文本
action = "deny"                         # deny | warn
fix = "告诉模型正确做法（会原样回传给模型）"
counterexamples = ["git reset --hard HEAD~1"]       # 必须命中
negatives = ["git reset --soft HEAD~1"]             # 不得命中
```

## 写文件规则（kind = "file_write"）

在 PreToolUse（写文件工具）及 `ntw git-hook check-staged` 时检查目标文件路径与写入内容（如防止硬编码密钥或误写受保护路径）。

```toml
[[rule]]
id = "SECRET-IN-SOURCE"
kind = "file_write"
title = "禁止向源码写入硬编码密钥或私钥"
source = "real credential leak incident"
path_pattern = '\.(py|js|ts|cs|json|toml|ya?ml)$'   # 可选：按目标路径限定
pattern = 'ghp_[A-Za-z0-9]{36}|-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----'
action = "deny"
fix = "从环境变量或未入库的本地配置文件读取密钥，严禁硬编码到源码。"
counterexamples = ["src/app.py::KEY='ghp_1234567890abcdefghijklmnopqrstuvwxyz'"]
negatives = ["src/app.py::KEY=os.environ['GH_TOKEN']"]
```

## 收尾规则（kind = "stop"）

在模型想结束本轮时，检查它的最终回复。

```toml
[[rule]]
id = "CLAIM-WITHOUT-EVIDENCE"
kind = "stop"
claim = '已(经)?(完成|修复)|\bdone\b'     # 声称完成
negation = '(未|没有)(完成|修复)'          # 先从文本里去掉这些，再判断 claim
evidence = 'exit\s*code\s*\d|\.py\b'      # 只要出现任一证据标记就放行
min_chars = 4
action = "block"                          # block | warn
```

## 写好规则的要点

1. **`fix` 比 `title` 重要。** 模型被拦下后，会照着 `fix` 改写法。只说“不许”，它会换个写法绕过去。
2. **反例要来自真实日志。** 越接近真实出错的命令越好。
3. **放行样本要“擦边”。** 例如 `git reset --soft`、`--force-with-lease`、引号里的 `&&`。
4. **先 warn 后 deny。** 用真实历史回放算出命中率，抽样确认都是真问题，再升级为 deny。
5. **前提会过期。** 规则依赖的环境事实变了（比如 PATH 里的 python 已经不是商店桩），就撤销规则，并在规则包里留一行注释说明为什么撤销。

## 已知局限

- 命令规则是文本匹配。命令被包在字符串里（例如 `cmd /c "git reset --hard"`）时：开了 `strip_quotes` 会漏拦，不开又可能误拦“只是在字符串里提到这条命令”的情况。破坏性操作默认不开 `strip_quotes`，宁可误拦。
- 收尾规则依赖关键词，只能抓“空口说完成”的明显情况，不能判断证据是否真实。证据真实性仍要靠独立验收。
