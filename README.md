# Privacy Guard Hook (`privacy-guard-hook`)

面向 **QwenPaw（SDK 1.0+）** 的本地隐私脱敏与可逆还原 Hook 插件。  
在用户消息发往云端大模型之前（`HookPhase.PRE_DISPATCH`）自动识别并替换为确定性占位符（如 `⟪PG:CN_PHONE:001⟫`），映射表仅存于工作区隔离的本地持久化存储；模型生成草稿后，可随时通过本地工具或 `/privacy restore` 一键还原原文。

> **零第三方依赖**：纯 Python 标准库实现，不发起任何外部网络请求，严格遵循 `qwenpaw.plugins` 公开 SDK 契约（无 `qwenpaw.app.*` 或内部私有模块导入）。

---

## 为什么需要它（解决哪些真实边界问题）

日常把合同条款、报销账单、代码报错发给个人 AI 助手时，普通正则脱敏往往有三个痛点：
1. **误伤太严重**：18 位订单号/运单号被当成身份证号，16 位时间戳/流水号被当成银行卡，`127.0.0.1` 调试地址被抹掉。
2. **上下文指代断裂**：同一个手机号在一段话里出现两次，被脱敏成两个不同字符后，大模型无法判断“甲方电话是否一致”。
3. **脱敏后不可逆**：AI 帮你润色好的邮件或合同草稿全是 `***`，还得自己手动填回原信息。

`privacy-guard-hook` 针对这些边界做了确定性工程处理：

| 识别类别 | 校验 / 边界处理逻辑 | 默认模式 (`standard`) | 严格模式 (`strict`) |
| :--- | :--- | :---: | :---: |
| `PRIVATE_KEY` | 多行 PEM 私钥块（`BEGIN ... PRIVATE KEY`） | 脱敏 | 脱敏 |
| `API_KEY` | OpenAI/DashScope (`sk-...`)、GitHub PAT (`ghp_`/`github_pat_`)、AWS (`AKIA...`)、Google (`AIza...`)、Slack Token | 脱敏 | 脱敏 |
| `JWT` | 三段式 `eyJ...eyJ...` Bearer/JWT 凭据 | 脱敏 | 脱敏 |
| `CN_ID` | **GB 11643-1999 校验位 + 合法公历生日双重校验**（普通 18 位订单号不误伤） | 脱敏 | 脱敏 |
| `BANK_CARD` | **Luhn 算法校验 + 剔除全同/双数字伪序列**（支持空格/连字符分组） | 脱敏 | 脱敏 |
| `EMAIL` | 标准邮箱地址 | 脱敏 | 脱敏 |
| `CN_PHONE` | 中国大陆手机号（兼容 `+86` / `86-`，避免切碎长数字串） | 脱敏 | 脱敏 |
| `CUSTOM` | 用户自定义敏感词（人名、公司名、项目代号，按最长优先匹配） | 脱敏 | 脱敏 |
| `IPV4` | 公网/内网 IPv4（**自动放行 `127.0.0.1` / `0.0.0.0` / 版本号**） | 放行 | 脱敏 |

---

## 工作流程

```text
用户输入（含真实手机号 / 身份证 / API Key / 自定义项目代号）
        │
        ▼
[HookPhase.PRE_DISPATCH, priority=10]
  ├─ block_secrets 模式：检测到高危凭据（API_KEY / JWT / PRIVATE_KEY）直接短路拦截，不发往外部模型
  └─ standard / strict 模式：
        1. 按优先级与最长匹配消解重叠区间（同一敏感值跨多轮复用同一占位符）
        2. 写入工作区隔离本地 Vault（per-workspace asyncio.Lock 串行保护）
        3. 审计日志仅记录掩码预览（如 138****5678），绝不落盘原文
        4. 通过 replace_input 替换输入 + ContextInjection 告知模型原样保留 ⟪PG:...⟫ 占位符
        │
        ▼
云端大模型（只看到 ⟪PG:CN_PHONE:001⟫，看不到真实敏感数据）
        │
        ▼
本地还原：调用 `privacy_restore` 工具 或 直接输入 `/privacy restore <文本>`
```

---

## 提供的 QwenPaw 能力

1. **Runtime Hook（`HookPhase.PRE_DISPATCH`）**
   - `privacy_guard_pre_dispatch`（`priority=10`）：自动脱敏替换输入并注入系统提示词；在 `block_secrets` 模式下直接 `action="reply"` 拦截高危密钥外泄。
2. **4 个本地工具（`ToolSpec`）**
   - `privacy_redact`：对指定文本执行脱敏或 `dry_run=true` 预检。
   - `privacy_restore`：按本地映射库还原占位符（支持按 `categories` 参数做部分还原，例如只还原姓名、继续保留手机号脱敏）。
   - `privacy_audit_report`：查看当前工作区的脱敏统计与最近拦截记录（仅掩码预览）。
   - `privacy_manage_policy`：切换保护模式、增删自定义敏感词或清空映射库。
3. **Slash 快捷命令（`/privacy`，别名 `/pg`）**
   - `/privacy status`：查看当前模式、映射库条数与自定义敏感词
   - `/privacy mode <standard|strict|block_secrets|off>`：即时切换保护级别
   - `/privacy watch <敏感词>` / `/privacy unwatch <敏感词>`：管理自定义敏感词
   - `/privacy restore <含占位符文本>`：不经大模型，纯本地即时还原
   - `/privacy audit`：查看脱敏审计摘要
   - `/privacy clear`：清空当前工作区映射库

---

## 目录结构

```text
qwenpaw-plugin-privacy-guard/
├── plugin.json                        # QwenPaw SDK 1.0 插件清单
├── main.py                            # Hook + 4 Tools + /privacy Command 注册入口
├── redactor.py                        # 零依赖脱敏与可逆还原引擎（GB 11643 / Luhn / 重叠消解）
├── storage_store.py                   # 工作区隔离异步持久化与并发锁管理
├── demo_cli.py                        # 5 秒可复现的本地交互演示脚本
├── requirements.txt                   # 零第三方依赖
└── tests/
    ├── test_redactor.py               # 校验算法与边界条件单元测试
    └── test_plugin_sdk_contract.py    # SDK 1.0 契约、Hook/Tool/Command 端到端与 AST 合规测试
```

---

## 快速体验与复现验证

### 1. 5 秒本地演示（无需配置大模型 API Key）
```bash
python demo_cli.py
```

### 2. 运行全部单元测试与 SDK 契约合规测试
```bash
python -m unittest discover -s tests -v
```

### 3. 在已安装 QwenPaw 的环境中进行官方合规检查
```bash
python -m qwenpaw.plugins.check .
python -m qwenpaw.plugins.check . --runtime
```

---

## License

Apache License 2.0
