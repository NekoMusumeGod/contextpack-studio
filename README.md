# ContextPack Studio

**100% 离线、零依赖的 AI 代码库上下文打包与密钥自动脱敏工作台（Web + CLI）**  
**100% Offline, Zero-Dependency AI Codebase Packer & Automatic Secret Redactor (Web + CLI)**

- **Live Online Tool / 在线直接使用（零上传，纯浏览器内存处理）**: https://nekomusumegod.github.io/contextpack-studio/

---

## 为什么用 ContextPack Studio？

每次把代码片段粘贴进 Claude / ChatGPT / Gemini 前，你都有两个痛点：
1. **怕误粘密钥**：`.env`、AWS Key、OpenAI/Anthropic Key、Stripe 密钥、数据库连接串一旦发出去就存在泄露风险；
2. **上下文超限 / 算不清费用**：不知有多少 Token、会不会撑爆窗口。

**ContextPack Studio** 不把任何代码上传到第三方服务器：
- **12 类高危密钥 + 可选 PII 自动拦截脱敏**：支持 PEM 私钥、AWS、OpenAI (`sk-`/`sk-proj-`)、Anthropic (`sk-ant-`)、Google/Gemini (`AIza`)、GitHub Token、Stripe、Slack、数据库连接串密码、JWT、`Bearer` 头、`.env` 敏感赋值；同一密钥生成确定性占位符（如 `[REDACTED:AWS_ACCESS_KEY_1]`），不破坏代码可读性。
- **Redaction Audit 安全审计面板**：复制前列出所有命中的文件、行号、脱敏样本。
- **中英文代码 Token 与多模型费用估算**：覆盖 Claude Sonnet/Opus、GPT-4o、Gemini Pro/Flash、DeepSeek V3。
- **零依赖 Node.js CLI (`contextpack.mjs`)**：支持 `--fail-on-secret`（命中密钥退出码为 `2`，可直接放进 Git pre-commit 或 CI）。

---

## Quick Start / 快速上手

### 1. Web 工作台
直接访问在线演示：https://nekomusumegod.github.io/contextpack-studio/  
或下载仓库中的 `index.html`，双击本地 `file://` 离线打开即可。

### 2. CLI 命令行（需 Node.js 18+，无需 `npm install`）

```bash
# 打包当前目录为 Claude 友好 XML 并查看 Token 与成本统计
node contextpack.mjs . --format xml --stats --out context.xml

# 仅打包 src/ 下的 TypeScript 文件为 Markdown
node contextpack.mjs . --format md --include "src/**/*.ts" --exclude "**/*.test.ts"

# CI / Pre-commit 密钥拦截门禁（检出密钥返回退出码 2）
node contextpack.mjs . --fail-on-secret --stats

# 运行测试
node --test test.mjs
```

---

## Support / 赞赏支持（完全免费开源）

如果这个小工具帮你拦截过一次密钥泄露，或者省下了整理上下文的时间，欢迎随缘请作者喝杯水（¥1 起或任意 Base USDC）：

- **USDC (Base Mainnet / Chain ID 8453)**: `0xD28A3fb8aBBc9552E335dc0c70490862448a90F5`
- **微信赞赏 / WeChat Pay**:

<img src="./wechat-pay.jpg" alt="WeChat Pay QR Code" width="220" />
