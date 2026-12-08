# Tabby Agent SSH Bridge

一个可安装的 Tabby 插件：让本机 AI Agent 通过 MCP 以**最小权限、可审计**的方式使用 Tabby 中已配置的 SSH 服务器，执行 SSH 命令与 SCP（SFTP）文件传输。

## 位置

| 内容 | 路径 |
| --- | --- |
| 插件源码 | [tabby-agent-bridge](tabby-agent-bridge) |
| 本地已部署 | `%APPDATA%\tabby\plugins\node_modules\tabby-agent-bridge` |
| 数据目录 | `%APPDATA%\tabby\agent-bridge`（store.json / agents/*.token / audit/*.jsonl / audit/output/*.enc） |

## 快速开始

完整步骤见 **[部署与升级手册](tabby-agent-bridge/DEPLOY.md)**。

1. 重启 Tabby → 设置 → **Agent SSH Bridge**。
2. 「Agent 与接入」→ 发现本机 Agent（含 **Codex**、Claude Desktop、Cursor、VS Code 等）→ 一键接入。
3. 勾选允许的服务器 → 配置命令白名单 / 远端目录 / 传输上限（模板可多选）。
4. **写配置不等于已连接**：新开会话或重启客户端；WorkBuddy 需在「连接器管理 → 我的 MCP」点“信任”，确认工具数为 6。
5. 「服务器」→ 填写/确认登录用户（Tabby 未填用户名时必填）→ 测试 → 核对并信任主机指纹。
6. 大文件传输：在策略里把上限设为“不限制”，并开启“本机文件访问”的读写目录。
7. 审计页：按序号分页浏览；点击行内展开详情；“解密查看输出”可查看 `ssh_exec` 的原始 stdout/stderr。

## 开发

```bash
cd tabby-agent-bridge
npm install --legacy-peer-deps
npm run typecheck
npm test            # 48 项：鉴权、策略绕过、MCP、审计与输出加密、Codex/JSON 配置写入、SSH/SFTP
npm run build
npm run deploy
```

Tabby 只从 `<plugins>/node_modules` 发现用户插件（NODE_PATH 机制），因此部署脚本会写入 `plugins/node_modules/tabby-agent-bridge`。

## 当前验证

- 无头测试 48/48：令牌鉴权、DNS rebinding 防护、命令白名单绕过、路径逃逸、主机密钥首次信任/变更、审计篡改与删除检测、输出加密与篡改检测、stdio 桥接、Codex TOML 托管块。
- 真实 Tabby 1.0.238 隔离实例 E2E：插件加载、设置页渲染、服务随启动运行、UI 创建 Agent、MCP initialize/tools/list/list_servers、审计分页与行内展开、输出解密、模板多选合并、服务器授权、Codex 发现。
- 纯 JS SSH 加密回退路径（移除 ssh2 原生绑定）通过全部传输测试，适配 Electron ABI。

## 发布到 Tabby 插件搜索

Tabby 插件管理器通过 npm registry 搜索 `keywords:tabby-plugin` 且包名以 `tabby-` 开头的包：

```bash
cd tabby-agent-bridge
npm publish --access public
```

发布后即可在 Tabby「设置 → Plugins」中搜索到 `agent-bridge` 并安装。包名 `tabby-agent-bridge` 目前未被占用。

## 安全要点

- 仅监听 `127.0.0.1`，校验 Host/Origin；每 Agent 独立 Bearer 令牌（scrypt 哈希存储）。
- SSH 凭据仍由 Tabby Vault / 系统钥匙串管理，调用时读取、握手后清零引用，不返回不落盘。
- 权限默认全拒绝；命令白名单逐段校验，拒绝命令替换/重定向；远端与本机路径均做白名单 + realpath 复核。
- 审计日志哈希链串联，可校验、导出、归档；只记录脱敏参数与结果摘要。

详见 [README](tabby-agent-bridge/README.md) 与 [SECURITY](tabby-agent-bridge/SECURITY.md)。
