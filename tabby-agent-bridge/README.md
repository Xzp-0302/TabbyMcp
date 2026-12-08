# Agent SSH Bridge for Tabby

让本机的 AI Agent（Claude Desktop / Claude Code / **Codex** / Cursor / VS Code / WorkBuddy / Windsurf / Cline / Trae 等）通过 **MCP** 使用 Tabby 中已经配置好的 SSH 服务器，执行受权限约束的 SSH 命令与 SCP 文件传输；所有操作都有防篡改审计记录。

插件在 Tabby 的「设置 → Agent SSH Bridge」中提供独立管理界面：自动发现本机 Agent、一键写入 Agent 配置、按 Agent × 服务器配置权限、查看与校验审计日志。

> 设计目标不是给 Agent 一个 shell，而是给它一份**可撤销、可限域、可追溯**的运维能力。

## 功能

- **本机 Agent 发现**：扫描进程与已知配置路径（Claude Desktop、Claude Code、Codex、Cursor、VS Code、Windsurf、WorkBuddy、Cline、Trae），显示运行状态与配置状态。
- **一键接入**：创建独立 Agent 身份，向其配置写入 stdio MCP 启动项；JSON 配置做合并、Codex 的 TOML 配置写入带标记的托管块，写入前自动备份，令牌不写入 Agent 配置。
- **按 Agent × 服务器授权**：默认全拒绝，分别控制命令执行、上传、下载、目录浏览。
- **命令白名单**：支持逐段校验（`;`、`&&`、`||`、`|`）、拒绝命令替换与重定向、优先匹配拒绝规则；`任意命令` 模式需显式开启。
- **路径限域**：远端路径必须落在授权目录内，并在连接后通过 `realpath` 复查，阻止符号链接逃逸；本机读写目录默认关闭。
- **主机密钥校验**：首次连接失败并展示 SHA256 指纹，需人工信任；指纹变更时拒绝连接。
- **安全存储**：SSH 密码/私钥口令仍由 Tabby Vault 或系统钥匙串管理，桥接不复制；自身仅存令牌 scrypt 哈希、策略与指纹。
- **防篡改审计**：哈希链（每条记录包含前一条哈希），分段轮转，支持完整性校验、导出与归档；列表带序号与分页，详情在行内展开。
- **指令输出可追溯**：`ssh_exec` 的 stdout/stderr 以 AES-256-GCM 加密存于 `audit/output`，在审计详情中“解密查看输出”，查看动作本身也会记入审计。
- **传输加固**：仅绑定 `127.0.0.1`、Host/Origin 校验、Bearer 令牌、限流、并发上限、请求体上限、超时与输出上限。

## 架构

```
┌──────────────────────────── Tabby (Electron renderer) ────────────────────────────┐
│  Settings tab (Angular)                                                           │
│      └─ BridgeService ── StoreService (store.json, token files)                   │
│                       ├─ DiscoveryService (process + agent config writers)        │
│                       ├─ McpService (127.0.0.1 HTTP, JSON-RPC, auth)              │
│                       │     └─ PolicyService (grants, allowlists, rate limits)    │
│                       │           └─ SshService (ssh2: exec / SFTP)               │
│                       │                 └─ CredentialsService (Vault / keychain)  │
│                       └─ AuditService (hash-chained JSONL)                        │
└───────────────────────────────────────────────────────────────────────────────────┘
        ▲ Authorization: Bearer <agent token>            ▲
        │                                                 │
┌───────┴──────────────┐                        ┌─────────┴──────────────────────┐
│ Agent (native MCP)   │  HTTP /mcp             │ bin/mcp-stdio-bridge.js        │
│ e.g. Cursor          │                        │ stdio ⇄ HTTP, reads token file │
└──────────────────────┘                        └────────────────────────────────┘
```

- Agent 配置里只有桥接脚本路径与令牌文件路径，不含令牌明文。
- 桥接服务随 Tabby 启动；Tabby 退出后 Agent 调用会失败（这是预期行为，避免脱离审计的常驻后门）。

## 安装

### 前置要求

客户端通过 stdio 启动桥接脚本，因此需要 **Node.js 18+**。插件会自动查找 PATH、WorkBuddy 内置 Node（`~/.workbuddy/binaries/node/versions/*/node.exe`）以及常见安装目录；找不到时会在接入时明确报 `NODE_REQUIRED`。

### 本地部署 / 升级

完整的本机部署、升级、回滚与卸载步骤见 **[DEPLOY.md](DEPLOY.md)**。最短路径：

```bash
cd tabby-agent-bridge
npm install --legacy-peer-deps
npm run typecheck && npm test && npm run build
npm run deploy
```

`npm run deploy` 会复制到 `<Tabby 数据目录>/plugins/node_modules/tabby-agent-bridge`。
**完全退出并重启 Tabby** → 设置 → **Agent SSH Bridge**。

> 必须是 `plugins/node_modules/tabby-agent-bridge`。直接放在 `plugins/` 根目录不会被 Tabby 发现。

### 从 Tabby 插件市场搜索安装

Tabby 的插件管理器通过 npm registry 搜索关键字 `tabby-plugin` 且包名以 `tabby-` 开头的包：

```bash
npm publish --access public
```

发布后，包会出现在 Tabby「设置 → Plugins」的搜索结果中。本地目录安装与 npm 安装使用同一套加载机制。

## 快速开始

1. 打开「设置 → Agent SSH Bridge」，确认服务状态为**运行中**（默认 `http://127.0.0.1:37653/mcp`）。
2. 在「Agent 与接入」中点击目标 Agent 的**一键接入**：
   - 自动创建 Agent 身份并生成一次性显示的令牌；
   - 自动写入该 Agent 的 MCP 配置（先备份）：Codex 写入 `~/.codex/config.toml` 的托管块；Claude Code 等不安全的 JSONC/CLI 配置会改为生成 `claude mcp add` / `codex mcp add` 命令。
3. 写入配置只是第一步：请**重启客户端或新开会话**。WorkBuddy 还需要打开右上角「连接器管理 → 我的 MCP」，找到 `tabby-agent-bridge` 点击**信任**，并确认开关为开、工具数为 6；否则工具不会注入。
4. 在同一页面为该 Agent 勾选服务器，点击**策略**：
   - 选择「仅白名单命令」，套用只读模板或填写自己的命令规则；
   - 按需开启上传/下载/目录浏览，并设置远端目录与大小上限。
5. 在「服务器」页确认**登录用户**：如果该 Tabby 配置没有填写用户名（Tabby 会在连接时弹窗询问，Agent 无法代答），点击“用 root”或填写实际用户。随后点击**测试**；首次连接会显示主机指纹，核对后点击**信任**。
6. 新开一个会话（或重启 Agent），然后在对话中直接说：“用 Tabby 桥接列出服务器，再执行 df -h”。

## 连接失败排查

| 现象 | 原因与处理 |
| --- | --- |
| `NO_USERNAME` / “未设置登录用户” | Tabby 配置里用户名为空。Tabby 连接时会弹窗询问，MCP 无法代答；在「服务器」页填写登录用户（或点“用 root”）后重测。 |
| `AUTH_FAILED` | 用户名或凭据不正确。先用 Tabby 自身连接一次确认可用；必要时在 Tabby 中更新密码/私钥。 |
| `HOST_KEY_UNTRUSTED` | 首次连接，核对指纹后点“信任”。 |
| `HOST_KEY_CHANGED` | 指纹与已信任记录不一致，确认服务器确实换钥后再信任，否则可能是中间人攻击。 |
| `NO_CREDENTIALS` | 私钥读取失败或已加密且未保存口令；检查 Tabby 中的私钥路径与 Vault/钥匙串。 |
| 端口被占用 | 另一个 Tabby 窗口已运行桥接，或端口被其他程序占用；在「安全设置」更换端口。 |
| WorkBuddy 已配置但不出现工具 | ① 配置不会热加载：新开会话或重启 WorkBuddy；② 打开「连接器管理 → 我的 MCP」，点击 `tabby-agent-bridge` 的“信任”；③ 确认输入框 MCP 面板开关为开、工具数为 6。 |
| `NODE_REQUIRED` | 未找到 Node.js 18+；安装 Node 或把 node 加入 PATH 后重新“写入”配置。 |

## MCP 工具

| 工具 | 说明 |
| --- | --- |
| `list_servers` | 列出该 Agent 已获授权的服务器（主机名默认掩码） |
| `ssh_exec` | 在授权服务器执行非交互命令，返回 stdout/stderr/exit code |
| `scp_upload` | 通过 SFTP 上传：小文件用 `content_base64`；大文件用 `local_path` 流式上传 |
| `scp_download` | 下载：≤256 KB 内联 base64；大文件用 `local_path` 流式写入本机 |
| `sftp_list` | 浏览授权目录 |
| `get_audit_trail` | 仅返回调用者自己的审计摘要 |

协议：MCP Streamable HTTP（JSON 响应），兼容 `2024-11-05` / `2025-03-26` / `2025-06-18`。

## 大文件与“不限制”

传输上限支持 `1 MB / 8 MB / 32 MB / 64 MB / 256 MB / 1 GB / 不限制`。选择“不限制”后：

- `scp_upload` / `scp_download` 必须使用 `local_path`，文件以流式读写，不整块载入内存；
- 需要在策略的“本机文件访问”中配置允许读取（上传源）和允许写入（下载目标）目录；
- `content_base64` 仍受 MCP 请求体限制（约 24 MB），不适合大文件；不指定 `local_path` 的下载只内联返回 ≤256 KB。

## 权限模型

每个 `Agent × 服务器` 有一条授权（Grant），默认：

```json
{
  "enabled": true,
  "exec":  { "mode": "none", "allow": [], "deny": ["rm -rf /", "..."], "maxTimeoutSec": 60, "maxOutputBytes": 262144 },
  "upload":   { "enabled": false, "remoteRoots": [], "maxBytes": 8388608, "overwrite": false },
  "download": { "enabled": false, "remoteRoots": [], "maxBytes": 8388608, "overwrite": false },
  "list":     { "enabled": false, "remoteRoots": [], "maxEntries": 200 },
  "local":    { "readRoots": [], "writeRoots": [] }
}
```

命令匹配规则：

- `*` 匹配任意字符，`?` 匹配单个字符，匹配针对**整段简单命令**。
- 命令先按未加引号的 `;`、`&&`、`||`、`|` 分段，每一段都必须命中允许规则；拒绝规则优先且大小写不敏感。
- 白名单模式额外拒绝：命令替换（`` ` ``、`$()`、`${}`）、输入/输出重定向、换行/控制字符。
- 白名单是**纵深防御，不是沙箱**。`sudo`、解释器（`python -c`、`bash -c`）或远端账号自身的权限都可能绕过语义限制；请使用专用的低权限 SSH 账号。

## 安全设计

| 风险 | 措施 |
| --- | --- |
| 远程访问 / DNS rebinding | 仅绑定 `127.0.0.1`；校验 Host 与 Origin；无 CORS 放行 |
| 令牌泄露 | 每 Agent 独立令牌；服务端仅存 scrypt 哈希；UI 仅显示前缀；轮换即失效 |
| 凭据泄露 | 密码/私钥/口令只在调用时从 Tabby Vault 或系统钥匙串读取，握手后清零引用；不返回、不记录 |
| 命令滥用 | 默认禁用；白名单 + 拒绝规则 + 超时/输出上限；无 PTY，避免交互式提权 |
| 路径逃逸 | 远端路径白名单 + `realpath` 复查；本机读写根目录白名单 + 真实路径复核；拒绝符号链接写入 |
| 中间人攻击 | 主机密钥固定（TOFU + 人工确认）；指纹变更拒绝连接 |
| 审计篡改 | 哈希链 + 序列号 + 文件权限 0600；输出密文与记录中的 SHA-256 绑定；UI 可校验、导出 |
| 日志泄露 | 审计参数脱敏；stdout/stderr 单独 AES-256-GCM 加密（密钥 0600、不随导出包提供），需手动解密；文件内容与令牌不入库 |
| 资源耗尽 | 每 Agent 限流、全局并发上限、请求体上限、传输大小上限、执行超时 |

## 数据文件

数据目录：`<Tabby userData>/agent-bridge/`（Windows 通常为 `%APPDATA%\tabby\agent-bridge`）

```
store.json                 策略、授权、令牌哈希、主机指纹
agents/<agentId>.token     供 stdio 桥接读取的令牌文件（0600）
audit/audit-000001.jsonl   哈希链审计日志（0600）
audit/state.json           当前链头、序列号、分段大小
audit/output/*.enc         命令输出密文（AES-256-GCM，每条记录一个文件）
audit/output.key           输出加密密钥（0600；备份审计时必须一并备份）
```

SSH 凭据不在其中；它们仍在 Tabby 的 Vault / 系统钥匙串里。

## 开发

```bash
npm install --legacy-peer-deps
npm run typecheck
npm run build
npm test                # 无头测试：鉴权、策略绕过、MCP、审计、stdio 桥接
npm run check-template  # Angular 模板语法校验
```

目录：

```
src/api.ts                     数据模型与默认策略
src/utils.ts                   令牌、脱敏、路径/命令匹配、哈希
src/services/store.service.ts  持久化
src/services/audit.service.ts  哈希链审计
src/services/credentials.service.ts
src/services/ssh.service.ts    ssh2 执行与 SFTP
src/services/policy.service.ts 授权与限流
src/services/mcp.service.ts    MCP HTTP 服务
src/services/discovery.service.ts
src/services/bridge.service.ts 编排与管理操作
src/components/…               设置页 UI
bin/mcp-stdio-bridge.js        stdio ⇄ HTTP
```

## 已知限制

- 不支持 `ProxyCommand`、SOCKS/HTTP 代理；支持跳板机（`jumpHost`，最多 3 层）。
- `russh` 是 Tabby 自带的 SSH 实现，本插件改用随包捆绑的 `ssh2`，以获得稳定的 SFTP 与主机密钥回调；二者算法支持存在差异。
- 多窗口下只有一个窗口能占用端口；其他窗口显示“端口被占用”。
- 审计记录元数据（命令、参数、退出码）未加密，仅命令输出做了 AES-256-GCM 加密；整体机密性仍依赖磁盘/用户目录 ACL 与 `audit/output.key` 的权限。
- Agent 与 Tabby 以同一 OS 用户运行时，Agent 进程理论上可读取令牌文件；这是本地 MCP 的固有限制，详见 `SECURITY.md`。
