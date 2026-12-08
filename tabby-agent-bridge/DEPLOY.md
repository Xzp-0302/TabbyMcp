# 本机部署与升级手册

本文覆盖：首次从源码构建并部署、日常升级、回滚、卸载，以及部署后的验证与排查。
适用平台：Windows 10/11、macOS、Linux；Tabby 1.0.238（更早版本未验证）。

> 结论先行：Tabby 只从 `<Tabby 数据目录>/plugins/node_modules/` 发现用户插件。
> 放错层级（例如直接放 `plugins/tabby-agent-bridge`）时插件不会加载，且没有任何报错。

---

## 1. 前置条件

| 项目 | 要求 | 检查命令 |
| --- | --- | --- |
| Tabby | 1.0.238 或相近版本 | 帮助 → 关于 |
| Node.js | 18+（构建用；客户端通过 stdio 启动桥接也需要） | `node -v` |
| npm | 随 Node 安装 | `npm -v` |
| 磁盘 | 插件约 1 MB，数据目录随审计增长 | — |
| 权限 | 可写 Tabby 数据目录 | 见下方路径表 |

客户端（Claude Desktop、Codex、WorkBuddy 等）启动 MCP 桥接时需要真实 Node.js。
插件会依次尝试：`TABBY_BRIDGE_NODE` 环境变量 → WorkBuddy 内置 Node
（`~/.workbuddy/binaries/node/versions/*/node.exe`）→ `Program Files\nodejs` →
`PATH`。都找不到时接入会报 `NODE_REQUIRED`。

### 路径速查

| 内容 | Windows | macOS | Linux |
| --- | --- | --- | --- |
| Tabby 数据目录 | `%APPDATA%\tabby` | `~/Library/Application Support/tabby` | `~/.config/tabby` |
| 插件安装目录 | `%APPDATA%\tabby\plugins\node_modules\tabby-agent-bridge` | `~/Library/Application Support/tabby/plugins/node_modules/tabby-agent-bridge` | `~/.config/tabby/plugins/node_modules/tabby-agent-bridge` |
| 桥接数据目录 | `%APPDATA%\tabby\agent-bridge` | 同上相对 `agent-bridge` | 同上相对 `agent-bridge` |
| 审计日志 | `<数据目录>\agent-bridge\audit` | 同左 | 同左 |
| 令牌文件 | `<数据目录>\agent-bridge\agents\<agentId>.token` | 同左 | 同左 |

> 便携版 / 多实例：如果 Tabby 用 `--user-data-dir` 启动，插件目录要放到该用户目录下的
> `plugins/node_modules`，不要放到 `%APPDATA%`。

---

## 2. 首次部署（源码构建）

### 2.1 获取源码并安装依赖

```bash
git clone <your-repo> TabbyMcp
cd TabbyMcp/tabby-agent-bridge
npm ci            # 没有 lockfile 时用 npm install
```

### 2.2 构建前自检（建议）

```bash
npm run typecheck        # TypeScript 类型检查
npm test                 # 48 项无头测试（鉴权/策略/审计/SSH/SFTP/配置写入）
npm run check-template   # Angular 模板语法校验
```

三项都通过再继续；任何一项失败说明构建产物不可信。

### 2.3 构建

```bash
npm run build
```

产物：`dist/index.js`（UMD bundle）。确认文件存在且体积约 400–600 KB。

### 2.4 部署到 Tabby

```bash
npm run deploy
```

脚本会：

1. 校验包名必须是 `tabby-*` 且 `package.json` 的 `keywords` 含 `tabby-plugin`；
2. 创建 `<plugins>/node_modules/tabby-agent-bridge`；
3. 复制 `package.json`、`dist/`、`bin/`、文档。

部署到自定义目录（便携版、隔离实例、测试环境）：

```bash
# Windows PowerShell
npm run deploy -- "D:\portable-tabby\data\plugins"

# macOS / Linux
npm run deploy -- "$HOME/tabby-test/plugins"
```

部署成功后输出：

```
Deployed tabby-agent-bridge@0.1.5 -> ...\plugins\node_modules\tabby-agent-bridge
Restart Tabby, then open Settings -> Agent SSH Bridge.
```

### 2.5 重启 Tabby（必须完全退出）

插件在启动时加载，窗口关闭不等于进程退出。

```powershell
# Windows：先确认没有残留进程
Get-Process Tabby -ErrorAction SilentlyContinue
# 如有，正常退出；确认测试实例时可用：
# Get-CimInstance Win32_Process -Filter "Name='Tabby.exe'" |
#   Where-Object { $_.CommandLine -like '*tabby*' } |
#   ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
```

```bash
# macOS
osascript -e 'quit app "Tabby"'
# Linux
pkill -f tabby || true
```

重新打开 Tabby。

### 2.6 验证加载

1. 设置（齿轮）→ 左侧出现 **Agent SSH Bridge**。
2. 「概览」显示“服务运行中”，地址形如 `http://127.0.0.1:37653/mcp`。
3. 命令行健康检查：

```bash
curl -s http://127.0.0.1:37653/health
# {"ok":true,...}
```

4. 数据目录已生成：

```bash
ls "$APPDATA/tabby/agent-bridge"     # Windows Git Bash
ls ~/.config/tabby/agent-bridge      # Linux
```

首次加载会创建 `store.json`、`audit/`、`agents/`。

### 2.7 接入客户端

1. 「Agent 与接入」→ 选择客户端 → **写入**。
2. **完全重启该客户端**（配置不会热加载）。
3. WorkBuddy 还需在右上角「连接器管理 → 我的 MCP」点 **信任**，确认工具数为 6。
4. 新开会话，说：“用 Tabby 桥接列出服务器，再执行 df -h”。

---

## 3. 从 npm 安装（发布后可选）

Tabby 插件市场按 `tabby-` 包名 + `tabby-plugin` 关键字检索。发布后可以：

- Tabby → 设置 → Plugins → 搜索 `tabby-agent-bridge` → Install；
- 或手动：

```bash
cd "%APPDATA%\tabby\plugins"
npm install tabby-agent-bridge
```

安装后同样需要重启 Tabby。npm 安装与 `npm run deploy` 的目录结构一致。

---

## 4. 升级

升级只替换插件代码，**不要删除数据目录**；策略、授权、令牌、主机指纹和审计都在
`agent-bridge` 下。

### 4.1 升级前备份

```bash
# Windows Git Bash
STAMP=$(date +%Y%m%d-%H%M%S)
cp -r "$APPDATA/tabby/agent-bridge" "$APPDATA/tabby/agent-bridge.bak-$STAMP"
cp -r "$APPDATA/tabby/plugins/node_modules/tabby-agent-bridge" \
      "$APPDATA/tabby/plugins/node_modules/tabby-agent-bridge.bak-$STAMP"
```

```bash
# macOS / Linux
STAMP=$(date +%Y%m%d-%H%M%S)
cp -r ~/.config/tabby/agent-bridge ~/.config/tabby/agent-bridge.bak-$STAMP
cp -r ~/.config/tabby/plugins/node_modules/tabby-agent-bridge \
      ~/.config/tabby/plugins/node_modules/tabby-agent-bridge.bak-$STAMP
```

> 审计输出使用 `agent-bridge/audit/output.key` 加密。备份审计时**必须同时备份该密钥**，
> 否则历史输出无法解密（日志链本身仍可校验）。

### 4.2 退出 Tabby

Windows 下文件被占用会导致复制失败（`EBUSY` / `EPERM`）。先完全退出，再确认：

```powershell
Get-Process Tabby -ErrorAction SilentlyContinue
```

### 4.3 构建并覆盖

```bash
cd TabbyMcp/tabby-agent-bridge
git pull
npm ci
npm run typecheck && npm test && npm run build
npm run deploy
```

`npm run deploy` 直接覆盖同名文件，不会清理旧版本残留文件；跨大版本升级若删除了文件，
建议先删除旧目录再部署：

```bash
rm -rf "$APPDATA/tabby/plugins/node_modules/tabby-agent-bridge"
npm run deploy
```

数据目录不在插件目录内，删除插件目录不会丢策略与审计。

### 4.4 启动并验证

1. 打开 Tabby → 设置 → Agent SSH Bridge。
2. 版本号应为新版本（概览页底部）。
3. 服务自动启动；`curl http://127.0.0.1:37653/health` 返回 `ok`。
4. 「服务器」→ 逐台点“测试”，确认仍能连接。
5. 「审计」→ 校验完整性，应显示哈希链完整。
6. 若升级说明提到客户端启动命令变更，插件会在启动时自动修复旧配置（见 4.5）。

### 4.5 自动配置修复（0.1.3+）

旧版本写入过 `Tabby.exe + ELECTRON_RUN_AS_NODE` 的启动命令，该方式不会执行脚本。
新版本启动时会扫描已接入的客户端配置：

- 命令指向 `Tabby.exe` 或带 `ELECTRON_RUN_AS_NODE`；
- 配置的命令路径已不存在；
- WorkBuddy 条目缺少 `type: stdio`。

命中任一条就重写该条目，原文件备份为 `<config>.tabby-bak-<时间戳>`，并写审计事件
`admin:agent.config_repair`。修复后仍需重启客户端。

### 4.6 回滚

```bash
# 1) 退出 Tabby
# 2) 用备份覆盖插件目录
rm -rf "$APPDATA/tabby/plugins/node_modules/tabby-agent-bridge"
cp -r "$APPDATA/tabby/plugins/node_modules/tabby-agent-bridge.bak-<STAMP>" \
      "$APPDATA/tabby/plugins/node_modules/tabby-agent-bridge"
# 3) 如新版本改过存储结构，同时回滚数据目录
#    cp -r "$APPDATA/tabby/agent-bridge.bak-<STAMP>" "$APPDATA/tabby/agent-bridge"
# 4) 启动 Tabby，确认版本与功能
```

回滚数据目录会丢失升级后产生的审计记录；一般只回滚插件代码即可。

---

## 5. 卸载

### 5.1 移除插件

```bash
rm -rf "$APPDATA/tabby/plugins/node_modules/tabby-agent-bridge"
```

npm 安装方式：

```bash
cd "%APPDATA%\tabby\plugins" && npm uninstall tabby-agent-bridge
```

### 5.2 清理客户端配置（按需）

| 客户端 | 文件 | 处理 |
| --- | --- | --- |
| WorkBuddy | `~/.workbuddy/mcp.json` | 删除 `mcpServers["tabby-agent-bridge"]` |
| Claude Desktop | `%APPDATA%\Claude\claude_desktop_config.json` | 同上 |
| Codex | `~/.codex/config.toml` | 删除 `# >>> tabby-agent-bridge managed block` 到 `# <<<` 之间的内容 |
| 其他 | 见「Agent 与接入」中的路径 | 删除同名条目 |

更稳妥的方式：在「Agent 与接入」中选中 Agent，对已写入的客户端点“移除”，由插件只删除自己的条目。

### 5.3 清理数据（不可恢复）

```bash
# 保留审计：只删策略与令牌
rm -rf "$APPDATA/tabby/agent-bridge/agents"
rm -f  "$APPDATA/tabby/agent-bridge/store.json"

# 全部删除（含审计与解密密钥）
rm -rf "$APPDATA/tabby/agent-bridge"
```

删除 `agent-bridge` 后，历史审计输出将永久无法解密。

---

## 6. 部署排查

| 现象 | 原因 | 处理 |
| --- | --- | --- |
| 设置里没有 Agent SSH Bridge | 目录层级错误 | 必须在 `plugins/node_modules/tabby-agent-bridge`；确认 `dist/index.js` 存在 |
| 插件列表能看到但页面空白 | bundle 与 Tabby 版本不匹配 | 用 Tabby 对应版本重新 `npm run build`；查看 Tabby 日志的 Angular 错误 |
| 服务显示“未运行”，提示端口占用 | 另一个 Tabby 实例或程序占用 37653 | 「安全设置」改端口；或关闭重复实例 |
| 客户端报 `NODE_REQUIRED` | 未找到 Node 18+ | 安装 Node 或设置 `TABBY_BRIDGE_NODE=<node 路径>` 后重新“写入”配置 |
| 客户端有配置但无工具 | 未重启 / WorkBuddy 未信任 | 完全退出客户端；WorkBuddy 在「连接器管理 → 我的 MCP」点信任 |
| `EBUSY`、`EPERM`、复制失败 | Tabby 未退出，文件被占用 | 结束所有 Tabby 进程后重试 |
| 升级后历史输出无法解密 | 缺少 `audit/output.key` | 从备份恢复该文件；没有备份则无法恢复，只能保留日志链 |
| Windows 路径含空格/中文 | 启动参数引号问题 | `deploy` 已处理；自定义客户端配置时确保路径整体加引号 |

日志位置：

- Tabby 主日志：`<Tabby 数据目录>/log.txt`
- 插件日志前缀：`agentBridge`、`agentBridge.mcp`、`agentBridge.audit`
- 审计写入失败会在「审计」页顶部显示 `writeError`

---

## 7. 日常运维命令

```bash
# 健康检查
curl -s http://127.0.0.1:37653/health

# 校验审计链（也可在 UI 点“校验完整性”）
# 直接读日志：每行一条 JSON，首条 prevHash 为 64 个 0

# 查看版本
node -e "console.log(require('./package.json').version)"

# 查看已部署版本
node -e "console.log(require(process.env.APPDATA + '/tabby/plugins/node_modules/tabby-agent-bridge/package.json').version)"
```

```powershell
# Windows：查看监听端口
Get-NetTCPConnection -LocalPort 37653 -State Listen
```

---

## 8. 发布检查清单

- [ ] `npm run typecheck`、`npm test`、`npm run check-template` 全部通过
- [ ] `package.json` 版本号已递增，`src/api.ts` 的 `PLUGIN_VERSION` 同步
- [ ] `npm pack --dry-run` 内容符合预期（dist/bin/文档，无测试产物）
- [ ] 在隔离实例（`--user-data-dir` + `TABBY_CONFIG_DIRECTORY`）验证：加载、服务启动、审计、策略保存
- [ ] 验证升级路径：旧版本数据目录直接覆盖新版本后可正常启动
- [ ] `npm publish --access public`（如发布到 npm）
