# Security Policy

## 报告问题

请通过仓库的私密安全渠道报告漏洞，不要在公开 issue 中附带令牌、私钥、主机名或审计日志原文。

## 安全目标

1. Agent 只能访问显式授权的服务器与操作。
2. SSH 凭据永不离开 Tabby 的凭据存储，也不进入 MCP 响应、审计日志或插件存储。
3. 每个操作都可追溯到 Agent、服务器、工具、决策与时间，且日志可检测篡改。
4. 桥接服务不暴露到回环地址之外。

## 信任边界

- **可信**：Tabby 进程、其配置/保险库、当前 OS 用户、插件代码。
- **半可信**：本机 Agent。它持有有效令牌时可以发起授权范围内的操作；它不能读取凭据，也不能扩大权限。
- **不可信**：网络上的其他主机、浏览器页面、非回环来源的 HTTP 请求。
- **同用户本地进程**：与 Tabby 同一 OS 用户的任意进程都可以读取 `%APPDATA%` 下的文件（包括令牌文件与审计日志）。这是桌面应用无法用纯 JS 完全消除的限制。

## 凭据处理

- 密码：Tabby Vault 开启时读取 `ssh:password`；否则读取系统钥匙串（keytar）中的 `ssh@host:port`。
- 私钥：通过 Tabby 的 `FileProvidersService` 读取（支持 Vault 文件）。
- 私钥口令：Vault 的 `ssh:key-passphrase`（key 为私钥内容的 SHA-512）或钥匙串 `ssh-private-key:<hash>`。
- 私钥在手握手前用 `ssh2.utils.parseKey` 校验，失败则跳过并给出不含密钥内容的告警。
- 握手完成后主动丢弃引用并清零私钥 Buffer；字符串口令无法在 V8 中原地清零，仅解除引用。
- 审计只记录命令（脱敏后）、退出码与字节数，不记录 stdout/stderr。

## 令牌模型

- 格式：`tabby_ab_<8 字符前缀>_<32 字节随机值>`。
- 服务端：`store.json` 保存 scrypt 哈希与盐；令牌文件 `agents/<id>.token`（0600）供 stdio 桥接读取。
- 认证：按前缀定位 Agent，`timingSafeEqual` 校验哈希；失败统一返回 401，不区分“前缀不存在/哈希错误”。
- 轮换：生成新令牌、覆盖令牌文件、旧令牌立即失效。
- 禁用 Agent：认证阶段直接拒绝。

## 传输加固

- `server.listen(port, '127.0.0.1')`。
- 拒绝非回环 `remoteAddress`。
- 校验 `Host` 为 `127.0.0.1` / `localhost` / `::1`，防止 DNS rebinding。
- 若存在 `Origin`，必须是回环来源；不发送 CORS 头。
- 请求体上限 24 MB；执行输出上限、传输上限、超时、每 Agent 限流、全局并发上限。
- 响应头 `Cache-Control: no-store`、`X-Content-Type-Options: nosniff`。

## 命令白名单的边界

白名单是**语义启发式**，不是沙箱：

- 仅按简单命令分段并做 glob 匹配；不解析 shell 语法、别名、函数、变量展开。
- 解释器可执行任意逻辑，例如 `python -c ...`、`bash -c ...`、`awk 'BEGIN{system(...)}'`。
- 远端账号自身的 `sudo`、SUID 程序、cron 等不受本插件控制。

因此：给 Agent 使用**专用低权限账号**、仅开放必要目录、把白名单限制为具体的只读命令，是比规则本身更重要的边界。

## 主机密钥

- 首次连接：`hostVerifier` 计算 `SHA256:...` 指纹，未在信任库中则拒绝连接，UI 展示指纹等待人工确认。
- 已信任：指纹匹配才允许连接。
- 指纹变更：拒绝并标记 `HOST_KEY_CHANGED`，需人工清除旧信任后重新确认。
- 信任库位于 `store.json`，篡改它等同于本地攻击者已控制用户目录。

## 审计完整性

- 每条记录包含 `seq`、`prevHash`、`hash`；`hash = SHA256(stableStringify(record without hash))`，`prevHash` 为前一条的 `hash`，首条为 64 个 0。
- 校验会检测：JSON 损坏、序列号缺口、前哈希不匹配、记录哈希不匹配、链头与 `state.json` 不一致。
- 日志文件与状态文件权限 0600，目录 0700。
- `ssh_exec` 的 stdout/stderr 以 AES-256-GCM 加密写入 `audit/output/*.enc`：随机 IV、认证标签，记录中只保存 `bytes/sha256/truncated`。读取时先做 GCM 认证，再比对记录中的 SHA-256；不一致返回 `OUTPUT_TAMPERED`。密钥在 `audit/output.key`（0600），不随导出包提供。
- 每条输出最多保存 1 MB，超出部分截断并标记；查看输出（`admin:audit.output_view`）本身会写入审计。
- 归档会移动旧分段到 `archive-*` 并开启新链（新链第一条为归档事件）。
- 本地攻击者可以删除整个日志目录并重建一条自洽的链；完整性保证的是“无法在不被发现的情况下修改既有记录”，不是“无法销毁”。需要更强保证时，应把导出包定期外送（WORM 存储、SIEM）。

## 已知残余风险

1. 同用户本地进程可读取令牌与审计日志。
2. 白名单可被解释器绕过（见上）。
3. `ssh2` 为纯 JS 实现，未使用 Tabby 的原生 `russh`；算法/性能存在差异，但主机密钥校验逻辑独立实现。
4. 审计记录（元数据）未加密；命令输出已加密，但同用户攻击者若能读取 `audit/output.key` 仍可解密。敏感命令可能包含业务信息，尽管已脱敏常见密钥模式。
5. 若 Agent 配置被恶意软件修改指向攻击者服务器，令牌可能被转发；令牌文件路径出现在配置中，但令牌本身不在配置里。
