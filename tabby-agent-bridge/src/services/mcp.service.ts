import * as fs from 'fs'
import * as http from 'http'
import * as path from 'path'
import { Injectable } from '@angular/core'
import { LogService, Logger } from 'tabby-core'
import {
    AgentRecord,
    AuditEntry,
    AuditOutputRef,
    LATEST_PROTOCOL_VERSION,
    MAX_REQUEST_BYTES,
    MCP_PATH,
    HEALTH_PATH,
    PLUGIN_NAME,
    PLUGIN_VERSION,
    SUPPORTED_PROTOCOL_VERSIONS,
    ToolName,
} from '../api'
import { AuditService } from './audit.service'
import { PolicyService } from './policy.service'
import { SshService, BridgeError } from './ssh.service'
import { StoreService } from './store.service'
import {
    formatBytes,
    isLocalPathAllowed,
    maskHost,
    parseToken,
    randomRequestId,
    verifyTokenHash,
} from '../utils'

interface ServerStatus {
    running: boolean
    port: number
    error: string | null
    startedAt: number | null
    requests: number
    toolCalls: number
    denied: number
}

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]'])

/**
 * Local-only MCP server (Streamable HTTP, JSON responses) hosted inside Tabby.
 *
 * Transport hardening: loopback bind, Host/Origin validation (DNS-rebinding
 * protection), bearer-token auth with scrypt-hashed tokens, body/rate limits and
 * no permissive CORS headers.
 */
@Injectable({ providedIn: 'root' })
export class McpService {
    logger: Logger
    private server: http.Server | null = null
    private status: ServerStatus = {
        running: false,
        port: 0,
        error: null,
        startedAt: null,
        requests: 0,
        toolCalls: 0,
        denied: 0,
    }

    constructor (
        private log: LogService,
        private store: StoreService,
        private audit: AuditService,
        private policy: PolicyService,
        private ssh: SshService,
    ) {
        this.logger = log.create('agentBridge.mcp')
    }

    getStatus (): ServerStatus {
        return { ...this.status }
    }

    get endpoint (): string {
        return `http://127.0.0.1:${this.status.port || this.store.store.settings.port}${MCP_PATH}`
    }

    async start (port?: number): Promise<{ ok: boolean, error?: string }> {
        if (this.server) {
            return { ok: true }
        }
        const listenPort = port ?? this.store.store.settings.port
        return new Promise(resolve => {
            const server = http.createServer((req, res) => {
                this.onRequest(req, res).catch(e => {
                    this.logger.error('Unhandled MCP request error:', e?.message ?? e)
                    if (!res.headersSent) {
                        this.json(res, 500, this.rpcError(null, -32603, 'Internal server error'))
                    }
                })
            })
            server.headersTimeout = 20_000
            server.requestTimeout = 120_000
            server.on('clientError', (_err, socket) => {
                try {
                    socket.end('HTTP/1.1 400 Bad Request\r\n\r\n')
                } catch { }
            })
            server.once('error', (err: any) => {
                const message = err?.code === 'EADDRINUSE'
                    ? `端口 ${listenPort} 已被占用（可能另一个 Tabby 窗口已启动桥接服务）`
                    : err?.message ?? String(err)
                this.status = { ...this.status, running: false, error: message, port: listenPort }
                this.server = null
                resolve({ ok: false, error: message })
            })
            server.listen(listenPort, '127.0.0.1', () => {
                this.server = server
                const boundPort = (server.address() as any)?.port ?? listenPort
                this.status = {
                    running: true,
                    port: boundPort,
                    error: null,
                    startedAt: Date.now(),
                    requests: 0,
                    toolCalls: 0,
                    denied: 0,
                }
                this.logger.info(`MCP server listening on ${this.endpoint}`)
                resolve({ ok: true })
            })
        })
    }

    stop (): void {
        if (this.server) {
            try {
                this.server.close()
            } catch { }
            this.server = null
        }
        this.status = { ...this.status, running: false, error: null, startedAt: null }
        this.store.save()
    }

    private json (res: http.ServerResponse, code: number, body: any): void {
        const text = JSON.stringify(body)
        res.writeHead(code, {
            'Content-Type': 'application/json; charset=utf-8',
            'Content-Length': Buffer.byteLength(text),
            'Cache-Control': 'no-store',
            'X-Content-Type-Options': 'nosniff',
            'Referrer-Policy': 'no-referrer',
        })
        res.end(text)
    }

    private rpcError (id: any, code: number, message: string, data?: any): any {
        return { jsonrpc: '2.0', id: id ?? null, error: { code, message, ...(data ? { data } : {}) } }
    }

    private rpcResult (id: any, result: any): any {
        return { jsonrpc: '2.0', id: id ?? null, result }
    }

    private isLoopback (address: string | undefined): boolean {
        if (!address) {
            return false
        }
        return address === '::1' || address.startsWith('127.') || address.startsWith('::ffff:127.')
    }

    private checkHost (req: http.IncomingMessage): boolean {
        const host = String(req.headers.host ?? '').toLowerCase()
        if (!host) {
            return false
        }
        const hostname = host.startsWith('[') ? host.slice(0, host.indexOf(']') + 1) : host.split(':')[0]
        return LOOPBACK_HOSTS.has(hostname)
    }

    private checkOrigin (req: http.IncomingMessage): boolean {
        const origin = req.headers.origin
        if (!origin) {
            return true
        }
        try {
            const url = new URL(String(origin))
            return LOOPBACK_HOSTS.has(url.hostname) || url.hostname === '127.0.0.1'
        } catch {
            return false
        }
    }

    private authenticate (req: http.IncomingMessage): AgentRecord | null {
        const header = String(req.headers.authorization ?? '')
        if (!header.startsWith('Bearer ')) {
            return null
        }
        const token = header.slice(7).trim()
        const parsed = parseToken(token)
        if (!parsed) {
            return null
        }
        const agent = this.store.agentByPrefix(parsed.prefix)
        if (!agent || !agent.enabled) {
            return null
        }
        if (!verifyTokenHash(token, agent.tokenSalt, agent.tokenHash)) {
            return null
        }
        return agent
    }

    private readBody (req: http.IncomingMessage): Promise<string> {
        return new Promise((resolve, reject) => {
            let size = 0
            const chunks: Buffer[] = []
            req.on('data', (chunk: Buffer) => {
                size += chunk.length
                if (size > MAX_REQUEST_BYTES) {
                    reject(new BridgeError('BODY_TOO_LARGE', '请求体超过上限'))
                    req.destroy()
                    return
                }
                chunks.push(chunk)
            })
            req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
            req.on('error', reject)
        })
    }

    private async onRequest (req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
        const remote = req.socket.remoteAddress
        if (!this.isLoopback(remote)) {
            res.writeHead(403).end()
            return
        }
        if (!this.checkHost(req) || !this.checkOrigin(req)) {
            res.writeHead(403, { 'Content-Type': 'text/plain' }).end('Forbidden')
            return
        }
        const url = new URL(req.url ?? '/', `http://${req.headers.host}`)
        if (url.pathname === HEALTH_PATH && req.method === 'GET') {
            this.json(res, 200, {
                status: 'ok',
                name: PLUGIN_NAME,
                version: PLUGIN_VERSION,
                uptimeSec: this.status.startedAt ? Math.floor((Date.now() - this.status.startedAt) / 1000) : 0,
            })
            return
        }
        if (url.pathname !== MCP_PATH) {
            res.writeHead(404, { 'Content-Type': 'text/plain' }).end('Not found')
            return
        }
        if (req.method !== 'POST') {
            res.writeHead(405, { 'Content-Type': 'text/plain', Allow: 'POST' }).end('Method not allowed')
            return
        }
        const agent = this.authenticate(req)
        if (!agent) {
            this.json(res, 401, this.rpcError(null, -32001, 'Unauthorized'))
            return
        }
        this.status.requests++
        this.store.recordAgentUse(agent.id)

        let bodyText: string
        try {
            bodyText = await this.readBody(req)
        } catch (e: any) {
            const code = e?.code === 'BODY_TOO_LARGE' ? 413 : 400
            this.json(res, code, this.rpcError(null, -32600, e?.message ?? 'Bad request'))
            return
        }
        let payload: any
        try {
            payload = JSON.parse(bodyText)
        } catch {
            this.json(res, 400, this.rpcError(null, -32700, 'Parse error'))
            return
        }

        const clientInfo = payload?.method === 'initialize' ? payload?.params?.clientInfo?.name : undefined
        if (clientInfo) {
            agent.lastClient = String(clientInfo).slice(0, 120)
        }

        if (Array.isArray(payload)) {
            const responses: any[] = []
            for (const item of payload) {
                const r = await this.handleRpc(agent, item, remote)
                if (r) {
                    responses.push(r)
                }
            }
            if (!responses.length) {
                res.writeHead(202).end()
                return
            }
            this.json(res, 200, responses)
            return
        }

        const response = await this.handleRpc(agent, payload, remote)
        if (!response) {
            res.writeHead(202).end()
            return
        }
        this.json(res, 200, response)
    }

    private async handleRpc (agent: AgentRecord, msg: any, remote?: string): Promise<any> {
        if (!msg || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
            return this.rpcError(msg?.id, -32600, 'Invalid Request')
        }
        const id = Object.prototype.hasOwnProperty.call(msg, 'id') ? msg.id : undefined
        const isNotification = id === undefined

        try {
            switch (msg.method) {
            case 'initialize': {
                const requested = msg.params?.protocolVersion
                const version = SUPPORTED_PROTOCOL_VERSIONS.includes(requested) ? requested : LATEST_PROTOCOL_VERSION
                return this.rpcResult(id, {
                    protocolVersion: version,
                    capabilities: { tools: { listChanged: false } },
                    serverInfo: { name: 'tabby-agent-bridge', title: PLUGIN_NAME, version: PLUGIN_VERSION },
                    instructions: [
                        'This server is the way to operate SSH servers already configured in Tabby.',
                        'Workflow: call list_servers to get server_id values, then ssh_exec for commands, scp_upload/scp_download for files (large files must use local_path), and sftp_list to browse.',
                        'Never guess server_id and never attempt to read credentials: they are not exposed.',
                        'Commands and paths outside the per-agent grant are rejected; destructive commands require an explicit allow rule from the user.',
                        'Every call is recorded in a tamper-evident audit log.',
                    ].join(' '),
                })
            }
            case 'notifications/initialized':
            case 'notifications/cancelled':
                return null
            case 'ping':
                return this.rpcResult(id, {})
            case 'tools/list':
                return this.rpcResult(id, { tools: this.toolDefinitions() })
            case 'tools/call': {
                if (isNotification) {
                    return null
                }
                const name = msg.params?.name as ToolName
                const args = msg.params?.arguments ?? {}
                const result = await this.invokeTool(agent, name, args, remote)
                return this.rpcResult(id, result)
            }
            default:
                return isNotification ? null : this.rpcError(id, -32601, `Method not found: ${msg.method}`)
            }
        } catch (e: any) {
            this.logger.error(`RPC ${msg.method} failed:`, e?.stack ?? e)
            return isNotification ? null : this.rpcError(id, -32603, 'Internal error')
        }
    }

    private toolDefinitions (): any[] {
        const commonServer = {
            type: 'string',
            description: 'Server id from list_servers (Tabby SSH profile id).',
        }
        return [
            {
                name: 'list_servers',
                title: 'List granted servers',
                description: 'List Tabby SSH profiles this agent may use, with the operations currently allowed.',
                inputSchema: { type: 'object', properties: {}, additionalProperties: false },
            },
            {
                name: 'ssh_exec',
                title: 'Run an SSH command',
                description: 'Run a non-interactive command on a granted server and return stdout, stderr and exit code. Subject to command allow/deny rules and time/output limits.',
                inputSchema: {
                    type: 'object',
                    properties: {
                        server_id: commonServer,
                        command: { type: 'string', description: 'Command line executed by the remote shell.' },
                        timeout_sec: { type: 'number', description: 'Optional timeout in seconds; capped by policy.' },
                        max_output_bytes: { type: 'number', description: 'Optional output cap; capped by policy.' },
                    },
                    required: ['server_id', 'command'],
                    additionalProperties: false,
                },
            },
            {
                name: 'scp_upload',
                title: 'Upload a file (SCP)',
                description: 'Upload a file to a granted server over SFTP. content_base64 is limited by the HTTP body size (use it for small files); local_path streams from the host and supports very large files. Remote path must be inside the grant roots; overwrite must be enabled by the grant.',
                inputSchema: {
                    type: 'object',
                    properties: {
                        server_id: commonServer,
                        remote_path: { type: 'string', description: 'Absolute POSIX destination path.' },
                        content_base64: { type: 'string', description: 'Base64-encoded file content (preferred).' },
                        local_path: { type: 'string', description: 'Host-side file to read; only allowed inside configured read roots.' },
                        overwrite: { type: 'boolean', description: 'Request replacement of an existing file (grant must allow it).' },
                    },
                    required: ['server_id', 'remote_path'],
                    additionalProperties: false,
                },
            },
            {
                name: 'scp_download',
                title: 'Download a file (SCP)',
                description: 'Download a remote file over SFTP. Without local_path it returns base64 for files up to 256 KB; with local_path it streams to the host and supports very large files (unlimited when the grant allows it).',
                inputSchema: {
                    type: 'object',
                    properties: {
                        server_id: commonServer,
                        remote_path: { type: 'string', description: 'Absolute POSIX source path.' },
                        local_path: { type: 'string', description: 'Optional host-side destination inside configured write roots.' },
                        max_bytes: { type: 'number', description: 'Optional per-call size cap. 0 or omitted uses the grant limit; the grant may be unlimited.' },
                    },
                    required: ['server_id', 'remote_path'],
                    additionalProperties: false,
                },
            },
            {
                name: 'sftp_list',
                title: 'List a remote directory',
                description: 'List directory entries on a granted server. The directory must be inside the grant roots.',
                inputSchema: {
                    type: 'object',
                    properties: {
                        server_id: commonServer,
                        remote_path: { type: 'string', description: 'Absolute POSIX directory path.' },
                        max_entries: { type: 'number', description: 'Optional entry cap, capped by policy.' },
                    },
                    required: ['server_id', 'remote_path'],
                    additionalProperties: false,
                },
            },
            {
                name: 'get_audit_trail',
                title: 'Read my audit trail',
                description: 'Return recent audit records for the calling agent only (no other agents, no command bodies of other sessions).',
                inputSchema: {
                    type: 'object',
                    properties: {
                        limit: { type: 'number', description: 'Number of records (1-100, default 20).' },
                    },
                    additionalProperties: false,
                },
            },
        ]
    }

    private async invokeTool (agent: AgentRecord, name: ToolName, args: any, remote?: string): Promise<any> {
        const requestId = randomRequestId()
        const started = Date.now()
        let serverId = name === 'get_audit_trail' || name === 'list_servers' ? undefined : String(args?.server_id ?? '')
        if (serverId === '') {
            serverId = undefined
        }
        const entry: Omit<AuditEntry, 'seq' | 'prevHash' | 'hash'> = {
            ts: started,
            requestId,
            agentId: agent.id,
            agentName: agent.name,
            tool: name,
            serverId,
            decision: 'allow',
            params: args,
            clientIp: remote,
        }

        let release: (() => void) | null = null
        try {
            if (!(name in { list_servers: 1, ssh_exec: 1, scp_upload: 1, scp_download: 1, sftp_list: 1, get_audit_trail: 1 })) {
                throw new BridgeError('UNKNOWN_TOOL', `未知工具: ${name}`)
            }
            this.policy.checkRate(agent.id)
            const authorized = this.policy.authorize(agent, name, serverId, args)
            release = this.policy.acquireSlot()

            let text: string
            let summary: any = {}
            let outputRef: AuditOutputRef | undefined
            switch (name) {
            case 'list_servers': {
                const servers = this.store.servers().filter(s => this.store.getGrant(agent.id, s.id)?.enabled)
                const payload = servers.map(s => {
                    const grant = this.store.getGrant(agent.id, s.id)!
                    return {
                        id: s.id,
                        name: s.name,
                        user: s.user,
                        host: this.store.store.settings.exposeHostToAgent ? s.host : maskHost(s.host),
                        port: s.port,
                        auth: s.auth,
                        allowed: {
                            exec: grant.exec.mode,
                            upload: grant.upload.enabled,
                            download: grant.download.enabled,
                            list: grant.list.enabled,
                        },
                    }
                })
                summary = { servers: payload.length }
                text = JSON.stringify({ servers: payload }, null, 2)
                break
            }
            case 'ssh_exec': {
                const result = await this.ssh.exec(serverId!, String(args.command), {
                    timeoutSec: authorized.timeoutSec,
                    maxOutputBytes: authorized.maxOutputBytes,
                })
                summary = {
                    exitCode: result.exitCode,
                    stdoutBytes: Buffer.byteLength(result.stdout),
                    stderrBytes: Buffer.byteLength(result.stderr),
                    truncated: result.truncated,
                    timedOut: result.timedOut,
                }
                // Keep the full command transcript (encrypted) so operators can
                // inspect what actually ran instead of only byte counts.
                const transcript = result.stderr
                    ? `$ ${args.command}\n${result.stdout}\n--- stderr ---\n${result.stderr}`
                    : `$ ${args.command}\n${result.stdout}`
                outputRef = this.audit.captureOutput(transcript)
                text = JSON.stringify({
                    server_id: serverId,
                    exit_code: result.exitCode,
                    timed_out: result.timedOut,
                    truncated: result.truncated,
                    stdout: result.stdout,
                    stderr: result.stderr,
                    duration_ms: result.durationMs,
                }, null, 2)
                break
            }
            case 'scp_upload': {
                const grant = authorized.grant
                const maxBytes = grant.upload.maxBytes
                const source = await this.resolveUploadSource(args, grant, maxBytes)
                const overwrite = args.overwrite === true && grant.upload.overwrite
                const result = source.localPath
                    ? await this.ssh.uploadFile(serverId!, String(args.remote_path), source.localPath, {
                        overwrite,
                        allowedRoots: grant.upload.remoteRoots,
                        maxBytes,
                    })
                    : await this.ssh.upload(serverId!, String(args.remote_path), source.data, {
                        overwrite,
                        allowedRoots: grant.upload.remoteRoots,
                    })
                summary = { bytes: result.bytes, remotePath: result.remotePath, overwritten: overwrite, streamed: Boolean(source.localPath) }
                text = JSON.stringify({ ok: true, ...summary }, null, 2)
                break
            }
            case 'scp_download': {
                const grant = authorized.grant
                const cap = grant.download.maxBytes
                const requested = Number(args.max_bytes) || 0
                const maxBytes = cap === 0 ? requested : (requested > 0 ? Math.min(requested, cap) : cap)
                if (args.local_path) {
                    const target = this.prepareLocalDownloadTarget(String(args.local_path), grant)
                    const result = await this.ssh.downloadToFile(serverId!, String(args.remote_path), target, {
                        maxBytes,
                        allowedRoots: grant.download.remoteRoots,
                    })
                    summary = { bytes: result.bytes, localPath: target, remotePath: result.remotePath, streamed: true }
                    text = JSON.stringify({ ok: true, ...summary }, null, 2)
                } else {
                    const inlineCap = Math.min(256 * 1024, maxBytes > 0 ? maxBytes : 256 * 1024)
                    let result: { data: Buffer, remotePath: string, size: number, mode: number }
                    try {
                        result = await this.ssh.download(serverId!, String(args.remote_path), {
                            maxBytes: inlineCap,
                            allowedRoots: grant.download.remoteRoots,
                        })
                    } catch (e: any) {
                        if (e?.code === 'FILE_TOO_LARGE') {
                            throw new BridgeError('FILE_TOO_LARGE_FOR_INLINE',
                                '文件超过 256 KB 的内联返回上限；请提供 local_path 以流式下载（大文件不受内存限制）')
                        }
                        throw e
                    }
                    if (result.size > 256 * 1024) {
                        throw new BridgeError('FILE_TOO_LARGE_FOR_INLINE',
                            `文件 ${formatBytes(result.size)} 超过内联返回上限 (256 KB)，请用 local_path 接收（大文件以流式传输，不受内存限制）`)
                    }
                    summary = { bytes: result.size, remotePath: result.remotePath, base64: true }
                    text = JSON.stringify({
                        ok: true,
                        remote_path: result.remotePath,
                        size: result.size,
                        content_base64: result.data.toString('base64'),
                    }, null, 2)
                }
                break
            }
            case 'sftp_list': {
                const grant = authorized.grant
                const limit = Math.min(Number(args.max_entries) || grant.list.maxEntries, grant.list.maxEntries)
                const result = await this.ssh.list(serverId!, String(args.remote_path), {
                    allowedRoots: grant.list.remoteRoots,
                    maxEntries: limit,
                })
                summary = { entries: result.entries.length, truncated: result.truncated }
                text = JSON.stringify({ path: result.path, entries: result.entries, truncated: result.truncated }, null, 2)
                break
            }
            case 'get_audit_trail': {
                const limit = Math.min(100, Math.max(1, Number(args.limit) || 20))
                const records = this.audit.readRecent(limit, { agentId: agent.id }).map(r => ({
                    seq: r.seq,
                    time: new Date(r.ts).toISOString(),
                    tool: r.tool,
                    server_id: r.serverId,
                    decision: r.decision,
                    error_code: r.errorCode,
                    duration_ms: r.durationMs,
                }))
                summary = { records: records.length }
                text = JSON.stringify({ records }, null, 2)
                break
            }
            }

            this.status.toolCalls++
            this.audit.logTool({
                ...entry,
                decision: 'allow',
                durationMs: Date.now() - started,
                result: { ...summary, requestId },
                output: outputRef,
            })
            return {
                content: [{ type: 'text', text }],
                isError: false,
            }
        } catch (e: any) {
            const err = e instanceof BridgeError ? e : new BridgeError('INTERNAL_ERROR', e?.message ?? String(e))
            const denyCodes = new Set([
                'AGENT_DISABLED', 'NOT_GRANTED', 'TOOL_DISABLED', 'COMMAND_DENIED',
                'COMMAND_NOT_ALLOWED', 'PATH_NOT_ALLOWED', 'LOCAL_PATH_NOT_ALLOWED',
                'RATE_LIMITED', 'NO_REMOTE_ROOTS', 'SERVER_NOT_FOUND',
            ])
            const decision = denyCodes.has(err.code) ? 'deny' : 'error'
            if (decision === 'deny') {
                this.status.denied++
            }
            if (!(e instanceof BridgeError)) {
                this.logger.error('Tool execution failed:', e?.stack ?? e)
            }
            this.audit.logTool({
                ...entry,
                decision,
                errorCode: err.code,
                reason: err.message,
                durationMs: Date.now() - started,
                result: err.detail ? { detail: err.detail } : undefined,
            })
            return {
                content: [{ type: 'text', text: `${err.code}: ${err.message}` }],
                isError: true,
            }
        } finally {
            release?.()
        }
    }

    private async resolveUploadSource (args: any, grant: any, maxBytes: number): Promise<{ data?: Buffer, localPath?: string, size: number }> {
        const hasB64 = typeof args.content_base64 === 'string'
        const hasLocal = typeof args.local_path === 'string'
        if (hasB64 === hasLocal) {
            throw new BridgeError('AMBIGUOUS_SOURCE', '必须且只能提供 content_base64 或 local_path 之一')
        }
        if (hasB64) {
            const b64 = args.content_base64.replace(/\s+/g, '')
            if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b64)) {
                throw new BridgeError('INVALID_BASE64', 'content_base64 不是合法的 Base64')
            }
            const estimated = Math.floor(b64.length * 3 / 4)
            if (maxBytes > 0 && estimated > maxBytes) {
                throw new BridgeError('FILE_TOO_LARGE', `上传内容超过上限 ${formatBytes(maxBytes)}；大文件请用 local_path 流式上传`)
            }
            const data = Buffer.from(b64, 'base64')
            if (maxBytes > 0 && data.length > maxBytes) {
                throw new BridgeError('FILE_TOO_LARGE', `上传内容超过上限 ${formatBytes(maxBytes)}；大文件请用 local_path 流式上传`)
            }
            return { data, size: data.length }
        }
        const requested = path.resolve(String(args.local_path))
        let real: string
        try {
            real = fs.realpathSync(requested)
        } catch {
            throw new BridgeError('LOCAL_FILE_NOT_FOUND', '本地源文件不存在')
        }
        if (!isLocalPathAllowed(real, grant.local.readRoots)) {
            throw new BridgeError('LOCAL_PATH_NOT_ALLOWED', '本地源文件经真实路径解析后不在授权范围内')
        }
        const stat = fs.statSync(real)
        if (!stat.isFile()) {
            throw new BridgeError('NOT_A_FILE', '本地源路径不是文件')
        }
        if (maxBytes > 0 && stat.size > maxBytes) {
            throw new BridgeError('FILE_TOO_LARGE', `本地文件超过上限 ${formatBytes(maxBytes)}（当前授权允许不限制时可上传任意大小）`)
        }
        return { localPath: real, size: stat.size }
    }

    private prepareLocalDownloadTarget (localPathInput: string, grant: any): string {
        const requested = path.resolve(localPathInput)
        let parentReal: string
        try {
            parentReal = fs.realpathSync(path.dirname(requested))
        } catch {
            throw new BridgeError('LOCAL_DIR_NOT_FOUND', '本地目标目录不存在')
        }
        const finalPath = path.join(parentReal, path.basename(requested))
        if (!isLocalPathAllowed(finalPath, grant.local.writeRoots)) {
            throw new BridgeError('LOCAL_PATH_NOT_ALLOWED', '本地目标路径不在授权写入范围内')
        }
        if (fs.existsSync(finalPath)) {
            const existing = fs.lstatSync(finalPath)
            if (existing.isSymbolicLink()) {
                throw new BridgeError('LOCAL_PATH_NOT_ALLOWED', '本地目标是一个符号链接，已拒绝写入')
            }
            if (!grant.download.overwrite) {
                throw new BridgeError('FILE_EXISTS', '本地目标文件已存在且未启用覆盖')
            }
        }
        return finalPath
    }

}
