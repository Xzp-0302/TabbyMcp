import { execFile } from 'child_process'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { Injectable } from '@angular/core'
import { LogService, Logger } from 'tabby-core'
import { AgentRecord, DiscoveredAgent, PLUGIN_PACKAGE } from '../api'
import { StoreService } from './store.service'
import { McpService } from './mcp.service'
import { writeFileSecure, writeJsonAtomic } from '../utils'
import { BridgeError } from './ssh.service'

interface AgentTargetDef {
    id: string
    name: string
    kind: 'desktop' | 'cli' | 'editor'
    processNames: string[]
    /** Returns candidate config paths, first existing wins. */
    configPaths: () => string[]
    container: 'mcpServers' | 'servers'
    configKind: 'json' | 'toml' | 'unknown'
    directWrite: boolean
    /** Add `type: stdio` (required by WorkBuddy / VS Code schemas). */
    addType?: boolean
    note?: string
}

const ENTRY_KEY = PLUGIN_PACKAGE
const TOML_BEGIN = '# >>> tabby-agent-bridge managed block (do not edit) >>>'
const TOML_END = '# <<< tabby-agent-bridge managed block <<<'
const TOML_TABLE = `[mcp_servers.${ENTRY_KEY}]`

function tomlString (value: string): string {
    // JSON string escaping is valid TOML basic-string escaping for the
    // characters we emit (quotes, backslashes, control chars, unicode).
    return JSON.stringify(String(value))
}

function buildTomlBlock (entry: { key: string, value: any }): string {
    const lines = [
        TOML_BEGIN,
        TOML_TABLE,
        `command = ${tomlString(entry.value.command)}`,
        `args = [${entry.value.args.map(tomlString).join(', ')}]`,
    ]
    if (entry.value.env && Object.keys(entry.value.env).length) {
        const env = Object.keys(entry.value.env)
            .map(k => `${tomlString(k)} = ${tomlString(entry.value.env[k])}`)
            .join(', ')
        lines.push(`env = { ${env} }`)
    }
    lines.push(TOML_END)
    return lines.join('\n')
}

function stripTomlBlock (raw: string): string {
    const re = /\n*# >>> tabby-agent-bridge managed block[^\n]*\n[\s\S]*?# <<< tabby-agent-bridge managed block[^\n]*\n?/g
    return raw.replace(re, '\n').replace(/\n{3,}/g, '\n\n').trimEnd()
}

function appData (): string {
    return process.env.APPDATA ?? path.join(os.homedir(), 'AppData', 'Roaming')
}

function home (...parts: string[]): string {
    return path.join(os.homedir(), ...parts)
}

/**
 * Discovers local agent applications (process + config file), and writes a stdio
 * MCP server entry into their config with a timestamped backup.
 *
 * Only plain-JSON configs are modified. JSONC/CLI-managed agents get a copyable
 * snippet instead of a risky rewrite.
 */
@Injectable({ providedIn: 'root' })
export class DiscoveryService {
    logger: Logger
    private targets: AgentTargetDef[] = []

    constructor (
        private log: LogService,
        private store: StoreService,
        private mcp: McpService,
    ) {
        this.logger = log.create('agentBridge.discovery')
        this.targets = this.buildTargets()
    }

    private buildTargets (): AgentTargetDef[] {
        const targets: AgentTargetDef[] = [
            {
                id: 'claude-desktop',
                name: 'Claude Desktop',
                kind: 'desktop',
                processNames: ['claude.exe', 'claude'],
                configPaths: () => process.platform === 'win32'
                    ? [path.join(appData(), 'Claude', 'claude_desktop_config.json')]
                    : process.platform === 'darwin'
                        ? [home('Library', 'Application Support', 'Claude', 'claude_desktop_config.json')]
                        : [home('.config', 'Claude', 'claude_desktop_config.json')],
                container: 'mcpServers',
                configKind: 'json',
                directWrite: true,
            },
            {
                id: 'claude-code',
                name: 'Claude Code',
                kind: 'cli',
                processNames: ['claude.exe', 'claude'],
                configPaths: () => [home('.claude.json')],
                container: 'mcpServers',
                configKind: 'unknown',
                directWrite: false,
                note: 'Claude Code 的配置也存放了项目历史，直接改写风险较高。请复制下方命令到终端执行，或使用 claude mcp add。',
            },
            {
                id: 'codex',
                name: 'Codex CLI',
                kind: 'cli',
                processNames: ['codex.exe', 'codex'],
                configPaths: () => process.env.CODEX_HOME
                    ? [path.join(process.env.CODEX_HOME, 'config.toml')]
                    : [home('.codex', 'config.toml')],
                container: 'mcpServers',
                configKind: 'toml',
                directWrite: true,
                note: 'Codex 使用 TOML 配置，本插件写入带标记的托管块，不会改动其他段落。',
            },
            {
                id: 'cursor',
                name: 'Cursor',
                kind: 'editor',
                processNames: ['cursor.exe', 'cursor'],
                configPaths: () => [home('.cursor', 'mcp.json')],
                container: 'mcpServers',
                configKind: 'json',
                directWrite: true,
            },
            {
                id: 'vscode',
                name: 'VS Code',
                kind: 'editor',
                processNames: ['code.exe', 'code', 'electron.exe'],
                configPaths: () => process.platform === 'win32'
                    ? [path.join(appData(), 'Code', 'User', 'mcp.json')]
                    : process.platform === 'darwin'
                        ? [home('Library', 'Application Support', 'Code', 'User', 'mcp.json')]
                        : [home('.config', 'Code', 'User', 'mcp.json')],
                container: 'servers',
                configKind: 'json',
                directWrite: true,
                note: 'VS Code 使用 "servers" 容器，并需要 type: stdio。',
            },
            {
                id: 'windsurf',
                name: 'Windsurf',
                kind: 'editor',
                processNames: ['windsurf.exe', 'windsurf'],
                configPaths: () => [home('.codeium', 'windsurf', 'mcp_config.json')],
                container: 'mcpServers',
                configKind: 'json',
                directWrite: true,
            },
            {
                id: 'workbuddy',
                name: 'WorkBuddy',
                kind: 'desktop',
                processNames: ['workbuddy-app.exe', 'workbuddy.exe', 'workbuddy'],
                configPaths: () => [home('.workbuddy', 'mcp.json')],
                container: 'mcpServers',
                configKind: 'json',
                directWrite: true,
                addType: true,
                note: '写入后必须重启客户端或新开会话，并在右上角「连接器管理 → 我的 MCP」点击“信任”，否则工具不会注入。',
            },
            {
                id: 'cline',
                name: 'Cline (VS Code)',
                kind: 'editor',
                processNames: ['code.exe'],
                configPaths: () => process.platform === 'win32'
                    ? [path.join(appData(), 'Code', 'User', 'globalStorage', 'saoudrizwan.claude-dev', 'settings', 'cline_mcp_settings.json')]
                    : [home('.config', 'Code', 'User', 'globalStorage', 'saoudrizwan.claude-dev', 'settings', 'cline_mcp_settings.json')],
                container: 'mcpServers',
                configKind: 'json',
                directWrite: true,
            },
            {
                id: 'trae',
                name: 'Trae',
                kind: 'editor',
                processNames: ['trae.exe', 'trae'],
                configPaths: () => process.platform === 'win32'
                    ? [path.join(appData(), 'Trae', 'User', 'mcp.json')]
                    : [home('.trae', 'mcp.json')],
                container: 'mcpServers',
                configKind: 'json',
                directWrite: true,
            },
        ]
        return targets
    }

    private resolveConfigPath (target: AgentTargetDef): string | undefined {
        const candidates = target.configPaths()
        return candidates.find(p => fs.existsSync(p)) ?? candidates[0]
    }

    private async runningProcessNames (): Promise<Set<string>> {
        const names = new Set<string>()
        try {
            if (process.platform === 'win32') {
                const out = await this.exec('tasklist', ['/FO', 'CSV', '/NH'])
                for (const line of out.split(/\r?\n/)) {
                    const m = line.match(/^"([^"]+)"/)
                    if (m) {
                        names.add(m[1].toLowerCase())
                    }
                }
            } else {
                const out = await this.exec('ps', ['-eo', 'comm='])
                for (const line of out.split(/\r?\n/)) {
                    const name = line.trim().split('/').pop()
                    if (name) {
                        names.add(name.toLowerCase())
                    }
                }
            }
        } catch (e: any) {
            this.logger.warn('Process enumeration failed:', e?.message ?? e)
        }
        return names
    }

    private exec (file: string, args: string[]): Promise<string> {
        return new Promise((resolve, reject) => {
            execFile(file, args, { timeout: 5000, windowsHide: true, maxBuffer: 4 * 1024 * 1024 }, (err, stdout) => {
                if (err) {
                    reject(err)
                } else {
                    resolve(String(stdout))
                }
            })
        })
    }

    private isConfigured (configPath: string, container: string, kind: 'json' | 'toml' | 'unknown'): boolean {
        try {
            if (!fs.existsSync(configPath)) {
                return false
            }
            const raw = fs.readFileSync(configPath, 'utf8')
            if (kind === 'toml') {
                return raw.includes(TOML_BEGIN) || new RegExp(`^\\s*\\[mcp_servers\\.${ENTRY_KEY}\\]`, 'm').test(raw)
            }
            if (kind !== 'json') {
                return false
            }
            const parsed = JSON.parse(raw)
            return Boolean(parsed?.[container]?.[ENTRY_KEY])
        } catch {
            return false
        }
    }

    async discover (): Promise<DiscoveredAgent[]> {
        const running = await this.runningProcessNames()
        return this.targets.map(t => {
            const configPath = this.resolveConfigPath(t)
            const exists = Boolean(configPath && fs.existsSync(configPath))
            const parentExists = Boolean(configPath && fs.existsSync(path.dirname(configPath)))
            const isRunning = t.processNames.some(p => running.has(p.toLowerCase()))
            return {
                id: t.id,
                name: t.name,
                kind: t.kind,
                running: isRunning,
                processNames: t.processNames,
                configPath,
                configExists: exists,
                configured: exists && configPath ? this.isConfigured(configPath, t.container, t.configKind) : false,
                configKind: t.configKind,
                writable: t.directWrite && (exists || parentExists || isRunning),
                note: t.note,
            }
        })
    }

    targetById (id: string): AgentTargetDef | undefined {
        return this.targets.find(t => t.id === id)
    }

    private nodeCommand: string | null = null
    private nodeResolved = false

    /**
     * Locate a real Node.js binary. Electron's ELECTRON_RUN_AS_NODE does not work
     * with the packaged Tabby.exe (it launches the GUI instead of the script), so
     * we never fall back to it — clients get an explicit NODE_REQUIRED error.
     */
    async resolveNodeCommand (): Promise<string> {
        if (this.nodeResolved && this.nodeCommand) {
            return this.nodeCommand
        }
        const verify = async (candidate: string): Promise<boolean> => {
            try {
                await this.exec(candidate, ['-v'])
                return true
            } catch {
                return false
            }
        }
        const candidates: string[] = []
        if (process.env.TABBY_BRIDGE_NODE) {
            candidates.push(process.env.TABBY_BRIDGE_NODE)
        }
        // WorkBuddy ships a Node runtime under its binaries directory.
        try {
            const versions = path.join(os.homedir(), '.workbuddy', 'binaries', 'node', 'versions')
            const dirs = fs.readdirSync(versions)
                .map(d => ({
                    d,
                    bin: process.platform === 'win32'
                        ? path.join(versions, d, 'node.exe')
                        : path.join(versions, d, 'bin', 'node'),
                }))
                .filter(x => fs.existsSync(x.bin))
                .sort((a, b) => b.d.localeCompare(a.d, undefined, { numeric: true }))
            for (const x of dirs) {
                candidates.push(x.bin)
            }
        } catch { }
        if (process.platform === 'win32') {
            candidates.push(
                path.join(process.env.ProgramFiles ?? 'C://Program Files', 'nodejs', 'node.exe'),
                path.join(process.env.LOCALAPPDATA ?? path.join(os.homedir(), 'AppData', 'Local'), 'Programs', 'nodejs', 'node.exe'),
                path.join(process.env.APPDATA ?? '', 'nvm', 'node.exe'),
                'C://Program Files\nodejs\node.exe',
            )
        } else {
            candidates.push('/usr/local/bin/node', '/usr/bin/node', '/opt/homebrew/bin/node')
        }
        for (const candidate of candidates) {
            if (candidate && fs.existsSync(candidate) && await verify(candidate)) {
                this.nodeCommand = candidate
                this.nodeResolved = true
                return candidate
            }
        }
        if (await verify('node')) {
            this.nodeCommand = 'node'
            this.nodeResolved = true
            return 'node'
        }
        this.nodeResolved = true
        throw new BridgeError('NODE_REQUIRED',
            '未找到 Node.js（>=18）。客户端通过 stdio 启动 MCP 桥接需要 Node.js，请安装 Node.js 或将其加入 PATH 后重试。')
    }

    async runtime (): Promise<{ command: string, env: Record<string, string>, label: string }> {
        return { command: await this.resolveNodeCommand(), env: {}, label: 'Node.js' }
    }

    async buildEntry (agent: AgentRecord, targetId: string): Promise<{ key: string, value: any }> {
        const target = this.targetById(targetId)
        if (!target) {
            throw new BridgeError('UNKNOWN_TARGET', '未知的 Agent 配置目标')
        }
        const runtime = await this.runtime()
        const bridgeScript = path.join(this.pluginRoot(), 'bin', 'mcp-stdio-bridge.js')
        if (!fs.existsSync(bridgeScript)) {
            throw new BridgeError('BRIDGE_MISSING', `找不到 stdio 桥接脚本: ${bridgeScript}`)
        }
        const value: any = {
            command: runtime.command,
            args: [
                bridgeScript,
                '--url', this.mcp.endpoint,
                '--agent', agent.id,
                '--token-file', this.store.tokenFileFor(agent.id),
            ],
        }
        if (Object.keys(runtime.env).length) {
            value.env = runtime.env
        }
        if (target.container === 'servers' || target.addType) {
            value.type = 'stdio'
        }
        return { key: ENTRY_KEY, value }
    }

    pluginRoot (): string {
        return path.resolve(__dirname, '..')
    }

    async snippet (agent: AgentRecord, targetId: string): Promise<string> {
        const entry = await this.buildEntry(agent, targetId)
        const target = this.targetById(targetId)!
        const container = { [target.container]: { [entry.key]: entry.value } }
        const shellArgs = entry.value.args.map(a => /\s/.test(a) ? JSON.stringify(a) : a).join(' ')
        if (target.configKind === 'toml') {
            return buildTomlBlock(entry) +
                `\n\n# 或使用 Codex CLI：\ncodex mcp add ${ENTRY_KEY} -- ${entry.value.command} ${shellArgs}`
        }
        if (target.configKind === 'unknown') {
            const cli = target.id === 'codex'
                ? `codex mcp add ${ENTRY_KEY} -- ${entry.value.command} ${shellArgs}`
                : `claude mcp add ${ENTRY_KEY} -- ${entry.value.command} ${shellArgs}`
            return cli
        }
        return JSON.stringify(container, null, 2)
    }

    async writeConfig (agent: AgentRecord, targetId: string): Promise<{ path: string, backup?: string }> {
        const target = this.targetById(targetId)
        if (!target) {
            throw new BridgeError('UNKNOWN_TARGET', '未知的 Agent 配置目标')
        }
        if (!target.directWrite) {
            throw new BridgeError('MANUAL_CONFIG_REQUIRED', '该 Agent 需要手动配置，请复制命令后执行')
        }
        const configPath = this.resolveConfigPath(target)
        if (!configPath) {
            throw new BridgeError('NO_CONFIG_PATH', '无法确定该 Agent 的配置文件路径')
        }
        const parent = path.dirname(configPath)
        if (!fs.existsSync(parent)) {
            // Only create the directory for agents that are actually installed/running;
            // never conjure config folders for software the user does not have.
            const running = await this.runningProcessNames()
            if (!target.processNames.some(p => running.has(p.toLowerCase()))) {
                throw new BridgeError('AGENT_NOT_INSTALLED', `目录不存在: ${parent}`)
            }
            fs.mkdirSync(parent, { recursive: true, mode: 0o700 })
        }
        const entry = await this.buildEntry(agent, targetId)
        let backup: string | undefined
        const existingRaw = fs.existsSync(configPath) ? fs.readFileSync(configPath, 'utf8') : null
        if (existingRaw !== null) {
            backup = `${configPath}.tabby-bak-${Date.now()}`
            fs.copyFileSync(configPath, backup)
            try {
                fs.chmodSync(backup, 0o600)
            } catch { }
        }
        fs.mkdirSync(parent, { recursive: true, mode: 0o700 })

        if (target.configKind === 'toml') {
            const raw = existingRaw ?? ''
            // Refuse to edit a pre-existing, unmanaged table: re-writing it would
            // require a full TOML round-trip that could destroy comments.
            const tablePattern = new RegExp(
                `^\\s*\\[\\s*mcp_servers\\s*\\.\\s*["']?${ENTRY_KEY}["']?\\s*\\]\\s*$`, 'm')
            if (tablePattern.test(raw) && !raw.includes(TOML_BEGIN)) {
                throw new BridgeError('CONFIG_PARSE_ERROR',
                    'Codex 配置中已存在未托管的 [mcp_servers.tabby-agent-bridge]，请先用 `codex mcp remove tabby-agent-bridge` 移除后重试')
            }
            const clean = stripTomlBlock(raw)
            const next = (clean ? clean + '\n\n' : '') + buildTomlBlock(entry) + '\n'
            writeFileSecure(configPath, next)
        } else {
            let parsed: any = {}
            if (existingRaw !== null) {
                try {
                    parsed = existingRaw.trim() ? JSON.parse(existingRaw) : {}
                } catch (e: any) {
                    throw new BridgeError('CONFIG_PARSE_ERROR', `配置文件不是合法 JSON，已拒绝改写: ${e?.message ?? e}`)
                }
            }
            if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
                throw new BridgeError('CONFIG_SHAPE_ERROR', '配置文件顶层不是对象，已拒绝改写')
            }
            parsed[target.container] = parsed[target.container] ?? {}
            if (typeof parsed[target.container] !== 'object' || Array.isArray(parsed[target.container])) {
                throw new BridgeError('CONFIG_SHAPE_ERROR', `"${target.container}" 不是对象，已拒绝改写`)
            }
            // One bridge entry per config: remove entries for other bridge agents.
            parsed[target.container][entry.key] = entry.value
            writeJsonAtomic(configPath, parsed)
        }
        this.store.save()

        const existing = agent.configTargets.find(t => t.targetId === targetId)
        if (existing) {
            existing.configPath = configPath
            existing.writtenAt = Date.now()
        } else {
            agent.configTargets.push({ targetId, configPath, writtenAt: Date.now() })
        }
        this.store.save()
        return { path: configPath, backup }
    }

    async removeConfig (agent: AgentRecord, targetId: string): Promise<{ path: string }> {
        const target = this.targetById(targetId)
        if (!target || !target.directWrite) {
            throw new BridgeError('MANUAL_CONFIG_REQUIRED', '该 Agent 需要手动移除配置')
        }
        const configPath = target.configPaths().find(p => fs.existsSync(p))
        if (!configPath) {
            throw new BridgeError('CONFIG_NOT_FOUND', '未找到 Agent 配置文件')
        }
        const raw = fs.readFileSync(configPath, 'utf8')
        if (target.configKind === 'toml') {
            if (raw.includes(TOML_BEGIN)) {
                const backup = `${configPath}.tabby-bak-${Date.now()}`
                fs.copyFileSync(configPath, backup)
                const next = stripTomlBlock(raw)
                writeFileSecure(configPath, next ? next + '\n' : '')
            } else if (raw.includes(TOML_TABLE)) {
                throw new BridgeError('MANUAL_CONFIG_REQUIRED',
                    '该 Codex 配置中的桥接表不是本插件写入的，请使用 `codex mcp remove tabby-agent-bridge`')
            }
        } else {
            const parsed = JSON.parse(raw)
            if (parsed?.[target.container]?.[ENTRY_KEY]) {
                const backup = `${configPath}.tabby-bak-${Date.now()}`
                fs.copyFileSync(configPath, backup)
                delete parsed[target.container][ENTRY_KEY]
                writeJsonAtomic(configPath, parsed)
            }
        }
        agent.configTargets = agent.configTargets.filter(t => t.targetId !== targetId)
        this.store.save()
        return { path: configPath }
    }

    private backupFile (file: string): string {
        const backup = `${file}.tabby-bak-${Date.now()}`
        fs.copyFileSync(file, backup)
        try {
            fs.chmodSync(backup, 0o600)
        } catch { }
        return backup
    }

    /**
     * Fix entries written by older versions (Tabby.exe + ELECTRON_RUN_AS_NODE,
     * or missing `type: stdio`). Runs at startup, backs up each file, and is
     * audited by the caller.
     */
    async repairEntries (agents: AgentRecord[]): Promise<{ agentId: string, agentName: string, targetId: string, path: string, backup: string, reason: string }[]> {
        const repairs: { agentId: string, agentName: string, targetId: string, path: string, backup: string, reason: string }[] = []
        for (const agent of agents) {
            for (const cfg of agent.configTargets ?? []) {
                const target = this.targetById(cfg.targetId)
                if (!target || !target.directWrite) {
                    continue
                }
                const configPath = cfg.configPath || this.resolveConfigPath(target)
                if (!configPath || !fs.existsSync(configPath)) {
                    continue
                }
                try {
                    if (target.configKind === 'toml') {
                        const raw = fs.readFileSync(configPath, 'utf8')
                        if (!raw.includes(TOML_BEGIN)) {
                            continue
                        }
                        const tomlCommand = raw.match(/^command = "((?:[^"\\]|\\.)*)"\s*$/m)
                        let tomlMissing = false
                        if (tomlCommand) {
                            try {
                                const commandPath = JSON.parse(`"${tomlCommand[1]}"`)
                                tomlMissing = /^[A-Za-z]:[\\/]|^\//.test(commandPath) && !fs.existsSync(commandPath)
                            } catch { }
                        }
                        if (!/Tabby\.exe|ELECTRON_RUN_AS_NODE/i.test(raw) && !tomlMissing) {
                            continue
                        }
                        const entry = await this.buildEntry(agent, target.id)
                        const backup = this.backupFile(configPath)
                        const clean = stripTomlBlock(raw)
                        writeFileSecure(configPath, (clean ? clean + '\n\n' : '') + buildTomlBlock(entry) + '\n')
                        repairs.push({
                            agentId: agent.id,
                            agentName: agent.name,
                            targetId: target.id,
                            path: configPath,
                            backup,
                            reason: tomlMissing ? 'missing-binary' : 'node-command',
                        })
                        continue
                    }
                    if (target.configKind !== 'json') {
                        continue
                    }
                    const parsed = JSON.parse(fs.readFileSync(configPath, 'utf8'))
                    const entry = parsed?.[target.container]?.[ENTRY_KEY]
                    if (!entry) {
                        continue
                    }
                    const command = String(entry.command ?? '')
                    const brokenCommand = /tabby\.exe$/i.test(command) || Boolean(entry.env?.ELECTRON_RUN_AS_NODE)
                    const missingCommand = /^[A-Za-z]:[\\/]|^\//.test(command) && !fs.existsSync(command)
                    const missingType = Boolean(target.addType) && entry.type !== 'stdio'
                    if (!brokenCommand && !missingCommand && !missingType) {
                        continue
                    }
                    const next = await this.buildEntry(agent, target.id)
                    const backup = this.backupFile(configPath)
                    parsed[target.container][ENTRY_KEY] = next.value
                    writeJsonAtomic(configPath, parsed)
                    repairs.push({
                        agentId: agent.id,
                        agentName: agent.name,
                        targetId: target.id,
                        path: configPath,
                        backup,
                        reason: brokenCommand ? 'node-command' : (missingCommand ? 'missing-binary' : 'missing-type'),
                    })
                } catch (e: any) {
                    this.logger.warn(`Could not repair ${target.id} config for ${agent.name}:`, e?.message ?? e)
                }
            }
        }
        return repairs
    }

    /** Return whether any configured target still references this agent. */
    async refreshConfigured (): Promise<Record<string, string[]>> {
        const result: Record<string, string[]> = {}
        const agents = this.store.agents()
        for (const target of this.targets) {
            if (!target.directWrite) {
                continue
            }
            const configPath = this.resolveConfigPath(target)
            if (!configPath || !fs.existsSync(configPath)) {
                continue
            }
            try {
                const raw = fs.readFileSync(configPath, 'utf8')
                if (target.configKind === 'toml') {
                    if (!raw.includes(TOML_BEGIN)) {
                        continue
                    }
                    const match = agents.find(a => raw.includes(`"${a.id}"`))
                    if (match) {
                        result[target.id] = [match.id]
                    }
                    continue
                }
                const parsed = JSON.parse(raw)
                const entry = parsed?.[target.container]?.[ENTRY_KEY]
                if (entry) {
                    const idArg = entry.args?.find?.((a: string, i: number, arr: string[]) => arr[i - 1] === '--agent')
                    if (idArg && agents.some(a => a.id === idArg)) {
                        result[target.id] = [idArg]
                    }
                }
            } catch { }
        }
        return result
    }
}
