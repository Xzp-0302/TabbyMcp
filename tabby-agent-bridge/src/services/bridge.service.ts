import * as fs from 'fs'
import { Injectable } from '@angular/core'
import { LogService, Logger, PlatformService } from 'tabby-core'
import {
    AgentRecord,
    AuditEntry,
    BridgeSettings,
    Grant,
    HostKeyEntry,
    PLUGIN_NAME,
} from '../api'
import { AuditService } from './audit.service'
import { DiscoveryService } from './discovery.service'
import { McpService } from './mcp.service'
import { PolicyService } from './policy.service'
import { SshService, BridgeError } from './ssh.service'
import { StoreService } from './store.service'

export interface ServerTestResult {
    ok: boolean
    code?: string
    message?: string
    fingerprint?: string
    keyType?: string
    username?: string
}

/**
 * Orchestrates startup and the privileged actions exposed by the management UI.
 * Every security-relevant action is audited.
 */
@Injectable({ providedIn: 'root' })
export class BridgeService {
    logger: Logger
    initialized = false
    initError: string | null = null
    repairs: { agentName: string, targetId: string, path: string }[] = []
    private initPromise: Promise<void> | null = null
    private lastStartError: string | null = null

    constructor (
        private log: LogService,
        private platform: PlatformService,
        public store: StoreService,
        public audit: AuditService,
        public mcp: McpService,
        public discovery: DiscoveryService,
        public policy: PolicyService,
        public ssh: SshService,
    ) {
        this.logger = log.create('agentBridge')
    }

    init (): Promise<void> {
        if (!this.initPromise) {
            this.initPromise = this.doInit()
        }
        return this.initPromise
    }

    private async doInit (): Promise<void> {
        this.initialized = true
        try {
            this.store.init()
            this.audit.init(this.store.dataDir, this.store.store.settings.auditMaxBytes)
            if (this.store.loadError) {
                this.audit.logAdmin('store.recovered', { error: this.store.loadError })
            }
            // Older builds wrote `Tabby.exe + ELECTRON_RUN_AS_NODE`, which never
            // executes the bridge script. Repair affected client configs in place.
            try {
                const repairs = await this.discovery.repairEntries(this.store.agents())
                this.repairs = repairs.map(r => ({ agentName: r.agentName, targetId: r.targetId, path: r.path }))
                for (const r of repairs) {
                    this.audit.logAdmin('agent.config_repair', {
                        agentId: r.agentId,
                        targetId: r.targetId,
                        path: r.path,
                        backup: r.backup,
                        reason: r.reason,
                    })
                }
            } catch (e: any) {
                this.logger.warn('Client config repair skipped:', e?.message ?? e)
            }
            if (this.store.store.settings.autoStart) {
                const result = await this.mcp.start()
                if (!result.ok) {
                    this.lastStartError = result.error ?? 'unknown error'
                    this.logger.warn('MCP server did not start:', this.lastStartError)
                }
            }
            this.logger.info(`ready; data=${this.store.dataDir}; endpoint=${this.mcp.endpoint}`)
        } catch (e: any) {
            this.initError = e?.message ?? String(e)
            this.logger.error('Initialization failed:', e?.stack ?? e)
        }
    }

    get name (): string {
        return PLUGIN_NAME
    }

    get startError (): string | null {
        return this.lastStartError
    }

    get dataDir (): string {
        return this.store.dataDir
    }

    getEndpoint (): string {
        return this.mcp.endpoint
    }

    async startServer (): Promise<{ ok: boolean, error?: string }> {
        const result = await this.mcp.start()
        this.lastStartError = result.ok ? null : (result.error ?? 'unknown error')
        if (result.ok) {
            this.audit.logAdmin('server.start', { port: this.store.store.settings.port })
        } else {
            this.audit.logAdmin('server.start_failed', { error: result.error })
        }
        return result
    }

    stopServer (): void {
        this.mcp.stop()
        this.policy.resetRate()
        this.audit.logAdmin('server.stop', {})
    }

    async restartServer (): Promise<{ ok: boolean, error?: string }> {
        this.mcp.stop()
        return this.startServer()
    }

    async updateSettings (patch: Partial<BridgeSettings>): Promise<{ ok: boolean, error?: string }> {
        const before = { ...this.store.store.settings }
        this.store.updateSettings(patch)
        this.audit.logAdmin('settings.update', {
            changed: Object.keys(patch).filter(k => (patch as any)[k] !== (before as any)[k]),
            from: Object.fromEntries(Object.keys(patch).map(k => [k, (before as any)[k]])),
            to: patch,
        })
        if (patch.port !== undefined && patch.port !== before.port) {
            if (!this.mcp.getStatus().running) {
                return { ok: true }
            }
            return this.restartServer()
        }
        return { ok: true }
    }

    createAgent (name: string, source: 'discovered' | 'manual' = 'manual'): { agent: AgentRecord, token: string } {
        const created = this.store.createAgent(name, source)
        this.audit.logAdmin('agent.create', { agentId: created.agent.id, name: created.agent.name, source })
        return created
    }

    rotateToken (agentId: string): string {
        const token = this.store.rotateToken(agentId)
        this.audit.logAdmin('agent.token_rotate', { agentId })
        return token
    }

    deleteAgent (agentId: string): void {
        this.store.deleteAgent(agentId)
        this.audit.logAdmin('agent.delete', { agentId })
    }

    setAgentEnabled (agentId: string, enabled: boolean): void {
        this.store.setAgentEnabled(agentId, enabled)
        this.audit.logAdmin('agent.enable', { agentId, enabled })
    }

    getGrant (agentId: string, serverId: string): Grant {
        return this.store.getGrant(agentId, serverId)
    }

    ensureGrant (agentId: string, serverId: string): Grant {
        const grant = this.store.ensureGrant(agentId, serverId)
        this.audit.logAdmin('grant.create', { agentId, serverId })
        return grant
    }

    saveGrant (grant: Grant): void {
        grant.updatedAt = Date.now()
        this.store.save()
        this.audit.logAdmin('grant.update', {
            agentId: grant.agentId,
            serverId: grant.serverId,
            enabled: grant.enabled,
            execMode: grant.exec.mode,
            execAllow: grant.exec.allow,
            upload: grant.upload.enabled,
            download: grant.download.enabled,
            list: grant.list.enabled,
            remoteRoots: Array.from(new Set([...grant.upload.remoteRoots, ...grant.download.remoteRoots, ...grant.list.remoteRoots])),
            localReadRoots: grant.local.readRoots,
            localWriteRoots: grant.local.writeRoots,
        })
    }

    removeGrant (agentId: string, serverId: string): void {
        this.store.removeGrant(agentId, serverId)
        this.audit.logAdmin('grant.remove', { agentId, serverId })
    }

    async testServer (serverId: string): Promise<ServerTestResult> {
        const profile = this.store.effectiveProfile(serverId)
        if (!profile) {
            return { ok: false, code: 'SERVER_NOT_FOUND', message: '服务器不存在' }
        }
        const username = profile.options?.user ?? ''
        try {
            await this.ssh.testConnection(serverId)
            this.audit.logAdmin('server.test', { serverId, username, ok: true })
            this.ssh.clearPending(serverId)
            return { ok: true, username }
        } catch (e: any) {
            const err = e instanceof BridgeError ? e : new BridgeError('CONNECT_FAILED', e?.message ?? String(e))
            this.audit.logAdmin('server.test', { serverId, username, ok: false, code: err.code })
            const pending = this.ssh.pendingHostKeyFor(serverId)
            return {
                ok: false,
                code: err.code,
                message: err.message,
                fingerprint: pending?.fingerprint,
                keyType: pending?.keyType,
                username,
            }
        }
    }

    setServerUsername (serverId: string, username: string): void {
        const value = String(username ?? '').trim().slice(0, 128)
        this.store.setServerOverride(serverId, { username: value })
        this.audit.logAdmin('server.username_set', { serverId, username: value })
    }

    trustHostKey (serverId: string): HostKeyEntry | null {
        const pending = this.ssh.pendingHostKeyFor(serverId)
        if (!pending) {
            return null
        }
        this.store.trustHostKey(serverId, pending.fingerprint, pending.keyType)
        this.audit.logAdmin('hostkey.trust', {
            serverId,
            fingerprint: pending.fingerprint,
            keyType: pending.keyType,
            mismatch: pending.mismatch,
        })
        this.ssh.clearPending(serverId)
        return { fingerprint: pending.fingerprint, keyType: pending.keyType, addedAt: Date.now() }
    }

    forgetHostKeys (serverId: string): void {
        const before = this.store.hostKeysFor(serverId).map(k => k.fingerprint)
        this.store.forgetHostKeys(serverId)
        this.audit.logAdmin('hostkey.forget', { serverId, fingerprints: before })
    }

    async configureAgent (agent: AgentRecord, targetId: string): Promise<{ path: string, backup?: string }> {
        const result = await this.discovery.writeConfig(agent, targetId)
        this.audit.logAdmin('agent.config_write', { agentId: agent.id, targetId, path: result.path, backup: result.backup })
        return result
    }

    async unconfigureAgent (agent: AgentRecord, targetId: string): Promise<{ path: string }> {
        const result = await this.discovery.removeConfig(agent, targetId)
        this.audit.logAdmin('agent.config_remove', { agentId: agent.id, targetId, path: result.path })
        return result
    }

    recentAudit (limit: number, filter?: any): AuditEntry[] {
        return this.audit.readRecent(limit, filter)
    }

    /**
     * Decrypt a stored command transcript on demand. Viewing is itself audited,
     * and the blob hash is checked against the record before returning anything.
     */
    readAuditOutput (seq: number): { text: string, bytes: number, storedBytes: number, truncated: boolean, sha256: string } {
        const entry = this.audit.findEntry(seq)
        if (!entry) {
            throw new BridgeError('AUDIT_NOT_FOUND', `未找到第 ${seq} 条审计记录`)
        }
        if (!entry.output) {
            throw new BridgeError('NO_OUTPUT', '该记录没有保存输出（只有 ssh_exec 会保存，且需 0.1.5 及以上版本）')
        }
        const result = this.audit.readOutput(entry.output)
        this.audit.logAdmin('audit.output_view', { seq, bytes: result.storedBytes, truncated: result.truncated })
        return result
    }

    verifyAudit (): ReturnType<AuditService['verify']> {
        return this.audit.verify()
    }

    async exportAudit (): Promise<string | null> {
        const dir = await this.platform.pickDirectory()
        if (!dir) {
            return null
        }
        const bundle = this.audit.exportTo(dir)
        this.audit.logAdmin('audit.export', { bundle })
        return bundle
    }

    archiveAudit (): string {
        const archive = this.audit.archiveAndReset()
        this.audit.logAdmin('audit.archived', { archive })
        return archive
    }

    revealPath (p: string): void {
        try {
            const remote = require('@electron/remote')
            remote.shell.showItemInFolder(p)
        } catch { }
    }

    async copyText (text: string): Promise<void> {
        this.platform.setClipboard({ text })
    }

    async copyAgentTokenOnce (agentId: string): Promise<string | null> {
        try {
            const token = fs.readFileSync(this.store.tokenFileFor(agentId), 'utf8').trim()
            return token || null
        } catch {
            return null
        }
    }

    get serverStatus () {
        return this.mcp.getStatus()
    }
}
