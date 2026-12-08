import * as fs from 'fs'
import * as path from 'path'
import { Injectable } from '@angular/core'
import { ConfigService, LogService, Logger, PlatformService } from 'tabby-core'
import {
    AgentRecord,
    BridgeSettings,
    BridgeStore,
    DiscoveredServer,
    Grant,
    HostKeyEntry,
    PLUGIN_PACKAGE,
    createGrant,
    defaultSettings,
    defaultStore,
} from '../api'
import {
    createTokenMaterial,
    ensureDirSecure,
    readJson,
    uid,
    writeFileSecure,
    writeJsonAtomic,
} from '../utils'

/**
 * Persistence for the bridge. Non-secret state lives in `store.json`; per-agent
 * bearer tokens are written to separate 0600 files because the stdio bridge needs
 * the raw value at agent startup. Only scrypt hashes are kept in `store.json`.
 */
@Injectable({ providedIn: 'root' })
export class StoreService {
    logger: Logger
    dataDir = ''
    store: BridgeStore = defaultStore()
    loadError: string | null = null
    private initialized = false

    constructor (
        private log: LogService,
        private config: ConfigService,
        private platform: PlatformService,
    ) {
        this.logger = log.create('agentBridge.store')
    }

    init (): void {
        if (this.initialized) {
            return
        }
        this.initialized = true
        this.dataDir = this.resolveDataDir()
        ensureDirSecure(this.dataDir)
        ensureDirSecure(path.join(this.dataDir, 'agents'))
        const file = this.storePath
        const loaded = readJson<any>(file, null)
        if (loaded.error) {
            this.loadError = `Unable to parse ${file}: ${loaded.error}. A fresh store will be used; the damaged file is kept as .corrupt.`
            try {
                fs.copyFileSync(file, file + '.corrupt-' + Date.now())
            } catch { }
        }
        if (loaded.data && loaded.data.version === 1) {
            this.store = this.normalize(loaded.data)
        } else {
            this.store = defaultStore()
            this.save()
        }
    }

    private resolveDataDir (): string {
        let base: string | null = null
        try {
            // eslint-disable-next-line @typescript-eslint/no-var-requires
            const remote = require('@electron/remote')
            base = remote.app.getPath('userData')
        } catch {
            const configPath = this.platform.getConfigPath()
            base = configPath ? path.dirname(configPath) : null
        }
        if (!base) {
            base = path.join(process.env.APPDATA ?? process.env.HOME ?? process.cwd(), 'tabby')
        }
        return path.join(base, 'agent-bridge')
    }

    get storePath (): string {
        return path.join(this.dataDir, 'store.json')
    }

    get tokenDir (): string {
        return path.join(this.dataDir, 'agents')
    }

    tokenFileFor (agentId: string): string {
        return path.join(this.tokenDir, `${agentId}.token`)
    }

    private normalize (raw: any): BridgeStore {
        const s: BridgeStore = {
            version: 1,
            settings: { ...defaultSettings(), ...(raw.settings ?? {}) },
            agents: Array.isArray(raw.agents) ? raw.agents : [],
            grants: Array.isArray(raw.grants) ? raw.grants : [],
            hostKeys: raw.hostKeys && typeof raw.hostKeys === 'object' ? raw.hostKeys : {},
            serverOverrides: raw.serverOverrides && typeof raw.serverOverrides === 'object' ? raw.serverOverrides : {},
        }
        s.settings.port = Math.min(65535, Math.max(1024, Number(s.settings.port) || defaultSettings().port))
        s.agents = s.agents.filter(a => a?.id && a?.tokenHash)
        s.agents.forEach(a => {
            a.configTargets = Array.isArray(a.configTargets) ? a.configTargets : []
            a.requestCount = Number(a.requestCount) || 0
        })
        s.grants = s.grants.filter(g => g?.agentId && g?.serverId)
        s.grants.forEach(g => {
            const base = createGrant(g.agentId, g.serverId)
            g.exec = { ...base.exec, ...(g.exec ?? {}) }
            g.upload = { ...base.upload, ...(g.upload ?? {}) }
            g.download = { ...base.download, ...(g.download ?? {}) }
            g.list = { ...base.list, ...(g.list ?? {}) }
            g.local = { ...base.local, ...(g.local ?? {}) }
        })
        return s
    }

    save (): void {
        if (!this.dataDir) {
            return
        }
        try {
            writeJsonAtomic(this.storePath, this.store)
        } catch (e: any) {
            this.logger.error('Failed to persist bridge store:', e?.message ?? e)
        }
    }

    updateSettings (patch: Partial<BridgeSettings>): void {
        this.store.settings = { ...this.store.settings, ...patch }
        this.save()
    }

    agents (): AgentRecord[] {
        return this.store.agents
    }

    agentById (id: string): AgentRecord | undefined {
        return this.store.agents.find(a => a.id === id)
    }

    agentByPrefix (prefix: string): AgentRecord | undefined {
        return this.store.agents.find(a => a.tokenPrefix === prefix)
    }

    createAgent (name: string, source: 'discovered' | 'manual' = 'manual'): { agent: AgentRecord, token: string } {
        const material = createTokenMaterial()
        const agent: AgentRecord = {
            id: uid('agent'),
            name: name.trim() || 'Agent',
            enabled: true,
            source,
            tokenPrefix: material.prefix,
            tokenSalt: material.salt,
            tokenHash: material.hash,
            createdAt: Date.now(),
            requestCount: 0,
            configTargets: [],
        }
        this.store.agents.push(agent)
        this.save()
        writeFileSecure(this.tokenFileFor(agent.id), material.token + '\n')
        return { agent, token: material.token }
    }

    rotateToken (agentId: string): string {
        const agent = this.agentById(agentId)
        if (!agent) {
            throw new Error('AGENT_NOT_FOUND')
        }
        const material = createTokenMaterial()
        agent.tokenPrefix = material.prefix
        agent.tokenSalt = material.salt
        agent.tokenHash = material.hash
        this.save()
        writeFileSecure(this.tokenFileFor(agent.id), material.token + '\n')
        return material.token
    }

    deleteAgent (agentId: string): void {
        this.store.agents = this.store.agents.filter(a => a.id !== agentId)
        this.store.grants = this.store.grants.filter(g => g.agentId !== agentId)
        this.save()
        try {
            fs.unlinkSync(this.tokenFileFor(agentId))
        } catch { }
    }

    setAgentEnabled (agentId: string, enabled: boolean): void {
        const agent = this.agentById(agentId)
        if (agent) {
            agent.enabled = enabled
            this.save()
        }
    }

    recordAgentUse (agentId: string, client?: string): void {
        const agent = this.agentById(agentId)
        if (agent) {
            agent.lastSeenAt = Date.now()
            agent.requestCount = (agent.requestCount ?? 0) + 1
            if (client) {
                agent.lastClient = client.slice(0, 120)
            }
            // Do not persist on every request; the audit log is the durable record.
        }
    }

    grantsForAgent (agentId: string): Grant[] {
        return this.store.grants.filter(g => g.agentId === agentId)
    }

    grantsForServer (serverId: string): Grant[] {
        return this.store.grants.filter(g => g.serverId === serverId)
    }

    getGrant (agentId: string, serverId: string): Grant | undefined {
        return this.store.grants.find(g => g.agentId === agentId && g.serverId === serverId)
    }

    ensureGrant (agentId: string, serverId: string): Grant {
        let grant = this.getGrant(agentId, serverId)
        if (!grant) {
            grant = createGrant(agentId, serverId)
            this.store.grants.push(grant)
            this.save()
        }
        return grant
    }

    removeGrant (agentId: string, serverId: string): void {
        this.store.grants = this.store.grants.filter(g => !(g.agentId === agentId && g.serverId === serverId))
        this.save()
    }

    touchGrant (grant: Grant): void {
        grant.updatedAt = Date.now()
        this.save()
    }

    hostKeysFor (serverId: string): HostKeyEntry[] {
        return this.store.hostKeys[serverId] ?? []
    }

    trustHostKey (serverId: string, fingerprint: string, keyType?: string): void {
        const entries = this.store.hostKeys[serverId] ?? []
        if (!entries.some(e => e.fingerprint === fingerprint)) {
            entries.push({ fingerprint, keyType, addedAt: Date.now() })
        }
        this.store.hostKeys[serverId] = entries
        this.save()
    }

    forgetHostKeys (serverId: string): void {
        delete this.store.hostKeys[serverId]
        this.save()
    }

    sshProfiles (): any[] {
        const profiles = this.config.store?.profiles
        if (!Array.isArray(profiles)) {
            return []
        }
        return profiles.filter(p => p?.type === 'ssh' && p.options?.host)
    }

    profileById (serverId: string): any | undefined {
        return this.sshProfiles().find(p => p.id === serverId)
    }

    serverOverride (serverId: string): any {
        return this.store.serverOverrides[serverId] ?? {}
    }

    setServerOverride (serverId: string, patch: { username?: string }): void {
        const current = this.serverOverride(serverId)
        const next = { ...current, ...patch, updatedAt: Date.now() }
        if (patch.username !== undefined && !patch.username.trim()) {
            delete next.username
            next.updatedAt = Date.now()
        }
        this.store.serverOverrides[serverId] = next
        this.save()
    }

    /**
     * Tabby profiles may deliberately leave `user` empty and prompt at connect
     * time. An agent cannot answer that prompt, so the bridge allows an explicit
     * per-server override and reports a clear error when neither is present.
     */
    effectiveProfile (serverId: string): any | undefined {
        const profile = this.profileById(serverId)
        if (!profile) {
            return undefined
        }
        const override = this.serverOverride(serverId)
        const username = (override.username || profile.options?.user || '').trim()
        return {
            ...profile,
            options: {
                ...profile.options,
                user: username,
                port: profile.options?.port ?? 22,
            },
            __usernameSource: override.username ? 'override' : (profile.options?.user ? 'profile' : 'none'),
        }
    }

    servers (): DiscoveredServer[] {
        return this.sshProfiles().map(p => {
            const keys = this.hostKeysFor(p.id)
            const last = keys[keys.length - 1]
            const effective = this.effectiveProfile(p.id)
            return {
                id: p.id,
                name: p.name || `${effective.options.user || '?'}@${p.options.host}`,
                host: p.options.host,
                port: p.options.port ?? 22,
                user: effective.options.user,
                auth: p.options.auth ?? (p.options.privateKeys?.length ? 'publicKey' : 'password'),
                group: p.group,
                hasHostKey: keys.length > 0,
                fingerprint: last?.fingerprint,
                usernameSource: effective.__usernameSource,
            }
        })
    }
}
