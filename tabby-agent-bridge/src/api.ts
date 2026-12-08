/**
 * Shared data model for the Agent SSH Bridge plugin.
 *
 * Everything in `BridgeStore` is non-secret: agent tokens are stored only as
 * scrypt hashes, SSH credentials are never copied out of Tabby's own stores, and
 * server connection details stay in Tabby's profile configuration.
 */

export const PLUGIN_PACKAGE = 'tabby-agent-bridge'
export const PLUGIN_NAME = 'Agent SSH Bridge'
export const PLUGIN_VERSION = '0.1.5'
export const DEFAULT_PORT = 37653
export const MCP_PATH = '/mcp'
export const HEALTH_PATH = '/health'
export const DEFAULT_AUDIT_MAX_BYTES = 5 * 1024 * 1024
export const MAX_REQUEST_BYTES = 24 * 1024 * 1024
export const SUPPORTED_PROTOCOL_VERSIONS = ['2025-06-18', '2025-03-26', '2024-11-05']
export const LATEST_PROTOCOL_VERSION = SUPPORTED_PROTOCOL_VERSIONS[0]

export type ToolName =
    | 'list_servers'
    | 'ssh_exec'
    | 'scp_upload'
    | 'scp_download'
    | 'sftp_list'
    | 'get_audit_trail'

export type Decision = 'allow' | 'deny' | 'error'

export interface ExecPolicy {
    /** `none` disables the tool; `allowlist` only permits commands matching `allow`. */
    mode: 'none' | 'allowlist' | 'any'
    allow: string[]
    deny: string[]
    maxTimeoutSec: number
    maxOutputBytes: number
}

export interface TransferPolicy {
    enabled: boolean
    /** Absolute POSIX path globs the transfer may touch. */
    remoteRoots: string[]
    /** 0 means unlimited (streamed transfers are not buffered in memory). */
    maxBytes: number
    overwrite: boolean
}

export interface ListPolicy {
    enabled: boolean
    remoteRoots: string[]
    maxEntries: number
}

export interface LocalAccessPolicy {
    /** Host-side roots the agent may read for uploads. Empty = no host file reads. */
    readRoots: string[]
    /** Host-side roots the agent may write downloads into. Empty = no host file writes. */
    writeRoots: string[]
}

export interface Grant {
    agentId: string
    serverId: string
    enabled: boolean
    exec: ExecPolicy
    upload: TransferPolicy
    download: TransferPolicy
    list: ListPolicy
    local: LocalAccessPolicy
    createdAt: number
    updatedAt: number
    note?: string
}

export interface AgentConfigTarget {
    /** Discovery target id, e.g. `claude-desktop`. */
    targetId: string
    configPath: string
    writtenAt: number
}

export interface AgentRecord {
    id: string
    name: string
    enabled: boolean
    source: 'discovered' | 'manual'
    tokenPrefix: string
    tokenSalt: string
    tokenHash: string
    createdAt: number
    lastSeenAt?: number
    lastClient?: string
    requestCount: number
    configTargets: AgentConfigTarget[]
}

export interface HostKeyEntry {
    fingerprint: string
    keyType?: string
    addedAt: number
    lastSeenAt?: number
    comment?: string
}

export interface BridgeSettings {
    port: number
    autoStart: boolean
    /** When false (default) server host names are masked in tool output. */
    exposeHostToAgent: boolean
    maxConcurrentOps: number
    rateLimitPerMin: number
    auditMaxBytes: number
    idleTimeoutSec: number
}

export interface ServerOverride {
    /** Explicit login user for a Tabby profile that has none (Tabby prompts at connect time). */
    username?: string
    updatedAt?: number
}

export interface BridgeStore {
    version: 1
    settings: BridgeSettings
    agents: AgentRecord[]
    grants: Grant[]
    hostKeys: Record<string, HostKeyEntry[]>
    serverOverrides: Record<string, ServerOverride>
}

/**
 * Reference to an encrypted command-output blob. The audit record only stores
 * metadata plus the SHA-256 of the plaintext, so the hash chain also covers the
 * output without inflating the JSONL log.
 */
export interface AuditOutputRef {
    /** File name inside <audit>/output. */
    ref: string
    /** Plaintext size in bytes (before the 1 MB cap). */
    bytes: number
    /** Total bytes stored (after truncation). */
    storedBytes: number
    sha256: string
    truncated: boolean
}

export interface AuditEntry {
    seq: number
    ts: number
    requestId: string
    agentId: string
    agentName: string
    tool: string
    serverId?: string
    decision: Decision
    reason?: string
    errorCode?: string
    params?: any
    result?: any
    durationMs?: number
    clientIp?: string
    output?: AuditOutputRef
    prevHash: string
    hash: string
}

export interface TokenMaterial {
    token: string
    prefix: string
    salt: string
    hash: string
}

export interface DiscoveredAgent {
    id: string
    name: string
    kind: 'desktop' | 'cli' | 'editor'
    running: boolean
    processNames: string[]
    configPath?: string
    configExists: boolean
    /** True when our MCP server entry is already present in that config. */
    configured: boolean
    configKind: 'json' | 'json5' | 'toml' | 'unknown'
    writable: boolean
    note?: string
}

export interface DiscoveredServer {
    id: string
    name: string
    host: string
    port: number
    /** Effective login user (profile value or bridge override); empty when neither is set. */
    user: string
    auth: string
    group?: string
    hasHostKey: boolean
    fingerprint?: string
    usernameSource: 'profile' | 'override' | 'none'
}

export interface McpToolDefinition {
    name: ToolName
    title: string
    description: string
    inputSchema: any
}

export function defaultExecPolicy (): ExecPolicy {
    return {
        mode: 'none',
        allow: [],
        deny: [
            'rm -rf /',
            'rm -rf /*',
            'mkfs*',
            'dd if=* of=/dev/*',
            'shutdown*',
            'reboot*',
            'poweroff*',
            'halt*',
            'init 0',
            'init 6',
        ],
        maxTimeoutSec: 60,
        maxOutputBytes: 256 * 1024,
    }
}

export function defaultTransferPolicy (): TransferPolicy {
    return {
        enabled: false,
        remoteRoots: [],
        maxBytes: 8 * 1024 * 1024,
        overwrite: false,
    }
}

export function defaultListPolicy (): ListPolicy {
    return {
        enabled: false,
        remoteRoots: [],
        maxEntries: 200,
    }
}

export function defaultLocalPolicy (): LocalAccessPolicy {
    return {
        readRoots: [],
        writeRoots: [],
    }
}

export function createGrant (agentId: string, serverId: string): Grant {
    return {
        agentId,
        serverId,
        enabled: true,
        exec: defaultExecPolicy(),
        upload: defaultTransferPolicy(),
        download: defaultTransferPolicy(),
        list: defaultListPolicy(),
        local: defaultLocalPolicy(),
        createdAt: Date.now(),
        updatedAt: Date.now(),
    }
}

export function defaultSettings (): BridgeSettings {
    return {
        port: DEFAULT_PORT,
        autoStart: true,
        exposeHostToAgent: false,
        maxConcurrentOps: 4,
        rateLimitPerMin: 60,
        auditMaxBytes: DEFAULT_AUDIT_MAX_BYTES,
        idleTimeoutSec: 300,
    }
}

export function defaultStore (): BridgeStore {
    return {
        version: 1,
        settings: defaultSettings(),
        agents: [],
        grants: [],
        hostKeys: {},
        serverOverrides: {},
    }
}
