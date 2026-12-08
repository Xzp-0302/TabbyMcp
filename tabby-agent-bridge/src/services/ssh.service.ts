import * as crypto from 'crypto'
import * as fs from 'fs'
import * as path from 'path'
import { pipeline } from 'stream/promises'
import { Injectable } from '@angular/core'
import { LogService, Logger } from 'tabby-core'
import { Client } from 'ssh2'
import { CredentialsService, ResolvedCredentials } from './credentials.service'
import { StoreService } from './store.service'
import { isRemotePathAllowed, normalizeRemotePath } from '../utils'

export interface PendingHostKey {
    serverId: string
    fingerprint: string
    keyType: string
    seenAt: number
    mismatch: boolean
}

export interface ExecResult {
    exitCode: number | null
    stdout: string
    stderr: string
    truncated: boolean
    timedOut: boolean
    durationMs: number
}

export interface TransferResult {
    bytes: number
    remotePath: string
    mode?: number
}

export interface ListEntry {
    name: string
    type: 'file' | 'directory' | 'symlink' | 'other'
    size: number
    modifyTime: number
    mode: number
}

export class BridgeError extends Error {
    constructor (public code: string, message: string, public detail?: any) {
        super(message)
        this.name = 'BridgeError'
    }
}

const MAX_JUMP_DEPTH = 3

/**
 * SSH/SCP execution against Tabby's existing SSH profiles.
 *
 * - Credentials resolve from Tabby's vault/keychain at call time and are zeroized
 *   after the handshake.
 * - Host keys are verified against the bridge's trust store; unknown keys fail
 *   closed and surface a fingerprint for explicit approval.
 * - Remote paths are validated against the grant's roots, including realpath, so
 *   symlinks cannot escape an allowed subtree.
 */
@Injectable({ providedIn: 'root' })
export class SshService {
    logger: Logger
    pendingHostKeys = new Map<string, PendingHostKey>()
    private activeConnections = 0

    constructor (
        private log: LogService,
        private store: StoreService,
        private credentials: CredentialsService,
    ) {
        this.logger = log.create('agentBridge.ssh')
    }

    get activeCount (): number {
        return this.activeConnections
    }

    pendingHostKeyFor (serverId: string): PendingHostKey | undefined {
        return this.pendingHostKeys.get(serverId)
    }

    clearPending (serverId: string): void {
        this.pendingHostKeys.delete(serverId)
    }

    private profileOrFail (serverId: string): any {
        const profile = this.store.effectiveProfile(serverId)
        if (!profile) {
            throw new BridgeError('SERVER_NOT_FOUND', '服务器不存在或已被从 Tabby 中删除')
        }
        if (!profile.options?.user) {
            throw new BridgeError('NO_USERNAME',
                '该服务器在 Tabby 中没有填写登录用户名（Tabby 连接时会弹窗询问），Agent 无法代答。请在“服务器”页为其设置登录用户后重试')
        }
        return profile
    }

    private assertSupported (profile: any): void {
        const o = profile.options ?? {}
        if (o.proxyCommand) {
            throw new BridgeError('UNSUPPORTED_PROFILE_FEATURE', '该配置使用了 ProxyCommand，当前桥接不执行本地命令，请改用跳板机或直连')
        }
        if (o.socksProxyHost || o.httpProxyHost) {
            throw new BridgeError('UNSUPPORTED_PROFILE_FEATURE', '该配置使用了 SOCKS/HTTP 代理，当前版本暂不支持，请改用跳板机或直连')
        }
    }

    private fingerprintOf (key: Buffer): string {
        return 'SHA256:' + crypto.createHash('sha256').update(key).digest('base64').replace(/=+$/, '')
    }

    private keyTypeOf (key: Buffer): string {
        try {
            const len = key.readUInt32BE(0)
            return key.subarray(4, 4 + len).toString('ascii')
        } catch {
            return 'unknown'
        }
    }

    private hostVerifier (serverId: string): (key: Buffer) => boolean {
        return (key: Buffer) => {
            const fingerprint = this.fingerprintOf(key)
            const known = this.store.hostKeysFor(serverId)
            const match = known.find(k => k.fingerprint === fingerprint)
            if (match) {
                match.lastSeenAt = Date.now()
                return true
            }
            this.pendingHostKeys.set(serverId, {
                serverId,
                fingerprint,
                keyType: this.keyTypeOf(key),
                seenAt: Date.now(),
                mismatch: known.length > 0,
            })
            return false
        }
    }

    private async connectOnce (profile: any, creds: ResolvedCredentials, keyIndex: number | null, sock?: any): Promise<Client> {
        const options = profile.options ?? {}
        const serverId = profile.id
        return new Promise<Client>((resolve, reject) => {
            const client = new Client()
            let settled = false
            const config: any = {
                host: options.host,
                port: options.port ?? 22,
                username: creds.username,
                readyTimeout: Math.min(60000, Math.max(5000, options.readyTimeout ?? 20000)),
                keepaliveInterval: options.keepaliveInterval ?? 5000,
                keepaliveCountMax: options.keepaliveCountMax ?? 3,
                hostVerifier: this.hostVerifier(serverId),
            }
            if (sock) {
                config.sock = sock
            }
            if (keyIndex !== null) {
                const key = creds.keys[keyIndex]
                config.privateKey = key.privateKey
                if (key.passphrase) {
                    config.passphrase = key.passphrase
                }
            } else if (creds.password) {
                config.password = creds.password
                config.tryKeyboard = true
            } else if (creds.useAgent) {
                config.agent = process.env.SSH_AUTH_SOCK ||
                    (process.platform === 'win32' ? '\\\\.\\pipe\\openssh-ssh-agent' : undefined)
                if (!config.agent) {
                    reject(new BridgeError('NO_AGENT', '未检测到 SSH Agent（SSH_AUTH_SOCK 或 OpenSSH 命名管道）'))
                    return
                }
            } else {
                config.password = undefined
            }

            const finish = (err?: Error) => {
                if (settled) {
                    return
                }
                settled = true
                clearTimeout(timer)
                if (err) {
                    if (this.pendingHostKeys.has(serverId)) {
                        const pending = this.pendingHostKeys.get(serverId)!
                        reject(new BridgeError(pending.mismatch ? 'HOST_KEY_CHANGED' : 'HOST_KEY_UNTRUSTED',
                            pending.mismatch
                                ? `主机密钥已变更，可能存在中间人攻击: ${pending.fingerprint}`
                                : `主机密钥未被信任: ${pending.fingerprint}`, pending))
                    } else if (/All configured authentication methods failed/i.test(err.message)) {
                        reject(new BridgeError('AUTH_FAILED', 'SSH 认证失败：Tabby 中保存的凭据无效或权限不足'))
                    } else {
                        reject(new BridgeError('CONNECT_FAILED', err.message))
                    }
                    try {
                        client.destroy()
                    } catch { }
                } else {
                    resolve(client)
                }
            }

            const timer = setTimeout(() => finish(new Error('Connection timed out')), config.readyTimeout + 2000)

            client.on('error', finish)
            client.on('ready', () => {
                this.activeConnections++
                client.once('close', () => {
                    this.activeConnections = Math.max(0, this.activeConnections - 1)
                })
                finish()
            })
            try {
                client.connect(config)
            } catch (e: any) {
                finish(e)
            }
        })
    }

    /**
     * Connects, retrying remaining private keys before falling back to the stored
     * password. A jump host profile is honored recursively.
     */
    private async connect (profile: any, depth = 0): Promise<{ client: Client, cleanup: () => void }> {
        if (depth > MAX_JUMP_DEPTH) {
            throw new BridgeError('JUMP_TOO_DEEP', '跳板机层级超过上限')
        }
        this.assertSupported(profile)
        const creds = await this.credentials.resolve(profile)
        if (!creds.keys.length && !creds.password && !creds.useAgent) {
            const detail = creds.warnings.length ? creds.warnings.join('；') : '该配置没有可用的认证方式'
            throw new BridgeError('NO_CREDENTIALS', `无法获取 SSH 凭据：${detail}`)
        }

        let jump: { client: Client, cleanup: () => void } | null = null
        let sock: any = undefined
        try {
            if (profile.options?.jumpHost) {
                const jumpProfile = this.store.effectiveProfile(profile.options.jumpHost)
                if (!jumpProfile) {
                    throw new BridgeError('JUMP_HOST_NOT_FOUND', '配置的跳板机不存在')
                }
                jump = await this.connect(jumpProfile, depth + 1)
                sock = await new Promise<any>((resolve, reject) => {
                    jump!.client.forwardOut('127.0.0.1', 0, profile.options.host, profile.options.port ?? 22, (err, stream) => {
                        if (err) {
                            reject(new BridgeError('JUMP_FORWARD_FAILED', `通过跳板机建立通道失败: ${err.message}`))
                        } else {
                            resolve(stream)
                        }
                    })
                })
            }

            const attempts: (number | null)[] = []
            for (let i = 0; i < creds.keys.length; i++) {
                attempts.push(i)
            }
            if (creds.password) {
                attempts.push(null)
            } else if (!attempts.length && creds.useAgent) {
                attempts.push(null)
            }

            let lastError: any = null
            for (const keyIndex of attempts) {
                try {
                    const client = await this.connectOnce(profile, creds, keyIndex, sock)
                    let closed = false
                    const cleanup = () => {
                        if (closed) {
                            return
                        }
                        closed = true
                        try {
                            client.end()
                        } catch { }
                        try {
                            sock?.end?.()
                        } catch { }
                        jump?.cleanup()
                    }
                    return { client, cleanup }
                } catch (e: any) {
                    lastError = e
                    if (e?.code === 'HOST_KEY_UNTRUSTED') {
                        throw e
                    }
                    continue
                }
            }
            throw lastError ?? new BridgeError('AUTH_FAILED', 'SSH 认证失败')
        } catch (e) {
            try {
                sock?.end?.()
            } catch { }
            jump?.cleanup()
            throw e
        } finally {
            CredentialsService.zeroize(creds)
        }
    }

    private async withConnection<T> (serverId: string, fn: (client: Client) => Promise<T>): Promise<T> {
        const profile = this.profileOrFail(serverId)
        if (this.activeConnections >= Math.max(1, this.store.store.settings.maxConcurrentOps)) {
            throw new BridgeError('SERVER_BUSY', '并发操作数已达上限，请稍后重试')
        }
        const conn = await this.connect(profile)
        try {
            return await fn(conn.client)
        } finally {
            conn.cleanup()
        }
    }

    async testConnection (serverId: string): Promise<{ ok: boolean, provider?: string }> {
        const result = await this.withConnection(serverId, async client => {
            await new Promise<void>((resolve, reject) => {
                client.exec('true', (err, channel) => {
                    if (err) {
                        reject(err)
                        return
                    }
                    channel.on('close', () => resolve())
                    channel.on('exit', () => resolve())
                })
            })
            return true
        })
        return { ok: result }
    }

    async exec (serverId: string, command: string, opts: { timeoutSec: number, maxOutputBytes: number }): Promise<ExecResult> {
        if (typeof command !== 'string' || !command.trim()) {
            throw new BridgeError('INVALID_COMMAND', '命令不能为空')
        }
        if (command.length > 32 * 1024) {
            throw new BridgeError('COMMAND_TOO_LONG', '命令长度超过 32KB')
        }
        if (command.includes('\0')) {
            throw new BridgeError('INVALID_COMMAND', '命令包含非法字符')
        }
        const start = Date.now()
        return this.withConnection(serverId, client => new Promise<ExecResult>((resolve, reject) => {
            let stdout = Buffer.alloc(0)
            let stderr = Buffer.alloc(0)
            let truncated = false
            let timedOut = false
            let exitCode: number | null = null
            let settled = false
            let channelRef: any = null

            const finish = (err?: Error) => {
                if (settled) {
                    return
                }
                settled = true
                clearTimeout(timer)
                if (err) {
                    reject(err)
                    return
                }
                resolve({
                    exitCode,
                    stdout: stdout.toString('utf8'),
                    stderr: stderr.toString('utf8'),
                    truncated,
                    timedOut,
                    durationMs: Date.now() - start,
                })
            }

            const cap = Math.max(1024, opts.maxOutputBytes)
            const timer = setTimeout(() => {
                timedOut = true
                try {
                    channelRef?.close()
                } catch { }
                finish()
            }, Math.max(1, Math.min(600, opts.timeoutSec)) * 1000)

            client.exec(command, { pty: false }, (err, channel) => {
                if (err) {
                    finish(new BridgeError('EXEC_FAILED', err.message))
                    return
                }
                channelRef = channel
                channel.on('data', (chunk: Buffer) => {
                    if (stdout.length + chunk.length > cap) {
                        truncated = true
                        stdout = Buffer.concat([stdout, chunk.subarray(0, Math.max(0, cap - stdout.length))])
                        try {
                            channel.close()
                        } catch { }
                        finish()
                        return
                    }
                    stdout = Buffer.concat([stdout, chunk])
                })
                channel.stderr.on('data', (chunk: Buffer) => {
                    if (stderr.length + chunk.length > cap) {
                        truncated = true
                        stderr = Buffer.concat([stderr, chunk.subarray(0, Math.max(0, cap - stderr.length))])
                        return
                    }
                    stderr = Buffer.concat([stderr, chunk])
                })
                channel.on('exit', (code: number | null) => {
                    exitCode = code
                })
                channel.on('close', () => finish())
                channel.on('error', (e: Error) => finish(new BridgeError('EXEC_FAILED', e.message)))
            })
        }))
    }

    private async sftpCall<T> (client: Client, fn: (sftp: any) => void): Promise<T> {
        return new Promise<T>((resolve, reject) => {
            client.sftp((err, sftp) => {
                if (err) {
                    reject(new BridgeError('SFTP_UNAVAILABLE', `无法打开 SFTP 会话: ${err.message}`))
                    return
                }
                fn(sftp)
            })
        })
    }

    private async realpath (sftp: any, remotePath: string): Promise<string> {
        return new Promise<string>((resolve, reject) => {
            sftp.realpath(remotePath, (err: Error | null, resolved?: string) => {
                if (err) {
                    reject(new BridgeError('REMOTE_PATH_NOT_FOUND', err.message))
                } else {
                    resolve(resolved ?? remotePath)
                }
            })
        })
    }

    private async stat (sftp: any, remotePath: string): Promise<any> {
        return new Promise((resolve, reject) => {
            sftp.stat(remotePath, (err: Error | null, stats?: any) => {
                if (err) {
                    reject(err)
                } else {
                    resolve(stats)
                }
            })
        })
    }

    private async prepareUploadTarget (sftp: any, remotePathInput: string, allowedRoots: string[], overwrite: boolean): Promise<{ finalPath: string, tmpPath: string }> {
        const remotePath = normalizeRemotePath(remotePathInput)
        if (!isRemotePathAllowed(remotePath, allowedRoots)) {
            throw new BridgeError('PATH_NOT_ALLOWED', `目标路径不在授权范围内: ${remotePath}`)
        }
        const parent = path.posix.dirname(remotePath)
        const realParent = await this.realpath(sftp, parent)
        const finalPath = path.posix.join(realParent, path.posix.basename(remotePath))
        if (!isRemotePathAllowed(finalPath, allowedRoots)) {
            throw new BridgeError('PATH_NOT_ALLOWED', '目标路径经符号链接解析后超出授权范围')
        }
        let exists = false
        try {
            await this.stat(sftp, finalPath)
            exists = true
        } catch {
            exists = false
        }
        if (exists && !overwrite) {
            throw new BridgeError('FILE_EXISTS', '目标文件已存在且未启用覆盖')
        }
        return {
            finalPath,
            tmpPath: `${finalPath}.tabby-agent-tmp-${crypto.randomBytes(6).toString('hex')}`,
        }
    }

    async upload (serverId: string, remotePathInput: string, data: Buffer, opts: { overwrite: boolean, allowedRoots: string[] }): Promise<TransferResult> {
        if (!data?.length) {
            throw new BridgeError('EMPTY_CONTENT', '上传内容为空')
        }
        return this.withConnection(serverId, client => new Promise<TransferResult>((resolve, reject) => {
            client.sftp(async (err, sftp) => {
                if (err || !sftp) {
                    reject(new BridgeError('SFTP_UNAVAILABLE', `无法打开 SFTP 会话: ${err?.message}`))
                    return
                }
                let tmpPath: string | null = null
                try {
                    const target = await this.prepareUploadTarget(sftp, remotePathInput, opts.allowedRoots, opts.overwrite)
                    tmpPath = target.tmpPath
                    await new Promise<void>((res, rej) => {
                        sftp.writeFile(tmpPath!, data, (e: Error | null) => e ? rej(e) : res())
                    })
                    await new Promise<void>((res, rej) => {
                        sftp.rename(tmpPath!, target.finalPath, (e: Error | null) => e ? rej(e) : res())
                    })
                    tmpPath = null
                    resolve({ bytes: data.length, remotePath: target.finalPath })
                } catch (e: any) {
                    if (tmpPath) {
                        try {
                            sftp.unlink(tmpPath, () => { })
                        } catch { }
                    }
                    reject(e instanceof BridgeError ? e : new BridgeError('UPLOAD_FAILED', e?.message ?? String(e)))
                }
            })
        }))
    }

    /**
     * Stream a host file to the server (no full buffering), so multi-GB files work
     * when the grant has no size limit.
     */
    async uploadFile (serverId: string, remotePathInput: string, localPath: string, opts: { overwrite: boolean, allowedRoots: string[], maxBytes: number }): Promise<TransferResult> {
        const stat = fs.statSync(localPath)
        if (!stat.isFile()) {
            throw new BridgeError('NOT_A_FILE', '本地源路径不是文件')
        }
        if (opts.maxBytes > 0 && stat.size > opts.maxBytes) {
            throw new BridgeError('FILE_TOO_LARGE', `文件大小 ${stat.size} 超过上限 ${opts.maxBytes}`)
        }
        return this.withConnection(serverId, client => new Promise<TransferResult>((resolve, reject) => {
            client.sftp(async (err, sftp) => {
                if (err || !sftp) {
                    reject(new BridgeError('SFTP_UNAVAILABLE', `无法打开 SFTP 会话: ${err?.message}`))
                    return
                }
                let tmpPath: string | null = null
                try {
                    const target = await this.prepareUploadTarget(sftp, remotePathInput, opts.allowedRoots, opts.overwrite)
                    tmpPath = target.tmpPath
                    await pipeline(fs.createReadStream(localPath), sftp.createWriteStream(tmpPath))
                    await new Promise<void>((res, rej) => {
                        sftp.rename(tmpPath!, target.finalPath, (e: Error | null) => e ? rej(e) : res())
                    })
                    tmpPath = null
                    resolve({ bytes: stat.size, remotePath: target.finalPath })
                } catch (e: any) {
                    if (tmpPath) {
                        try {
                            sftp.unlink(tmpPath, () => { })
                        } catch { }
                    }
                    reject(e instanceof BridgeError ? e : new BridgeError('UPLOAD_FAILED', e?.message ?? String(e)))
                }
            })
        }))
    }

    async download (serverId: string, remotePathInput: string, opts: { maxBytes: number, allowedRoots: string[] }): Promise<{ data: Buffer, remotePath: string, size: number, mode: number }> {
        const remotePath = normalizeRemotePath(remotePathInput)
        if (!isRemotePathAllowed(remotePath, opts.allowedRoots)) {
            throw new BridgeError('PATH_NOT_ALLOWED', `源路径不在授权范围内: ${remotePath}`)
        }
        return this.withConnection(serverId, client => new Promise((resolve, reject) => {
            client.sftp(async (err, sftp) => {
                if (err || !sftp) {
                    reject(new BridgeError('SFTP_UNAVAILABLE', `无法打开 SFTP 会话: ${err?.message}`))
                    return
                }
                try {
                    const resolved = await this.realpath(sftp, remotePath)
                    if (!isRemotePathAllowed(resolved, opts.allowedRoots)) {
                        throw new BridgeError('PATH_NOT_ALLOWED', '源路径经符号链接解析后超出授权范围')
                    }
                    const stats = await this.stat(sftp, resolved)
                    if (stats.isDirectory()) {
                        throw new BridgeError('IS_DIRECTORY', '目标是一个目录，请使用 sftp_list')
                    }
                    if (opts.maxBytes > 0 && stats.size > opts.maxBytes) {
                        throw new BridgeError('FILE_TOO_LARGE', `文件大小 ${stats.size} 超过上限 ${opts.maxBytes}`)
                    }
                    const data = await new Promise<Buffer>((res, rej) => {
                        sftp.readFile(resolved, (e: Error | null, buf?: Buffer) => e ? rej(e) : res(buf ?? Buffer.alloc(0)))
                    })
                    if (opts.maxBytes > 0 && data.length > opts.maxBytes) {
                        throw new BridgeError('FILE_TOO_LARGE', '读取内容超过上限')
                    }
                    resolve({ data, remotePath: resolved, size: data.length, mode: stats.mode ?? 0o644 })
                } catch (e: any) {
                    reject(e instanceof BridgeError ? e : new BridgeError('DOWNLOAD_FAILED', e?.message ?? String(e)))
                }
            })
        }))
    }

    /** Stream a remote file to a host path (atomic: write .part then rename). */
    async downloadToFile (serverId: string, remotePathInput: string, localPath: string, opts: { maxBytes: number, allowedRoots: string[] }): Promise<{ remotePath: string, bytes: number }> {
        const remotePath = normalizeRemotePath(remotePathInput)
        if (!isRemotePathAllowed(remotePath, opts.allowedRoots)) {
            throw new BridgeError('PATH_NOT_ALLOWED', `源路径不在授权范围内: ${remotePath}`)
        }
        return this.withConnection(serverId, client => new Promise((resolve, reject) => {
            client.sftp(async (err, sftp) => {
                if (err || !sftp) {
                    reject(new BridgeError('SFTP_UNAVAILABLE', `无法打开 SFTP 会话: ${err?.message}`))
                    return
                }
                const tmpLocal = `${localPath}.part-${crypto.randomBytes(6).toString('hex')}`
                try {
                    const resolved = await this.realpath(sftp, remotePath)
                    if (!isRemotePathAllowed(resolved, opts.allowedRoots)) {
                        throw new BridgeError('PATH_NOT_ALLOWED', '源路径经符号链接解析后超出授权范围')
                    }
                    const stats = await this.stat(sftp, resolved)
                    if (stats.isDirectory()) {
                        throw new BridgeError('IS_DIRECTORY', '目标是一个目录，请使用 sftp_list')
                    }
                    if (opts.maxBytes > 0 && stats.size > opts.maxBytes) {
                        throw new BridgeError('FILE_TOO_LARGE', `文件大小 ${stats.size} 超过上限 ${opts.maxBytes}`)
                    }
                    await pipeline(sftp.createReadStream(resolved), fs.createWriteStream(tmpLocal, { mode: 0o600 }))
                    try {
                        fs.renameSync(tmpLocal, localPath)
                    } catch {
                        try {
                            fs.unlinkSync(localPath)
                        } catch { }
                        fs.renameSync(tmpLocal, localPath)
                    }
                    try {
                        fs.chmodSync(localPath, 0o600)
                    } catch { }
                    resolve({ remotePath: resolved, bytes: stats.size })
                } catch (e: any) {
                    try {
                        fs.unlinkSync(tmpLocal)
                    } catch { }
                    reject(e instanceof BridgeError ? e : new BridgeError('DOWNLOAD_FAILED', e?.message ?? String(e)))
                }
            })
        }))
    }

    async list (serverId: string, remotePathInput: string, opts: { allowedRoots: string[], maxEntries: number }): Promise<{ path: string, entries: ListEntry[], truncated: boolean }> {
        const remotePath = normalizeRemotePath(remotePathInput)
        if (!isRemotePathAllowed(remotePath, opts.allowedRoots)) {
            throw new BridgeError('PATH_NOT_ALLOWED', `目录不在授权范围内: ${remotePath}`)
        }
        return this.withConnection(serverId, client => new Promise((resolve, reject) => {
            client.sftp(async (err, sftp) => {
                if (err || !sftp) {
                    reject(new BridgeError('SFTP_UNAVAILABLE', `无法打开 SFTP 会话: ${err?.message}`))
                    return
                }
                try {
                    const resolved = await this.realpath(sftp, remotePath)
                    if (!isRemotePathAllowed(resolved, opts.allowedRoots)) {
                        throw new BridgeError('PATH_NOT_ALLOWED', '目录经符号链接解析后超出授权范围')
                    }
                    const raw = await new Promise<any[]>((res, rej) => {
                        sftp.readdir(resolved, (e: Error | null, entries?: any[]) => e ? rej(e) : res(entries ?? []))
                    })
                    const limit = Math.max(1, Math.min(1000, opts.maxEntries))
                    const entries: ListEntry[] = raw.slice(0, limit).map(e => ({
                        name: e.filename,
                        type: e.attrs?.isDirectory?.() ? 'directory'
                            : e.attrs?.isSymbolicLink?.() ? 'symlink'
                                : e.attrs?.isFile?.() ? 'file' : 'other',
                        size: e.attrs?.size ?? 0,
                        modifyTime: (e.attrs?.mtime ?? 0) * 1000,
                        mode: e.attrs?.mode ?? 0,
                    }))
                    resolve({ path: resolved, entries, truncated: raw.length > limit })
                } catch (e: any) {
                    reject(e instanceof BridgeError ? e : new BridgeError('LIST_FAILED', e?.message ?? String(e)))
                }
            })
        }))
    }
}
