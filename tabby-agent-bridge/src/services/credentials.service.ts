import * as crypto from 'crypto'
import * as fs from 'fs'
import { Injectable } from '@angular/core'
import { FileProvidersService, LogService, Logger, VaultService } from 'tabby-core'

export interface KeyMaterial {
    uri: string
    privateKey: Buffer
    passphrase?: string
}

export interface ResolvedCredentials {
    username: string
    password?: string
    keys: KeyMaterial[]
    useAgent: boolean
    authMode: string
    warnings: string[]
}

const VAULT_SECRET_TYPE_PASSWORD = 'ssh:password'
const VAULT_SECRET_TYPE_PASSPHRASE = 'ssh:key-passphrase'

/**
 * Resolves SSH credentials from Tabby's existing stores (vault or OS keychain)
 * at operation time. Values are never written to the bridge store, never logged,
 * and are zeroized after the SSH handshake.
 */
@Injectable({ providedIn: 'root' })
export class CredentialsService {
    logger: Logger
    private keytar: any = null
    private keytarChecked = false

    constructor (
        private log: LogService,
        private vault: VaultService,
        private fileProviders: FileProvidersService,
    ) {
        this.logger = log.create('agentBridge.credentials')
    }

    private loadKeytar (): any {
        if (this.keytarChecked) {
            return this.keytar
        }
        this.keytarChecked = true
        try {
            // eslint-disable-next-line @typescript-eslint/no-var-requires
            this.keytar = require('keytar')
        } catch (e: any) {
            this.logger.warn('keytar unavailable; password-based profiles will not resolve without a vault')
        }
        return this.keytar
    }

    private vaultKeyFor (profile: any): any {
        return {
            user: profile.options.user,
            host: profile.options.host,
            port: profile.options.port ?? 22,
        }
    }

    async loadPassword (profile: any): Promise<string | null> {
        const username = profile.options.user
        if (this.vault.isEnabled()) {
            const secret = await this.vault.getSecret(VAULT_SECRET_TYPE_PASSWORD, this.vaultKeyFor(profile))
            return secret?.value ?? null
        }
        const kt = this.loadKeytar()
        if (!kt) {
            return null
        }
        const account = username ?? ''
        const service = profile.options.port
            ? `ssh@${profile.options.host}:${profile.options.port}`
            : `ssh@${profile.options.host}`
        try {
            return await kt.getPassword(service, account)
        } catch {
            return null
        }
    }

    async loadPassphrase (keyId: string): Promise<string | null> {
        if (this.vault.isEnabled()) {
            const secret = await this.vault.getSecret(VAULT_SECRET_TYPE_PASSPHRASE, { hash: keyId })
            return secret?.value ?? null
        }
        const kt = this.loadKeytar()
        if (!kt) {
            return null
        }
        try {
            return await kt.getPassword(`ssh-private-key:${keyId}`, 'user')
        } catch {
            return null
        }
    }

    /**
     * Load and validate private keys for a profile. Keys that cannot be read are
     * skipped with a warning that contains no key material.
     */
    async resolve (profile: any): Promise<ResolvedCredentials> {
        const warnings: string[] = []
        const keys: KeyMaterial[] = []
        const options = profile.options ?? {}
        const authMode = options.auth ?? (options.privateKeys?.length ? 'publicKey' : 'password')

        for (const uri of options.privateKeys ?? []) {
            try {
                if (uri.startsWith('file://')) {
                    const filePath = uri.replace(/^file:\/\//, '')
                    if (!fs.existsSync(filePath)) {
                        warnings.push(`私钥文件不存在: ${filePath}`)
                        continue
                    }
                }
                const privateKey = await this.fileProviders.retrieveFile(uri)
                if (!privateKey || !privateKey.length) {
                    warnings.push('私钥内容为空')
                    continue
                }
                const keyId = crypto.createHash('sha512').update(privateKey).digest('hex')
                const passphrase = await this.loadPassphrase(keyId)
                // Validate the key/passphrase pair up front so we can report a precise
                // error instead of failing the whole SSH handshake.
                const parsed = require('ssh2').utils.parseKey(privateKey, passphrase ?? undefined)
                if (parsed instanceof Error) {
                    warnings.push(passphrase
                        ? '私钥口令不正确，已跳过该私钥'
                        : '私钥已加密且未找到口令，已跳过该私钥')
                    continue
                }
                if (!passphrase && /ENCRYPTED/.test(privateKey.toString('utf8').slice(0, 200))) {
                    warnings.push('私钥已加密但未找到口令')
                }
                keys.push({ uri, privateKey, passphrase: passphrase ?? undefined })
            } catch (e: any) {
                warnings.push(`私钥读取失败 (${uri}): ${e?.message ?? 'unknown error'}`)
            }
        }

        let password: string | undefined
        if (authMode === 'password' || authMode === 'keyboardInteractive') {
            const loaded = await this.loadPassword(profile)
            if (loaded != null) {
                password = loaded
            } else if (authMode === 'password') {
                warnings.push('未在 Tabby 保险库/系统钥匙串中找到该服务器的密码')
            }
        }

        return {
            username: options.user ?? '',
            password,
            keys,
            useAgent: authMode === 'agent',
            authMode,
            warnings,
        }
    }

    static zeroize (creds: ResolvedCredentials): void {
        if (creds.password) {
            // Strings are immutable in V8; drop the reference so it can be collected.
            creds.password = undefined
        }
        for (const key of creds.keys) {
            try {
                key.privateKey.fill(0)
            } catch { }
            key.passphrase = undefined
        }
        creds.keys = []
    }
}
