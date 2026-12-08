import * as crypto from 'crypto'
import * as fs from 'fs'
import * as path from 'path'
import { Injectable } from '@angular/core'
import { LogService, Logger } from 'tabby-core'
import { AuditEntry, AuditOutputRef, Decision } from '../api'
import { BridgeError } from '../errors'
import { ensureDirSecure, readJson, redactParams, sha256Hex, stableStringify, writeJsonAtomic } from '../utils'

interface AuditState {
    segment: number
    seq: number
    lastHash: string
    segmentBytes: number
    totalEntries: number
}

const GENESIS_HASH = '0'.repeat(64)

/**
 * Append-only, tamper-evident audit log.
 *
 * Each record contains the hash of the previous record; any edit, deletion or
 * reordering breaks verification. Segments rotate by size while keeping the chain
 * continuous across files.
 */
@Injectable({ providedIn: 'root' })
export class AuditService {
    logger: Logger
    dir = ''
    state: AuditState = { segment: 1, seq: 0, lastHash: GENESIS_HASH, segmentBytes: 0, totalEntries: 0 }
    maxBytes = 5 * 1024 * 1024
    private initialized = false
    private writeError: string | null = null
    /** AES-256-GCM key for command-output blobs, stored 0600 next to the log. */
    private outputKey: Buffer | null = null
    /** Plaintext kept per record; larger output is truncated and flagged. */
    static readonly OUTPUT_CAP = 1024 * 1024

    constructor (log: LogService) {
        this.logger = log.create('agentBridge.audit')
    }

    init (dataDir: string, maxBytes: number): void {
        if (this.initialized) {
            this.maxBytes = maxBytes
            return
        }
        this.initialized = true
        this.dir = path.join(dataDir, 'audit')
        this.maxBytes = maxBytes
        ensureDirSecure(this.dir)
        const loaded = readJson<AuditState | null>(this.statePath, null)
        if (loaded.data) {
            this.state = loaded.data
        } else {
            const files = this.segmentFiles()
            if (files.length) {
                const rebuilt = this.rebuildState(files)
                this.state = rebuilt
                this.writeState()
            } else {
                this.writeState()
            }
        }
    }

    get statePath (): string {
        return path.join(this.dir, 'state.json')
    }

    segmentPath (segment: number): string {
        return path.join(this.dir, `audit-${String(segment).padStart(6, '0')}.jsonl`)
    }

    segmentFiles (): string[] {
        try {
            return fs.readdirSync(this.dir)
                .filter(f => /^audit-\d{6}\.jsonl$/.test(f))
                .sort()
                .map(f => path.join(this.dir, f))
        } catch {
            return []
        }
    }

    private rebuildState (files: string[]): AuditState {
        let seq = 0
        let lastHash = GENESIS_HASH
        let total = 0
        for (const file of files) {
            const lines = fs.readFileSync(file, 'utf8').split('\n').filter(Boolean)
            for (const line of lines) {
                try {
                    const entry = JSON.parse(line) as AuditEntry
                    seq = Math.max(seq, entry.seq)
                    lastHash = entry.hash
                    total++
                } catch { }
            }
        }
        const lastFile = files[files.length - 1]
        const segment = Number(path.basename(lastFile).match(/(\d{6})/)?.[1] ?? 1)
        return {
            segment,
            seq,
            lastHash,
            segmentBytes: fs.statSync(lastFile).size,
            totalEntries: total,
        }
    }

    private writeState (): void {
        try {
            writeJsonAtomic(this.statePath, this.state)
        } catch (e: any) {
            this.logger.error('Unable to persist audit state:', e?.message ?? e)
        }
    }

    private rotate (): void {
        this.state.segment += 1
        this.state.segmentBytes = 0
    }

    /**
     * Append a record. `entry` must not contain seq/prevHash/hash.
     */
    append (entry: Omit<AuditEntry, 'seq' | 'prevHash' | 'hash'>): AuditEntry {
        if (!this.initialized) {
            return null
        }
        const seq = this.state.seq + 1
        const draft: any = {
            ...entry,
            seq,
            prevHash: this.state.lastHash,
            hash: undefined,
        }
        if (entry.params !== undefined) {
            draft.params = redactParams(entry.params)
        }
        // Drop undefined members before hashing: JSON.parse on read removes them,
        // which would otherwise change the hash of persisted records.
        const record: AuditEntry = JSON.parse(JSON.stringify(draft))
        const { hash: _ignored, ...hashable } = record
        record.hash = sha256Hex(stableStringify(hashable))

        if (this.state.segmentBytes >= this.maxBytes) {
            this.rotate()
        }
        const file = this.segmentPath(this.state.segment)
        const line = JSON.stringify(record) + '\n'
        try {
            ensureDirSecure(this.dir)
            const fd = fs.openSync(file, 'a', 0o600)
            try {
                fs.writeSync(fd, line)
                fs.fsyncSync(fd)
            } finally {
                fs.closeSync(fd)
            }
            try {
                fs.chmodSync(file, 0o600)
            } catch { }
            this.state.seq = seq
            this.state.lastHash = record.hash
            this.state.segmentBytes += Buffer.byteLength(line)
            this.state.totalEntries += 1
            this.writeState()
            if (this.writeError) {
                this.writeError = null
            }
        } catch (e: any) {
            this.writeError = e?.message ?? String(e)
            this.logger.error('Unable to append audit record:', this.writeError)
        }
        return record
    }

    logTool (data: {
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
    }): AuditEntry {
        return this.append({ ts: Date.now(), ...data })
    }

    logAdmin (action: string, details?: any, actor = 'local-ui'): AuditEntry {
        return this.append({
            ts: Date.now(),
            requestId: 'admin',
            agentId: 'system',
            agentName: actor,
            tool: `admin:${action}`,
            decision: 'allow',
            params: details,
        })
    }

    get outputDir (): string {
        return path.join(this.dir, 'output')
    }

    private ensureOutputKey (): Buffer {
        if (this.outputKey) {
            return this.outputKey
        }
        const keyPath = path.join(this.dir, 'output.key')
        try {
            const existing = fs.readFileSync(keyPath)
            if (existing.length === 32) {
                this.outputKey = existing
                return existing
            }
        } catch { }
        const key = crypto.randomBytes(32)
        ensureDirSecure(this.dir)
        const tmp = `${keyPath}.tmp-${process.pid}-${crypto.randomBytes(3).toString('hex')}`
        fs.writeFileSync(tmp, key, { mode: 0o600 })
        try {
            fs.chmodSync(tmp, 0o600)
        } catch { }
        fs.renameSync(tmp, keyPath)
        this.outputKey = key
        return key
    }

    /**
     * Encrypt a command's output at rest. Only metadata (size, sha256, truncation)
     * goes into the hash-chained record, keeping the JSONL compact while still
     * binding the blob to the chain.
     */
    captureOutput (text: string, capBytes = AuditService.OUTPUT_CAP): AuditOutputRef | undefined {
        if (!this.initialized || typeof text !== 'string') {
            return undefined
        }
        try {
            const raw = Buffer.from(text, 'utf8')
            const truncated = raw.length > capBytes
            const stored = truncated ? raw.subarray(0, capBytes) : raw
            const sha256 = crypto.createHash('sha256').update(stored).digest('hex')
            const iv = crypto.randomBytes(12)
            const cipher = crypto.createCipheriv('aes-256-gcm', this.ensureOutputKey(), iv)
            const encrypted = Buffer.concat([cipher.update(stored), cipher.final()])
            const tag = cipher.getAuthTag()
            const ref = `out-${Date.now().toString(36)}-${crypto.randomBytes(6).toString('hex')}.enc`
            ensureDirSecure(this.outputDir)
            const file = path.join(this.outputDir, ref)
            const tmp = `${file}.tmp`
            fs.writeFileSync(tmp, Buffer.concat([Buffer.from('ABO1'), iv, tag, encrypted]), { mode: 0o600 })
            try {
                fs.chmodSync(tmp, 0o600)
            } catch { }
            fs.renameSync(tmp, file)
            return { ref, bytes: raw.length, storedBytes: stored.length, sha256, truncated }
        } catch (e: any) {
            this.logger.warn('Unable to store audit output:', e?.message ?? e)
            return undefined
        }
    }

    /** Decrypt and integrity-check a stored output blob. */
    readOutput (output: AuditOutputRef): { text: string, bytes: number, storedBytes: number, truncated: boolean, sha256: string } {
        const file = path.join(this.outputDir, path.basename(output.ref))
        let payload: Buffer
        try {
            payload = fs.readFileSync(file)
        } catch {
            throw new BridgeError('OUTPUT_MISSING', '指令输出文件不存在或已被归档删除')
        }
        if (payload.length < 32 || payload.subarray(0, 4).toString() !== 'ABO1') {
            throw new BridgeError('OUTPUT_TAMPERED', '输出文件格式不正确，可能已被替换')
        }
        const iv = payload.subarray(4, 16)
        const tag = payload.subarray(16, 32)
        const encrypted = payload.subarray(32)
        let plain: Buffer
        try {
            const decipher = crypto.createDecipheriv('aes-256-gcm', this.ensureOutputKey(), iv)
            decipher.setAuthTag(tag)
            plain = Buffer.concat([decipher.update(encrypted), decipher.final()])
        } catch {
            throw new BridgeError('OUTPUT_TAMPERED', '输出解密失败：密钥不匹配或内容被篡改')
        }
        const sha256 = crypto.createHash('sha256').update(plain).digest('hex')
        if (sha256 !== output.sha256 || plain.length !== output.storedBytes) {
            throw new BridgeError('OUTPUT_TAMPERED', '输出内容与审计记录中的哈希不一致')
        }
        return {
            text: plain.toString('utf8'),
            bytes: output.bytes,
            storedBytes: plain.length,
            truncated: output.truncated,
            sha256,
        }
    }

    /** Locate a record by sequence number without loading the whole log. */
    findEntry (seq: number): AuditEntry | null {
        for (const file of this.segmentFiles().reverse()) {
            let lines: string[]
            try {
                lines = fs.readFileSync(file, 'utf8').split('\n').filter(Boolean)
            } catch {
                continue
            }
            for (let i = lines.length - 1; i >= 0; i--) {
                try {
                    const entry = JSON.parse(lines[i]) as AuditEntry
                    if (entry.seq === seq) {
                        return entry
                    }
                    if (entry.seq < seq) {
                        return null
                    }
                } catch { }
            }
        }
        return null
    }

    readRecent (limit = 200, filter?: { agentId?: string, serverId?: string, tool?: string, decision?: string }): AuditEntry[] {
        const files = this.segmentFiles().reverse()
        const out: AuditEntry[] = []
        for (const file of files) {
            let lines: string[]
            try {
                lines = fs.readFileSync(file, 'utf8').split('\n').filter(Boolean)
            } catch {
                continue
            }
            for (let i = lines.length - 1; i >= 0 && out.length < limit; i--) {
                try {
                    const entry = JSON.parse(lines[i]) as AuditEntry
                    if (filter?.agentId && entry.agentId !== filter.agentId) {
                        continue
                    }
                    if (filter?.serverId && entry.serverId !== filter.serverId) {
                        continue
                    }
                    if (filter?.tool && !entry.tool.includes(filter.tool)) {
                        continue
                    }
                    if (filter?.decision && entry.decision !== filter.decision) {
                        continue
                    }
                    out.push(entry)
                } catch {
                    // A malformed line is surfaced by verify(), not hidden here.
                }
            }
            if (out.length >= limit) {
                break
            }
        }
        return out
    }

    verify (): { ok: boolean, entries: number, segments: number, brokenAt?: number, reason?: string } {
        const files = this.segmentFiles()
        let prevHash = GENESIS_HASH
        let entries = 0
        let lastSeq = 0
        for (const file of files) {
            let content: string
            try {
                content = fs.readFileSync(file, 'utf8')
            } catch (e: any) {
                return { ok: false, entries, segments: files.length, reason: `unreadable: ${e?.message}` }
            }
            const lines = content.split('\n')
            for (const line of lines) {
                if (!line.trim()) {
                    continue
                }
                let entry: AuditEntry
                try {
                    entry = JSON.parse(line)
                } catch {
                    return { ok: false, entries, segments: files.length, brokenAt: entries + 1, reason: 'malformed JSON record' }
                }
                entries++
                if (entry.seq !== lastSeq + 1) {
                    return { ok: false, entries, segments: files.length, brokenAt: entry.seq, reason: 'sequence gap' }
                }
                if (entry.prevHash !== prevHash) {
                    return { ok: false, entries, segments: files.length, brokenAt: entry.seq, reason: 'previous hash mismatch' }
                }
                const expected = (() => {
                    const { hash: _ignored, ...hashable } = entry
                    return sha256Hex(stableStringify(hashable))
                })()
                if (expected !== entry.hash) {
                    return { ok: false, entries, segments: files.length, brokenAt: entry.seq, reason: 'record hash mismatch' }
                }
                prevHash = entry.hash
                lastSeq = entry.seq
            }
        }
        if (lastSeq !== this.state.seq) {
            return { ok: false, entries, segments: files.length, reason: `state/seq mismatch (log ${lastSeq}, state ${this.state.seq})` }
        }
        if (prevHash !== this.state.lastHash) {
            return { ok: false, entries, segments: files.length, reason: 'head hash does not match state' }
        }
        return { ok: true, entries, segments: files.length }
    }

    exportTo (dir: string): string {
        ensureDirSecure(dir)
        const stamp = new Date().toISOString().replace(/[:.]/g, '-')
        const bundle = path.join(dir, `tabby-agent-bridge-audit-${stamp}`)
        ensureDirSecure(bundle)
        for (const file of this.segmentFiles()) {
            fs.copyFileSync(file, path.join(bundle, path.basename(file)))
        }
        // Output blobs stay encrypted; the key is deliberately not exported.
        if (fs.existsSync(this.outputDir)) {
            const outCopy = path.join(bundle, 'output')
            ensureDirSecure(outCopy)
            for (const name of fs.readdirSync(this.outputDir)) {
                if (name.endsWith('.enc')) {
                    fs.copyFileSync(path.join(this.outputDir, name), path.join(outCopy, name))
                }
            }
        }
        const report = {
            exportedAt: new Date().toISOString(),
            verification: this.verify(),
            head: this.state,
            note: 'Each line is a JSON audit record. Verify the hash chain from the first record with prevHash = 64 zeros. output/*.enc are AES-256-GCM blobs; the key is not included in this export.',
        }
        writeJsonAtomic(path.join(bundle, 'verification.json'), report)
        return bundle
    }

    /** Archive the current log and start a fresh chain. */
    archiveAndReset (): string {
        const stamp = new Date().toISOString().replace(/[:.]/g, '-')
        const archive = path.join(this.dir, `archive-${stamp}`)
        ensureDirSecure(archive)
        for (const file of this.segmentFiles()) {
            fs.renameSync(file, path.join(archive, path.basename(file)))
        }
        try {
            if (fs.existsSync(this.outputDir)) {
                fs.renameSync(this.outputDir, path.join(archive, 'output'))
            }
        } catch { }
        try {
            fs.renameSync(this.statePath, path.join(archive, 'state.json'))
        } catch { }
        this.state = { segment: 1, seq: 0, lastHash: GENESIS_HASH, segmentBytes: 0, totalEntries: 0 }
        this.writeState()
        this.append({
            ts: Date.now(),
            requestId: 'admin',
            agentId: 'system',
            agentName: 'local-ui',
            tool: 'admin:audit.reset',
            decision: 'allow',
            params: { archive: path.basename(archive), note: 'new hash chain started' },
        })
        return archive
    }

    status (): {
        dir: string
        entries: number
        segments: number
        bytes: number
        outputs: number
        outputBytes: number
        writeError: string | null
    } {
        let outputs = 0
        let outputBytes = 0
        try {
            for (const name of fs.readdirSync(this.outputDir)) {
                if (!name.endsWith('.enc')) {
                    continue
                }
                outputs++
                try {
                    outputBytes += fs.statSync(path.join(this.outputDir, name)).size
                } catch { }
            }
        } catch { }
        return {
            dir: this.dir,
            entries: this.state.totalEntries,
            segments: this.segmentFiles().length,
            bytes: this.segmentFiles().reduce((sum, f) => {
                try {
                    return sum + fs.statSync(f).size
                } catch {
                    return sum
                }
            }, 0),
            outputs,
            outputBytes,
            writeError: this.writeError,
        }
    }
}
