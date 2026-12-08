import * as crypto from 'crypto'
import * as fs from 'fs'
import * as path from 'path'

const TOKEN_PREFIX = 'tabby_ab_'
const TOKEN_SECRET_BYTES = 32
const SCRYPT_KEYLEN = 32
const REDACT_KEYS = /(pass(word|wd|phrase)?|secret|token|authorization|api[-_]?key|private[-_]?key|credential|cookie|session[-_]?id)/i

export function uid (prefix: string): string {
    return `${prefix}_${crypto.randomBytes(9).toString('base64url')}`
}

export function sha256Hex (data: string | Buffer): string {
    return crypto.createHash('sha256').update(data).digest('hex')
}

export function shortHash (data: string | Buffer, len = 12): string {
    return sha256Hex(data).slice(0, len)
}

/** Deterministic JSON used for audit-chain hashing. */
export function stableStringify (value: any): string {
    if (value === null || typeof value !== 'object') {
        return JSON.stringify(value)
    }
    if (Array.isArray(value)) {
        return '[' + value.map(stableStringify).join(',') + ']'
    }
    const keys = Object.keys(value).sort()
    return '{' + keys.map(k => JSON.stringify(k) + ':' + stableStringify(value[k])).join(',') + '}'
}

export function truncate (text: string, max = 4000): string {
    if (typeof text !== 'string') {
        return text
    }
    if (text.length <= max) {
        return text
    }
    return text.slice(0, Math.floor(max / 2)) + `…[${text.length - max} chars truncated]`
}

/** Remove secrets that agents may have embedded in commands. */
export function redactText (text: string): string {
    if (typeof text !== 'string') {
        return text
    }
    let out = text
        .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, '[redacted private key]')
        .replace(/((?:password|passwd|passphrase|token|secret|api[_-]?key|access[_-]?key)\s*[=:]\s*)("[^"]*"|'[^']*'|\S+)/gi, '$1[redacted]')
        .replace(/(Authorization:\s*(?:Bearer|Basic)\s+)\S+/gi, '$1[redacted]')
        .replace(/(https?:\/\/[^\s:/@]+):[^\s@/]+@/gi, '$1:[redacted]@')
    out = truncate(out)
    return out
}

/**
 * Audit-safe representation of tool arguments. Binary payloads are replaced by
 * their digest so audit records never contain credentials or customer data.
 */
export function redactParams (params: any): any {
    const walk = (value: any, key: string): any => {
        if (value === null || value === undefined) {
            return value
        }
        if (typeof value === 'string') {
            if (/base64|content|payload/i.test(key)) {
                return `[binary ${Buffer.byteLength(value, 'utf8')} bytes sha256:${shortHash(value, 16)}]`
            }
            return redactText(value)
        }
        if (typeof value === 'number' || typeof value === 'boolean') {
            return value
        }
        if (Array.isArray(value)) {
            return value.slice(0, 50).map(v => walk(v, key))
        }
        if (typeof value === 'object') {
            const out: any = {}
            for (const k of Object.keys(value).slice(0, 50)) {
                if (REDACT_KEYS.test(k)) {
                    out[k] = '[redacted]'
                } else {
                    out[k] = walk(value[k], k)
                }
            }
            return out
        }
        return '[unsupported]'
    }
    return walk(params, '')
}

export function escapeRegExp (text: string): string {
    return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

/**
 * Shell-style glob (`*`, `?`) used for command allow/deny rules. Matching is
 * anchored because the whole command line is compared.
 */
export function globToRegExp (pattern: string, caseInsensitive = false): RegExp {
    let out = ''
    for (const ch of pattern) {
        if (ch === '*') {
            out += '.*'
        } else if (ch === '?') {
            out += '.'
        } else {
            out += escapeRegExp(ch)
        }
    }
    return new RegExp('^' + out + '$', caseInsensitive ? 'is' : 's')
}

export function matchesCommandPattern (pattern: string, command: string, caseInsensitive = false): boolean {
    const p = pattern.trim()
    if (!p) {
        return false
    }
    if (!/[*?]/.test(p)) {
        return caseInsensitive ? p.toLowerCase() === command.trim().toLowerCase() : p === command.trim()
    }
    return globToRegExp(p, caseInsensitive).test(command.trim())
}

/** Collapse whitespace for deny-list checks so `rm   -rf /` cannot slip through. */
export function normalizeCommandForDeny (command: string): string {
    return command.replace(/\s+/g, ' ').trim()
}

/**
 * Split a command line on unquoted `;`, `&&`, `||` and `|` so allowlist rules are
 * checked against every simple command, not just the first one. This is a
 * defense-in-depth heuristic, not a shell parser.
 */
export function splitShellSegments (command: string): string[] {
    const segments: string[] = []
    let current = ''
    let quote: string | null = null
    let escaped = false
    for (let i = 0; i < command.length; i++) {
        const ch = command[i]
        if (escaped) {
            current += ch
            escaped = false
            continue
        }
        if (ch === '\\' && quote !== "'") {
            current += ch
            escaped = true
            continue
        }
        if (quote) {
            current += ch
            if (ch === quote) {
                quote = null
            }
            continue
        }
        if (ch === '"' || ch === "'") {
            quote = ch
            current += ch
            continue
        }
        if (ch === ';' || ch === '|' || ch === '&') {
            segments.push(current.trim())
            current = ''
            // consume the second character of && / ||
            if ((ch === '&' || ch === '|') && command[i + 1] === ch) {
                i++
            }
            continue
        }
        current += ch
    }
    segments.push(current.trim())
    return segments.filter(Boolean)
}

/**
 * Extra restrictions for allowlist mode: shell constructs that can smuggle a
 * second command or write files must be rejected even if a glob would match.
 */
export function findAllowlistViolation (command: string): string | null {
    if (/[\n\r\0]/.test(command)) {
        return '命令包含换行或控制字符'
    }
    let quote: string | null = null
    let escaped = false
    for (let i = 0; i < command.length; i++) {
        const ch = command[i]
        if (escaped) {
            escaped = false
            continue
        }
        if (ch === '\\' && quote !== "'") {
            escaped = true
            continue
        }
        if (quote === "'") {
            if (ch === "'") {
                quote = null
            }
            continue
        }
        if (quote === '"') {
            if (ch === '"') {
                quote = null
                continue
            }
            if (ch === '`' || (ch === '$' && (command[i + 1] === '(' || command[i + 1] === '{'))) {
                return '白名单模式不允许命令替换（$()、``、${}）'
            }
            continue
        }
        if (ch === '"' || ch === "'") {
            quote = ch
            continue
        }
        if (ch === '`' || (ch === '$' && (command[i + 1] === '(' || command[i + 1] === '{'))) {
            return '白名单模式不允许命令替换（$()、``、${}）'
        }
        if (ch === '<' || ch === '>') {
            return '白名单模式不允许输入/输出重定向'
        }
    }
    return null
}

export function normalizeRemotePath (input: string): string {
    if (typeof input !== 'string' || !input) {
        throw new Error('EMPTY_PATH')
    }
    if (input.includes('\0') || input.includes('\n') || input.includes('\r')) {
        throw new Error('INVALID_PATH_CHARS')
    }
    if (!input.startsWith('/')) {
        throw new Error('REMOTE_PATH_NOT_ABSOLUTE')
    }
    if (input.includes('\\')) {
        throw new Error('INVALID_PATH_SEPARATOR')
    }
    const normalized = path.posix.normalize(input)
    if (!normalized.startsWith('/')) {
        throw new Error('PATH_ESCAPES_ROOT')
    }
    return normalized
}

function globTest (pattern: string, value: string): boolean {
    const re = globToRegExp(pattern)
    return re.test(value)
}

/**
 * A remote root may be an exact file, a directory (subtree allowed), or a glob.
 * Returns false when the candidate is not covered.
 */
export function isRemotePathAllowed (candidateInput: string, roots: string[]): boolean {
    let candidate: string
    try {
        candidate = normalizeRemotePath(candidateInput)
    } catch {
        return false
    }
    if (/[*?]/.test(candidate)) {
        return false
    }
    for (const raw of roots) {
        if (!raw) {
            continue
        }
        let root = raw.trim()
        if (!root.startsWith('/')) {
            continue
        }
        if (root.includes('\0') || root.includes('\n')) {
            continue
        }
        root = path.posix.normalize(root.replace(/\/+$/, '')) || '/'
        if (root === '/') {
            return true
        }
        if (globTest(root, candidate)) {
            return true
        }
        if (candidate === root || candidate.startsWith(root + '/')) {
            return true
        }
        // `/srv/app/**` and `/srv/app/*` should also cover the directory itself
        if (root.endsWith('/**') && (candidate === root.slice(0, -3) || candidate.startsWith(root.slice(0, -2)))) {
            return true
        }
        if (root.endsWith('/*') && candidate.startsWith(root.slice(0, -1))) {
            return true
        }
    }
    return false
}

export function isLocalPathAllowed (candidateInput: string, roots: string[]): boolean {
    if (typeof candidateInput !== 'string' || !candidateInput || candidateInput.includes('\0')) {
        return false
    }
    let candidate: string
    try {
        candidate = path.resolve(candidateInput)
    } catch {
        return false
    }
    const fold = process.platform === 'win32'
    const cand = fold ? candidate.toLowerCase() : candidate
    for (const raw of roots) {
        if (!raw) {
            continue
        }
        let root: string
        try {
            root = path.resolve(raw)
        } catch {
            continue
        }
        const r = fold ? root.toLowerCase() : root
        if (cand === r || cand.startsWith(r.endsWith(path.sep) ? r : r + path.sep)) {
            return true
        }
    }
    return false
}

export function maskHost (host: string): string {
    if (!host) {
        return ''
    }
    if (host.includes(':')) {
        // IPv6: keep the prefix only
        return host.split(':').slice(0, 2).join(':') + ':••••'
    }
    const parts = host.split('.')
    if (parts.length === 4) {
        return `${parts[0]}.${parts[1]}.•••.•••`
    }
    if (parts.length > 2) {
        return parts[0] + '.•••.' + parts[parts.length - 1]
    }
    return host.slice(0, 2) + '•••'
}

export function createTokenMaterial (): { token: string, prefix: string, salt: string, hash: string } {
    // Hex avoids the '_' separator and keeps the prefix a fixed 8 characters.
    const prefix = crypto.randomBytes(4).toString('hex')
    const secret = crypto.randomBytes(TOKEN_SECRET_BYTES).toString('base64url')
    const token = `${TOKEN_PREFIX}${prefix}_${secret}`
    const salt = crypto.randomBytes(16).toString('hex')
    return { token, prefix, salt, hash: hashToken(token, salt) }
}

export function parseToken (token: string): { prefix: string, secret: string } | null {
    if (typeof token !== 'string' || !token.startsWith(TOKEN_PREFIX)) {
        return null
    }
    const rest = token.slice(TOKEN_PREFIX.length)
    // Prefix is a fixed 8 characters; the separator sits at index 8. This stays
    // correct even though base64url secrets may themselves contain '_'.
    if (rest.length < 10 || rest[8] !== '_') {
        return null
    }
    return { prefix: rest.slice(0, 8), secret: rest.slice(9) }
}

export function hashToken (token: string, salt: string): string {
    return crypto.scryptSync(token, Buffer.from(salt, 'hex'), SCRYPT_KEYLEN).toString('hex')
}

export function verifyTokenHash (token: string, salt: string, expectedHex: string): boolean {
    try {
        const actual = crypto.scryptSync(token, Buffer.from(salt, 'hex'), SCRYPT_KEYLEN)
        const expected = Buffer.from(expectedHex, 'hex')
        return actual.length === expected.length && crypto.timingSafeEqual(actual, expected)
    } catch {
        return false
    }
}

export function randomRequestId (): string {
    return crypto.randomBytes(8).toString('hex')
}

export function ensureDirSecure (dir: string): void {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
    try {
        fs.chmodSync(dir, 0o700)
    } catch {
        // Windows ACLs already restrict the user profile; chmod is best-effort there.
    }
}

export function writeFileSecure (file: string, content: string | Buffer): void {
    ensureDirSecure(path.dirname(file))
    const tmp = `${file}.tmp-${process.pid}-${Date.now()}`
    const fd = fs.openSync(tmp, 'w', 0o600)
    try {
        fs.writeSync(fd, content as any)
        fs.fsyncSync(fd)
    } finally {
        fs.closeSync(fd)
    }
    try {
        fs.renameSync(tmp, file)
    } catch (e) {
        // Windows can refuse a rename over an open file; fall back to remove+rename.
        try {
            fs.unlinkSync(file)
        } catch { }
        fs.renameSync(tmp, file)
    }
    try {
        fs.chmodSync(file, 0o600)
    } catch { }
}

export function writeJsonAtomic (file: string, data: any): void {
    writeFileSecure(file, JSON.stringify(data, null, 2) + '\n')
}

export function readJson<T> (file: string, fallback: T): { data: T, error?: string } {
    try {
        if (!fs.existsSync(file)) {
            return { data: fallback }
        }
        const raw = fs.readFileSync(file, 'utf8')
        if (!raw.trim()) {
            return { data: fallback }
        }
        return { data: JSON.parse(raw) }
    } catch (e: any) {
        return { data: fallback, error: e?.message ?? String(e) }
    }
}

export function formatBytes (bytes: number): string {
    if (!Number.isFinite(bytes) || bytes < 0) {
        return '0 B'
    }
    const units = ['B', 'KB', 'MB', 'GB']
    let value = bytes
    let i = 0
    while (value >= 1024 && i < units.length - 1) {
        value /= 1024
        i++
    }
    return `${value.toFixed(i === 0 ? 0 : 1)} ${units[i]}`
}

export function isAbsolutePathLike (p: string): boolean {
    return typeof p === 'string' && (p.startsWith('/') || /^[a-zA-Z]:[\\/]/.test(p) || p.startsWith('\\\\'))
}

export function safeEqualString (a: string, b: string): boolean {
    const ab = Buffer.from(String(a))
    const bb = Buffer.from(String(b))
    return ab.length === bb.length && crypto.timingSafeEqual(ab, bb)
}
