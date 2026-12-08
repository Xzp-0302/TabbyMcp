/* eslint-disable */
'use strict'

const assert = require('assert')
const fs = require('fs')
const http = require('http')
const os = require('os')
const path = require('path')
const { spawn } = require('child_process')
const ssh2 = require('ssh2')
const { startServer: startSshServer } = require('./ssh-server')

const stubs = require('./stubs')
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tabby-ab-test-'))
fs.cpSync(path.join(__dirname, '..', 'bin'), path.join(__dirname, '..', 'test-build', 'bin'), { recursive: true })
process.env.TEST_TABBY_DATA = path.join(tmpRoot, 'userdata')
fs.mkdirSync(process.env.TEST_TABBY_DATA, { recursive: true })
process.env.TEST_VERBOSE = process.env.TEST_VERBOSE || ''

const { StoreService } = require('../test-build/services/store.service')
const { AuditService } = require('../test-build/services/audit.service')
const { PolicyService } = require('../test-build/services/policy.service')
const { CredentialsService } = require('../test-build/services/credentials.service')
const { DiscoveryService } = require('../test-build/services/discovery.service')
const { SshService, BridgeError } = require('../test-build/services/ssh.service')
const { McpService } = require('../test-build/services/mcp.service')
const utils = require('../test-build/utils')

let passed = 0
let failed = 0
const failures = []

function check (name, fn) {
    try {
        fn()
        passed++
        console.log('  ✓ ' + name)
    } catch (e) {
        failed++
        failures.push({ name, error: e })
        console.log('  ✗ ' + name + ' — ' + (e && e.message))
    }
}

async function checkAsync (name, fn) {
    try {
        await fn()
        passed++
        console.log('  ✓ ' + name)
    } catch (e) {
        failed++
        failures.push({ name, error: e })
        console.log('  ✗ ' + name + ' — ' + (e && e.message))
    }
}

function post (port, body, opts = {}) {
    return new Promise((resolve) => {
        const data = Buffer.from(JSON.stringify(body))
        const headers = {
            'Content-Type': 'application/json',
            'Content-Length': data.length,
        }
        if (opts.token !== false) {
            headers.Authorization = 'Bearer ' + (opts.token || '')
        }
        if (opts.hostHeader) {
            headers.Host = opts.hostHeader
        }
        if (opts.origin) {
            headers.Origin = opts.origin
        }
        const req = http.request({ host: '127.0.0.1', port, path: '/mcp', method: 'POST', headers }, res => {
            const chunks = []
            res.on('data', c => chunks.push(c))
            res.on('end', () => {
                const text = Buffer.concat(chunks).toString('utf8')
                let json = null
                try {
                    json = text ? JSON.parse(text) : null
                } catch { }
                resolve({ status: res.statusCode, json, text })
            })
        })
        req.on('error', e => resolve({ status: 0, error: e }))
        req.end(data)
    })
}

function toolCall (port, token, name, args, id) {
    return post(port, { jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } }, { token })
}

function firstText (r) {
    const result = r.json && r.json.result
    return result && result.content && result.content[0] && result.content[0].text
}

async function main () {
    console.log('Agent SSH Bridge — headless test suite\n')

    // ---------------- utils ----------------
    console.log('utils')
    check('token hash verifies and rejects', () => {
        const m = utils.createTokenMaterial()
        assert.ok(m.token.startsWith('tabby_ab_'))
        assert.strictEqual(utils.verifyTokenHash(m.token, m.salt, m.hash), true)
        assert.strictEqual(utils.verifyTokenHash(m.token + 'x', m.salt, m.hash), false)
        assert.ok(!m.prefix.includes('_'))
        const parsed = utils.parseToken(m.token)
        assert.strictEqual(parsed.prefix, m.prefix)
        const crafted = utils.parseToken('tabby_ab_abcd1234_secret_with_underscores')
        assert.strictEqual(crafted.prefix, 'abcd1234')
        assert.strictEqual(crafted.secret, 'secret_with_underscores')
    })
    check('command glob matching is anchored', () => {
        assert.strictEqual(utils.matchesCommandPattern('uptime', 'uptime'), true)
        assert.strictEqual(utils.matchesCommandPattern('ls *', 'ls -la /srv'), true)
        assert.strictEqual(utils.matchesCommandPattern('ls *', 'lsof'), false)
        assert.strictEqual(utils.matchesCommandPattern('rm -rf /', 'RM -RF /', true), true)
    })
    check('shell segments split on control operators', () => {
        assert.deepStrictEqual(utils.splitShellSegments('uptime; rm -rf / && echo "a|b"'), ['uptime', 'rm -rf /', 'echo "a|b"'])
    })
    check('allowlist rejects smuggling constructs', () => {
        assert.ok(utils.findAllowlistViolation('uptime $(id)'))
        assert.ok(utils.findAllowlistViolation('uptime > /tmp/x'))
        assert.ok(utils.findAllowlistViolation('cat <<EOF'))
        assert.strictEqual(utils.findAllowlistViolation('cat "/tmp/a>b"'), null)
    })
    check('remote path allowlist blocks traversal and symlink-style escape', () => {
        assert.strictEqual(utils.isRemotePathAllowed('/srv/app/a.txt', ['/srv/app']), true)
        assert.strictEqual(utils.isRemotePathAllowed('/srv/app/../../etc/passwd', ['/srv/app']), false)
        assert.strictEqual(utils.isRemotePathAllowed('/srv/app2/a', ['/srv/app']), false)
        assert.strictEqual(utils.isRemotePathAllowed('/srv/app', ['/srv/app/**']), true)
    })
    check('local path allowlist is boundary aware', () => {
        const base = path.join(tmpRoot, 'local')
        assert.strictEqual(utils.isLocalPathAllowed(path.join(base, 'a.txt'), [base]), true)
        assert.strictEqual(utils.isLocalPathAllowed(path.join(base + '-evil', 'a.txt'), [base]), false)
    })
    check('audit redaction removes secrets and binary payloads', () => {
        const out = utils.redactParams({
            command: 'export TOKEN=abc123; echo ok',
            password: 'hunter2',
            content_base64: 'A'.repeat(2000),
            nested: { api_key: 'xyz' },
        })
        assert.ok(!JSON.stringify(out).includes('hunter2'))
        assert.ok(!JSON.stringify(out).includes('abc123'))
        assert.ok(!JSON.stringify(out).includes('xyz'))
        assert.ok(out.content_base64.includes('sha256:'))
    })
    check('maskHost hides most of the address', () => {
        assert.strictEqual(utils.maskHost('10.1.2.3'), '10.1.•••.•••')
        assert.ok(!utils.maskHost('server.example.com').includes('example'))
    })

    // ---------------- audit ----------------
    console.log('\naudit')
    const log = stubs.makeLog()
    const auditDir = path.join(tmpRoot, 'audit-only')
    const audit = new AuditService(log)
    audit.init(auditDir, 1024 * 1024)
    check('appends and verifies hash chain', () => {
        for (let i = 0; i < 5; i++) {
            audit.logTool({
                requestId: 'r' + i,
                agentId: 'a1',
                agentName: 'test',
                tool: i % 2 ? 'ssh_exec' : 'list_servers',
                decision: i === 4 ? 'deny' : 'allow',
                params: { command: 'echo password=secret' },
            })
        }
        const v = audit.verify()
        assert.strictEqual(v.ok, true, JSON.stringify(v))
        assert.strictEqual(v.entries, 5)
        const recent = audit.readRecent(3)
        assert.strictEqual(recent.length, 3)
        assert.ok(!JSON.stringify(recent).includes('secret'))
    })
    check('detects tampering', () => {
        const file = audit.segmentPath(audit.state.segment)
        const text = fs.readFileSync(file, 'utf8')
        fs.writeFileSync(file, text.replace('"decision":"allow"', '"decision":"deny"'))
        const v = audit.verify()
        assert.strictEqual(v.ok, false)
        assert.strictEqual(v.reason, 'record hash mismatch')
    })

    check('encrypts command output at rest and verifies it on read', () => {
        const outAudit = new AuditService(log)
        outAudit.init(path.join(tmpRoot, 'audit-output'), 1024 * 1024)
        const transcript = '$ echo hi\nhi\n'
        const ref = outAudit.captureOutput(transcript)
        assert.ok(ref && ref.ref.endsWith('.enc'))
        const file = path.join(outAudit.outputDir, ref.ref)
        const blob = fs.readFileSync(file)
        assert.ok(!blob.toString('utf8').includes('echo hi'), 'encrypted blob must not contain plaintext')
        assert.strictEqual(blob.subarray(0, 4).toString(), 'ABO1')

        const entry = outAudit.logTool({
            requestId: 'out1', agentId: 'a1', agentName: 'test', tool: 'ssh_exec',
            decision: 'allow', output: ref, result: { exitCode: 0 },
        })
        assert.strictEqual(entry.output.sha256, ref.sha256)
        const found = outAudit.findEntry(entry.seq)
        assert.ok(found && found.output)
        assert.strictEqual(outAudit.readOutput(found.output).text, transcript)
        assert.strictEqual(outAudit.verify().ok, true)

        const tampered = Buffer.from(blob)
        tampered[tampered.length - 1] ^= 0xff
        fs.writeFileSync(file, tampered)
        let err = null
        try {
            outAudit.readOutput(found.output)
        } catch (e) {
            err = e
        }
        assert.ok(err, 'tampered blob must be rejected')
        assert.strictEqual(err.code, 'OUTPUT_TAMPERED')
        assert.strictEqual(outAudit.verify().ok, true, 'blob tampering must not affect the log chain')
    })
    check('caps stored output and flags truncation', () => {
        const capAudit = new AuditService(log)
        capAudit.init(path.join(tmpRoot, 'audit-output-cap'), 1024 * 1024)
        const ref = capAudit.captureOutput('x'.repeat(64), 16)
        assert.strictEqual(ref.truncated, true)
        assert.strictEqual(ref.bytes, 64)
        assert.strictEqual(ref.storedBytes, 16)
        const read = capAudit.readOutput(ref)
        assert.strictEqual(read.text.length, 16)
    })
    check('template presets contain no shell operators', () => {
        const { EXEC_TEMPLATES } = require('../test-build/components/settingsTab.component')
        assert.ok(EXEC_TEMPLATES.length >= 12)
        const ids = new Set()
        for (const t of EXEC_TEMPLATES) {
            assert.ok(!ids.has(t.id), 'duplicate template id ' + t.id)
            ids.add(t.id)
            assert.ok(t.commands.length > 0, 'empty template ' + t.id)
            for (const cmd of t.commands) {
                assert.ok(!/[;&|<>`]|\$\(|\$\{/.test(cmd.replace(/\*/g, 'x')), `template ${t.id} has shell operator: ${cmd}`)
                assert.strictEqual(cmd, cmd.trim())
            }
        }
        const docker = EXEC_TEMPLATES.find(t => t.id === 'docker')
        assert.ok(docker.commands.some(c => c.includes('docker logs')))
        const k8s = EXEC_TEMPLATES.find(t => t.id === 'k8s-read')
        assert.ok(k8s.commands.some(c => c.includes('kubectl get')))
    })

    // ---------------- policy ----------------
    console.log('\npolicy')
    stubs.sharedConfig.store.profiles = [{
        id: 'ssh:test',
        type: 'ssh',
        name: 'Test server',
        options: { host: '10.1.2.3', port: 22, user: 'deploy', auth: 'publicKey', privateKeys: [] },
    }]
    const platform = stubs.makePlatform(process.env.TEST_TABBY_DATA)
    const store = new StoreService(log, stubs.sharedConfig, platform)
    store.init()
    const policy = new PolicyService(store)
    const { agent, token } = store.createAgent('Test Agent')
    const grant = store.ensureGrant(agent.id, 'ssh:test')
    grant.exec.mode = 'allowlist'
    grant.exec.allow = ['uptime', 'ls -la /srv/app']
    grant.upload.enabled = true
    grant.upload.remoteRoots = ['/srv/app']
    grant.upload.maxBytes = 1024
    grant.download.enabled = true
    grant.download.remoteRoots = ['/srv/app']
    grant.list.enabled = true
    grant.list.remoteRoots = ['/srv/app']
    store.save()

    check('defaults to deny when no grant', () => {
        const other = store.createAgent('Other').agent
        assert.throws(() => policy.authorize(other, 'ssh_exec', 'ssh:test', { command: 'uptime' }), /未被授权/)
    })
    check('allowlisted simple command passes', () => {
        const r = policy.authorize(agent, 'ssh_exec', 'ssh:test', { command: 'uptime' })
        assert.ok(r.timeoutSec > 0)
    })
    check('command chaining cannot bypass allowlist', () => {
        assert.throws(() => policy.authorize(agent, 'ssh_exec', 'ssh:test', { command: 'uptime; rm -rf /' }), /命令片段未匹配|拒绝规则/)
        assert.throws(() => policy.authorize(agent, 'ssh_exec', 'ssh:test', { command: 'uptime $(rm -rf /)' }), /命令替换/)
        assert.throws(() => policy.authorize(agent, 'ssh_exec', 'ssh:test', { command: 'uptime > /etc/passwd' }), /重定向/)
    })
    check('remote path must be in grant roots', () => {
        assert.throws(() => policy.authorize(agent, 'scp_upload', 'ssh:test', { remote_path: '/etc/cron.d/x', content_base64: 'aGk=' }), /不在授权范围/)
        assert.ok(policy.authorize(agent, 'scp_upload', 'ssh:test', { remote_path: '/srv/app/x', content_base64: 'aGk=' }))
    })
    check('rate limit applies per agent', () => {
        policy.resetRate()
        store.store.settings.rateLimitPerMin = 2
        policy.checkRate(agent.id)
        policy.checkRate(agent.id)
        assert.throws(() => policy.checkRate(agent.id), /频率/)
        policy.resetRate()
        store.store.settings.rateLimitPerMin = 60
    })

    // ---------------- MCP end to end ----------------
    console.log('\nMCP server')
    const audit2 = new AuditService(log)
    audit2.init(path.join(tmpRoot, 'audit-mcp'), 1024 * 1024)
    const creds = new CredentialsService(log, stubs.makeVault(), stubs.makeFileProviders())
    const ssh = new SshService(log, store, creds)
    const mcp = new McpService(log, store, audit2, policy, ssh)
    const port = 38991
    const started = await mcp.start(port)
    assert.strictEqual(started.ok, true, started.error)

    // Replace the transport with a deterministic fake; policy/auth/audit stay real.
    ssh.exec = async (serverId, command) => ({
        exitCode: 0,
        stdout: 'ok: ' + command + '\n',
        stderr: '',
        truncated: false,
        timedOut: false,
        durationMs: 3,
    })
    ssh.upload = async (serverId, remotePath, data) => ({ bytes: data.length, remotePath })
    ssh.download = async (serverId, remotePath) => ({ data: Buffer.from('hello world'), remotePath, size: 11, mode: 0o644 })
    ssh.downloadToFile = async (serverId, remotePath, localPath) => {
        fs.writeFileSync(localPath, 'hello world', { mode: 0o600 })
        return { bytes: 11, remotePath }
    }
    ssh.uploadFile = async (serverId, remotePath, localPath) => ({ bytes: fs.statSync(localPath).size, remotePath })
    ssh.list = async (serverId, remotePath) => ({ path: remotePath, entries: [{ name: 'a.txt', type: 'file', size: 3, modifyTime: 0, mode: 0o644 }], truncated: false })

    await checkAsync('rejects missing or wrong token', async () => {
        const none = await post(port, { jsonrpc: '2.0', id: 1, method: 'ping' }, { token: false })
        assert.strictEqual(none.status, 401)
        const wrong = await post(port, { jsonrpc: '2.0', id: 1, method: 'ping' }, { token: 'tabby_ab_deadbeef_nope' })
        assert.strictEqual(wrong.status, 401)
    })
    await checkAsync('rejects non-loopback Host and Origin (DNS rebinding)', async () => {
        const badHost = await post(port, { jsonrpc: '2.0', id: 1, method: 'ping' }, { token, hostHeader: 'evil.example:38991' })
        assert.strictEqual(badHost.status, 403)
        const badOrigin = await post(port, { jsonrpc: '2.0', id: 1, method: 'ping' }, { token, origin: 'https://evil.example' })
        assert.strictEqual(badOrigin.status, 403)
    })
    await checkAsync('initialize negotiates protocol and tools/list exposes tools', async () => {
        const init = await post(port, {
            jsonrpc: '2.0', id: 1, method: 'initialize',
            params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'test-client' } },
        }, { token })
        assert.strictEqual(init.status, 200)
        assert.strictEqual(init.json.result.protocolVersion, '2024-11-05')
        assert.ok(init.json.result.capabilities.tools)
        const list = await post(port, { jsonrpc: '2.0', id: 2, method: 'tools/list' }, { token })
        assert.strictEqual(list.json.result.tools.length, 6)
        const names = list.json.result.tools.map(t => t.name)
        assert.ok(names.includes('ssh_exec') && names.includes('scp_upload') && names.includes('sftp_list'))
    })
    await checkAsync('notification gets 202 and no body', async () => {
        const r = await post(port, { jsonrpc: '2.0', method: 'notifications/initialized' }, { token })
        assert.strictEqual(r.status, 202)
        assert.strictEqual(r.text, '')
    })
    await checkAsync('list_servers masks host and shows grants', async () => {
        const r = await toolCall(port, token, 'list_servers', {}, 3)
        const payload = JSON.parse(firstText(r))
        assert.strictEqual(payload.servers.length, 1)
        assert.strictEqual(payload.servers[0].host, '10.1.•••.•••')
        assert.strictEqual(payload.servers[0].allowed.exec, 'allowlist')
    })
    await checkAsync('ssh_exec allowed command returns output', async () => {
        const r = await toolCall(port, token, 'ssh_exec', { server_id: 'ssh:test', command: 'uptime' }, 4)
        assert.strictEqual(r.json.result.isError, false, firstText(r))
        const payload = JSON.parse(firstText(r))
        assert.strictEqual(payload.exit_code, 0)
        assert.ok(payload.stdout.includes('ok: uptime'))
        const logged = audit2.readRecent(5).find(e => e.tool === 'ssh_exec' && e.decision === 'allow' && e.output)
        assert.ok(logged, 'ssh_exec must store an encrypted transcript')
        const output = audit2.readOutput(logged.output)
        assert.ok(output.text.includes('ok: uptime'), 'stored transcript must contain stdout')
        assert.ok(output.text.startsWith('$ uptime'))
    })
    await checkAsync('ssh_exec chained command is denied and audited', async () => {
        const r = await toolCall(port, token, 'ssh_exec', { server_id: 'ssh:test', command: 'uptime; id' }, 5)
        assert.strictEqual(r.json.result.isError, true)
        assert.ok(firstText(r).includes('COMMAND_NOT_ALLOWED') || firstText(r).includes('COMMAND_DENIED'))
        const v = audit2.verify()
        assert.strictEqual(v.ok, true, JSON.stringify(v))
        const recent = audit2.readRecent(5)
        assert.ok(recent.some(e => e.decision === 'deny' && e.tool === 'ssh_exec'))
    })
    await checkAsync('scp_upload enforces remote roots and max size', async () => {
        const outside = await toolCall(port, token, 'scp_upload', {
            server_id: 'ssh:test', remote_path: '/etc/passwd', content_base64: Buffer.from('x').toString('base64'),
        }, 6)
        assert.strictEqual(outside.json.result.isError, true)
        const tooBig = await toolCall(port, token, 'scp_upload', {
            server_id: 'ssh:test', remote_path: '/srv/app/x', content_base64: Buffer.alloc(2048, 65).toString('base64'),
        }, 7)
        assert.strictEqual(tooBig.json.result.isError, true)
        assert.ok(firstText(tooBig).includes('FILE_TOO_LARGE'))
        const ok = await toolCall(port, token, 'scp_upload', {
            server_id: 'ssh:test', remote_path: '/srv/app/x', content_base64: Buffer.from('hi').toString('base64'),
        }, 8)
        assert.strictEqual(ok.json.result.isError, false, firstText(ok))
        assert.strictEqual(JSON.parse(firstText(ok)).bytes, 2)
    })
    await checkAsync('scp_upload can stream from an allowed local path', async () => {
        const srcDir = path.join(tmpRoot, 'upload-src')
        fs.mkdirSync(srcDir, { recursive: true })
        const src = path.join(srcDir, 'local.bin')
        fs.writeFileSync(src, Buffer.alloc(4096, 7))
        grant.local.readRoots = [srcDir]
        grant.upload.maxBytes = 0
        store.save()
        const ok = await toolCall(port, token, 'scp_upload', {
            server_id: 'ssh:test', remote_path: '/srv/app/local.bin', local_path: src,
        }, 12)
        assert.strictEqual(ok.json.result.isError, false, firstText(ok))
        assert.strictEqual(JSON.parse(firstText(ok)).streamed, true)
        assert.strictEqual(JSON.parse(firstText(ok)).bytes, 4096)
        const outside = await toolCall(port, token, 'scp_upload', {
            server_id: 'ssh:test', remote_path: '/srv/app/evil.bin', local_path: path.join(tmpRoot, 'evil.bin'),
        }, 13)
        assert.strictEqual(outside.json.result.isError, true)
        assert.ok(firstText(outside).includes('LOCAL_PATH_NOT_ALLOWED'))
    })

    await checkAsync('scp_download writes only inside local write roots', async () => {
        const outside = await toolCall(port, token, 'scp_download', {
            server_id: 'ssh:test', remote_path: '/srv/app/a.txt', local_path: path.join(tmpRoot, 'evil.txt'),
        }, 9)
        assert.strictEqual(outside.json.result.isError, true)
        assert.ok(firstText(outside).includes('LOCAL_PATH_NOT_ALLOWED'))

        grant.local.writeRoots = [path.join(tmpRoot, 'downloads')]
        fs.mkdirSync(path.join(tmpRoot, 'downloads'), { recursive: true })
        store.save()
        const ok = await toolCall(port, token, 'scp_download', {
            server_id: 'ssh:test', remote_path: '/srv/app/a.txt', local_path: path.join(tmpRoot, 'downloads', 'a.txt'),
        }, 10)
        assert.strictEqual(ok.json.result.isError, false, firstText(ok))
        assert.strictEqual(fs.readFileSync(path.join(tmpRoot, 'downloads', 'a.txt'), 'utf8'), 'hello world')
    })
    await checkAsync('audit trail tool is scoped to the caller and hides params', async () => {
        const r = await toolCall(port, token, 'get_audit_trail', { limit: 10 }, 11)
        const payload = JSON.parse(firstText(r))
        assert.ok(payload.records.length > 0)
        assert.ok(payload.records.every(x => !('params' in x)))
    })
    await checkAsync('stdio bridge forwards JSON-RPC', async () => {
        const bridge = spawn(process.execPath, [
            path.join(__dirname, '..', 'bin', 'mcp-stdio-bridge.js'),
            '--url', `http://127.0.0.1:${port}/mcp`,
            '--token-file', store.tokenFileFor(agent.id),
        ], { stdio: ['pipe', 'pipe', 'pipe'] })
        const lines = []
        bridge.stdout.on('data', d => lines.push(...String(d).split('\n').filter(Boolean)))
        bridge.stdin.write(JSON.stringify({
            jsonrpc: '2.0', id: 99, method: 'initialize',
            params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'stdio-test' } },
        }) + '\n')
        const deadline = Date.now() + 5000
        while (!lines.length && Date.now() < deadline) {
            await new Promise(r => setTimeout(r, 50))
        }
        bridge.kill()
        assert.ok(lines.length, 'no response from stdio bridge')
        const parsed = JSON.parse(lines[0])
        assert.strictEqual(parsed.id, 99)
        assert.strictEqual(parsed.result.protocolVersion, '2025-03-26')
    })
    await checkAsync('audit log detects deletion', async () => {
        const file = audit2.segmentPath(audit2.state.segment)
        const lines = fs.readFileSync(file, 'utf8').split('\n').filter(Boolean)
        fs.writeFileSync(file, lines.slice(0, -1).join('\n') + '\n')
        const v = audit2.verify()
        assert.strictEqual(v.ok, false)
    })

    mcp.stop()

    // ---------------- agent config writer ----------------
    console.log('\nagent discovery / config writing')
    const appDataDir = path.join(tmpRoot, 'appdata')
    const claudeDir = path.join(appDataDir, 'Claude')
    fs.mkdirSync(claudeDir, { recursive: true })
    const claudeConfig = path.join(claudeDir, 'claude_desktop_config.json')
    fs.writeFileSync(claudeConfig, JSON.stringify({ mcpServers: { keepme: { command: 'x' } }, theme: 'dark' }, null, 2))
    const realAppData = process.env.APPDATA
    process.env.APPDATA = appDataDir
    const discovery = new DiscoveryService(log, store, { endpoint: 'http://127.0.0.1:37653/mcp' })
    const agentForConfig = store.createAgent('Config Agent').agent

    await checkAsync('discovers config and reports it as not configured', async () => {
        const list = await discovery.discover()
        const claude = list.find(x => x.id === 'claude-desktop')
        assert.ok(claude)
        assert.strictEqual(claude.configExists, true)
        assert.strictEqual(claude.configured, false)
        assert.strictEqual(claude.writable, true)
        assert.strictEqual(claude.configPath, claudeConfig)
    })
    await checkAsync('writes entry with backup and no plaintext token', async () => {
        const res = await discovery.writeConfig(agentForConfig, 'claude-desktop')
        assert.strictEqual(res.path, claudeConfig)
        assert.ok(res.backup && fs.existsSync(res.backup))
        const text = fs.readFileSync(claudeConfig, 'utf8')
        assert.ok(!text.includes('tabby_ab_'), 'token must not be written to agent config')
        const parsed = JSON.parse(text)
        assert.ok(parsed.mcpServers.keepme, 'unrelated entries preserved')
        const entry = parsed.mcpServers['tabby-agent-bridge']
        assert.ok(/node(\.exe)?$/i.test(entry.command), 'expected a Node command, got ' + entry.command)
        assert.ok(entry.args.includes('--token-file'))
        assert.ok(entry.args.includes(store.tokenFileFor(agentForConfig.id)))
        assert.strictEqual(parsed.theme, 'dark', 'top-level keys preserved')
    })
    await checkAsync('reports configured, then removes only its own entry', async () => {
        const list = await discovery.discover()
        assert.strictEqual(list.find(x => x.id === 'claude-desktop').configured, true)
        const refreshed = await discovery.refreshConfigured()
        assert.ok(refreshed['claude-desktop']?.includes(agentForConfig.id))
        await discovery.removeConfig(agentForConfig, 'claude-desktop')
        const parsed = JSON.parse(fs.readFileSync(claudeConfig, 'utf8'))
        assert.ok(parsed.mcpServers.keepme)
        assert.strictEqual(parsed.mcpServers['tabby-agent-bridge'], undefined)
        assert.strictEqual(parsed.theme, 'dark')
    })
    await checkAsync('snippet never contains the bearer token', async () => {
        const snippet = await discovery.snippet(agentForConfig, 'claude-desktop')
        assert.ok(snippet.includes('tabby-agent-bridge'))
        assert.ok(!snippet.includes('tabby_ab_'))
    })
    if (realAppData === undefined) {
        delete process.env.APPDATA
    } else {
        process.env.APPDATA = realAppData
    }

    // Codex uses TOML with a managed block.
    const codexHome = path.join(tmpRoot, 'codex-home')
    fs.mkdirSync(codexHome, { recursive: true })
    const codexConfig = path.join(codexHome, 'config.toml')
    fs.writeFileSync(codexConfig, '# user config\nmodel = "gpt-5"\n\n[mcp_servers.other]\ncommand = "other"\n')
    const realCodexHome = process.env.CODEX_HOME
    process.env.CODEX_HOME = codexHome
    const codexDiscovery = new DiscoveryService(log, store, { endpoint: 'http://127.0.0.1:37653/mcp' })
    const codexAgent = store.createAgent('Codex Agent').agent

    await checkAsync('repairs WorkBuddy entries written with Tabby.exe', async () => {
        const wbDir = path.join(tmpRoot, 'workbuddy')
        fs.mkdirSync(wbDir, { recursive: true })
        const wbConfig = path.join(wbDir, 'mcp.json')
        fs.writeFileSync(wbConfig, JSON.stringify({
            mcpServers: {
                keepme: { command: 'other' },
                'tabby-agent-bridge': {
                    command: 'D:////dev_app////Tabby////Tabby.exe',
                    args: ['old.js', '--url', 'http://127.0.0.1:37653/mcp'],
                    env: { ELECTRON_RUN_AS_NODE: '1' },
                },
            },
        }, null, 2))
        const repairAgent = store.createAgent('Repair Agent').agent
        repairAgent.configTargets = [{ targetId: 'workbuddy', configPath: wbConfig, writtenAt: Date.now() }]
        const repairs = await codexDiscovery.repairEntries([repairAgent])
        assert.strictEqual(repairs.length, 1)
        assert.strictEqual(repairs[0].reason, 'node-command')
        const parsed = JSON.parse(fs.readFileSync(wbConfig, 'utf8'))
        const entry = parsed.mcpServers['tabby-agent-bridge']
        assert.ok(/node(\.exe)?$/i.test(entry.command), 'expected a Node command, got ' + entry.command)
        assert.strictEqual(entry.type, 'stdio')
        assert.strictEqual(entry.env, undefined)
        assert.ok(parsed.mcpServers.keepme)
        assert.ok(fs.existsSync(repairs[0].backup))
    })

    await checkAsync('repairs a Codex managed block written with Tabby.exe', async () => {
        const tomlPath = path.join(tmpRoot, 'codex-repair', 'config.toml')
        fs.mkdirSync(path.dirname(tomlPath), { recursive: true })
        fs.writeFileSync(tomlPath, [
            'model = "gpt-5"',
            '',
            '# >>> tabby-agent-bridge managed block (do not edit) >>>',
            '[mcp_servers.tabby-agent-bridge]',
            'command = "D:////dev_app////Tabby////Tabby.exe"',
            'args = ["old.js"]',
            'env = { "ELECTRON_RUN_AS_NODE" = "1" }',
            '# <<< tabby-agent-bridge managed block <<<',
            '',
        ].join('\n'))
        const agent = store.createAgent('Codex Repair').agent
        agent.configTargets = [{ targetId: 'codex', configPath: tomlPath, writtenAt: Date.now() }]
        const repairs = await codexDiscovery.repairEntries([agent])
        assert.strictEqual(repairs.length, 1)
        const text = fs.readFileSync(tomlPath, 'utf8')
        assert.ok(!/Tabby\.exe/.test(text))
        assert.ok(!/ELECTRON_RUN_AS_NODE/.test(text))
        assert.ok(/command = ".*node(\.exe)?"/.test(text))
        assert.ok(text.includes('model = "gpt-5"'))
    })

    await checkAsync('discovers Codex TOML config', async () => {
        const list = await codexDiscovery.discover()
        const codex = list.find(x => x.id === 'codex')
        assert.ok(codex)
        assert.strictEqual(codex.configPath, codexConfig)
        assert.strictEqual(codex.configExists, true)
        assert.strictEqual(codex.configured, false)
        assert.strictEqual(codex.configKind, 'toml')
        assert.strictEqual(codex.writable, true)
    })
    await checkAsync('writes a managed TOML block without breaking user config', async () => {
        const res = await codexDiscovery.writeConfig(codexAgent, 'codex')
        assert.ok(res.backup && fs.existsSync(res.backup))
        const text = fs.readFileSync(codexConfig, 'utf8')
        assert.ok(text.includes('model = "gpt-5"'))
        assert.ok(text.includes('[mcp_servers.other]'))
        assert.ok(text.includes('# >>> tabby-agent-bridge managed block'))
        assert.ok(text.includes('[mcp_servers.tabby-agent-bridge]'))
        assert.ok(text.includes('--token-file'))
        assert.ok(!text.includes('tabby_ab_'), 'token must not appear in Codex config')
        const list = await codexDiscovery.discover()
        assert.strictEqual(list.find(x => x.id === 'codex').configured, true)
        const refreshed = await codexDiscovery.refreshConfigured()
        assert.ok(refreshed.codex?.includes(codexAgent.id))
    })
    await checkAsync('removes only the managed TOML block', async () => {
        await codexDiscovery.removeConfig(codexAgent, 'codex')
        const text = fs.readFileSync(codexConfig, 'utf8')
        assert.ok(!text.includes('[mcp_servers.tabby-agent-bridge]'))
        assert.ok(text.includes('model = "gpt-5"'))
        assert.ok(text.includes('[mcp_servers.other]'))
    })
    await checkAsync('refuses to rewrite an unmanaged Codex table', async () => {
        const original = fs.readFileSync(codexConfig, 'utf8')
        fs.writeFileSync(codexConfig, original + '\n[mcp_servers.tabby-agent-bridge]\ncommand = "manual"\n')
        const err = await codexDiscovery.writeConfig(codexAgent, 'codex').then(() => null, e => e)
        assert.ok(err)
        assert.strictEqual(err.code, 'CONFIG_PARSE_ERROR')
        fs.writeFileSync(codexConfig, original)
    })
    if (realCodexHome === undefined) {
        delete process.env.CODEX_HOME
    } else {
        process.env.CODEX_HOME = realCodexHome
    }

    // ---------------- SSH / SFTP wire test ----------------
    console.log('\nSSH transport (in-process server)')
    const key = ssh2.utils.generateKeyPairSync('ed25519')
    const otherKey = ssh2.utils.generateKeyPairSync('ed25519')
    const keyPath = path.join(tmpRoot, 'id_ed25519')
    fs.writeFileSync(keyPath, key.private, { mode: 0o600 })
    const baseDir = path.join(tmpRoot, 'srv-app')
    const outsideDir = path.join(tmpRoot, 'outside')
    fs.mkdirSync(baseDir, { recursive: true })
    fs.mkdirSync(outsideDir, { recursive: true })
    fs.writeFileSync(path.join(baseDir, 'hello.txt'), 'hello')
    fs.writeFileSync(path.join(outsideDir, 'secret.txt'), 'secret')

    const sshServer = await startSshServer({
        baseDir,
        outsideDir,
        authorizedPublicKey: key.public,
    })
    stubs.sharedConfig.store.profiles.push({
        id: 'ssh:e2e',
        type: 'ssh',
        name: 'E2E SSH',
        options: {
            host: '127.0.0.1',
            port: sshServer.port,
            user: 'tester',
            auth: 'publicKey',
            privateKeys: ['file://' + keyPath.replace(/\\/g, '/')],
        },
    })
    const fileProviders = { retrieveFile: async uri => fs.readFileSync(uri.replace(/^file:\/\//, '')) }
    const sshCreds = new CredentialsService(log, stubs.makeVault({ enabled: false }), fileProviders)
    const sshReal = new SshService(log, store, sshCreds)

    await checkAsync('missing Tabby login user fails with an actionable code', async () => {
        stubs.sharedConfig.store.profiles.push({
            id: 'ssh:nouser', type: 'ssh', name: 'No user',
            options: { host: '127.0.0.1', port: 22222, auth: 'publicKey', privateKeys: [] },
        })
        assert.strictEqual(store.effectiveProfile('ssh:nouser').options.user, '')
        const err = await sshReal.testConnection('ssh:nouser').then(() => null, e => e)
        assert.ok(err)
        assert.strictEqual(err.code, 'NO_USERNAME')
        store.setServerOverride('ssh:nouser', { username: 'root' })
        assert.strictEqual(store.effectiveProfile('ssh:nouser').options.user, 'root')
        assert.strictEqual(store.servers().find(s => s.id === 'ssh:nouser').usernameSource, 'override')
    })

    await checkAsync('unknown host key fails closed and exposes fingerprint', async () => {
        const err = await sshReal.exec('ssh:e2e', 'echo hi', { timeoutSec: 10, maxOutputBytes: 1024 }).then(() => null, e => e)
        assert.ok(err, 'expected a host key error')
        assert.strictEqual(err.code, 'HOST_KEY_UNTRUSTED')
        const pending = sshReal.pendingHostKeyFor('ssh:e2e')
        assert.ok(pending && pending.fingerprint.startsWith('SHA256:'))
    })
    await checkAsync('trusted host key allows exec, with timeout and output caps', async () => {
        const pending = sshReal.pendingHostKeyFor('ssh:e2e')
        store.trustHostKey('ssh:e2e', pending.fingerprint, pending.keyType)
        sshReal.clearPending('ssh:e2e')
        const r = await sshReal.exec('ssh:e2e', 'echo hi', { timeoutSec: 10, maxOutputBytes: 1024 })
        assert.strictEqual(r.exitCode, 0)
        assert.ok(r.stdout.includes('ran:echo hi'))

        const started = Date.now()
        const slow = await sshReal.exec('ssh:e2e', 'sleep 3', { timeoutSec: 1, maxOutputBytes: 1024 })
        assert.strictEqual(slow.timedOut, true)
        assert.ok(Date.now() - started < 2500)
    })
    await checkAsync('SFTP upload/download/list work and enforce realpath roots', async () => {
        const up = await sshReal.upload('ssh:e2e', '/srv/app/up.txt', Buffer.from('uploaded-content'), {
            overwrite: true, allowedRoots: ['/srv/app'],
        })
        assert.strictEqual(up.bytes, 16)
        assert.strictEqual(fs.readFileSync(path.join(baseDir, 'up.txt'), 'utf8'), 'uploaded-content')

        const down = await sshReal.download('ssh:e2e', '/srv/app/up.txt', {
            maxBytes: 1024, allowedRoots: ['/srv/app'],
        })
        assert.strictEqual(down.data.toString(), 'uploaded-content')

        const list = await sshReal.list('ssh:e2e', '/srv/app', { allowedRoots: ['/srv/app'], maxEntries: 50 })
        assert.ok(list.entries.some(e => e.name === 'up.txt' && e.type === 'file'))

        const escape = await sshReal.download('ssh:e2e', '/srv/app/escape/secret.txt', {
            maxBytes: 1024, allowedRoots: ['/srv/app'],
        }).then(() => null, e => e)
        assert.ok(escape, 'expected escape to be rejected')
        assert.strictEqual(escape.code, 'PATH_NOT_ALLOWED')
    })
    await checkAsync('wrong private key is rejected', async () => {
        const otherPath = path.join(tmpRoot, 'id_other')
        fs.writeFileSync(otherPath, otherKey.private, { mode: 0o600 })
        stubs.sharedConfig.store.profiles.push({
            id: 'ssh:e2e-badkey',
            type: 'ssh',
            name: 'E2E bad key',
            options: {
                host: '127.0.0.1', port: sshServer.port, user: 'tester', auth: 'publicKey',
                privateKeys: ['file://' + otherPath.replace(/\\/g, '/')],
            },
        })
        const trusted = store.hostKeysFor('ssh:e2e')
        store.store.hostKeys['ssh:e2e-badkey'] = trusted.map(k => ({ ...k }))
        const err = await sshReal.exec('ssh:e2e-badkey', 'echo hi', { timeoutSec: 8, maxOutputBytes: 1024 })
            .then(() => null, e => e)
        assert.ok(err)
        assert.ok(['AUTH_FAILED', 'CONNECT_FAILED'].includes(err.code), 'unexpected code ' + err.code)
    })
    await checkAsync('streams large files when the grant is unlimited', async () => {
        const large = Buffer.alloc(1536 * 1024)
        for (let i = 0; i < large.length; i++) {
            large[i] = i % 251
        }
        const localSource = path.join(tmpRoot, 'large-upload.bin')
        fs.writeFileSync(localSource, large)
        const up = await sshReal.uploadFile('ssh:e2e', '/srv/app/large.bin', localSource, {
            overwrite: true, allowedRoots: ['/srv/app'], maxBytes: 0,
        })
        assert.strictEqual(up.bytes, large.length)
        assert.strictEqual(fs.statSync(path.join(baseDir, 'large.bin')).size, large.length)

        const localTarget = path.join(tmpRoot, 'large-download.bin')
        const down = await sshReal.downloadToFile('ssh:e2e', '/srv/app/large.bin', localTarget, {
            maxBytes: 0, allowedRoots: ['/srv/app'],
        })
        assert.strictEqual(down.bytes, large.length)
        const roundTrip = fs.readFileSync(localTarget)
        assert.strictEqual(require('crypto').createHash('sha256').update(roundTrip).digest('hex'),
            require('crypto').createHash('sha256').update(large).digest('hex'))

        const limited = await sshReal.uploadFile('ssh:e2e', '/srv/app/too-big.bin', localSource, {
            overwrite: true, allowedRoots: ['/srv/app'], maxBytes: 1024 * 1024,
        }).then(() => null, e => e)
        assert.ok(limited)
        assert.strictEqual(limited.code, 'FILE_TOO_LARGE')
    })

    await checkAsync('host key change is rejected', async () => {
        await sshServer.close()
        const changed = await startSshServer({
            baseDir,
            outsideDir,
            port: sshServer.port,
            authorizedPublicKey: key.public,
            keys: [otherKey.private],
        })
        const err = await sshReal.exec('ssh:e2e', 'echo hi', { timeoutSec: 8, maxOutputBytes: 1024 })
            .then(() => null, e => e)
        assert.ok(err, 'expected host key change error')
        assert.strictEqual(err.code, 'HOST_KEY_CHANGED')
        await changed.close()
    })

    // Summary
    console.log(`\n${passed} passed, ${failed} failed`)
    if (failed) {
        failures.forEach(f => {
            console.error('\n--- ' + f.name + ' ---')
            console.error(f.error && f.error.stack)
        })
        process.exitCode = 1
    }
    try {
        fs.rmSync(tmpRoot, { recursive: true, force: true })
    } catch { }
}

main().catch(e => {
    console.error(e)
    process.exitCode = 1
})
