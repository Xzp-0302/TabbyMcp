#!/usr/bin/env node
/*
 * stdio <-> HTTP bridge for Tabby Agent SSH Bridge.
 *
 * Agents that only speak MCP over stdio launch this script. It forwards
 * newline-delimited JSON-RPC messages to the loopback server hosted by Tabby and
 * prints the responses on stdout. The bearer token is read from a 0600 file, so
 * the agent's own config never contains the secret.
 */
'use strict'

const fs = require('fs')
const http = require('http')
const readline = require('readline')

function parseArgs (argv) {
    const out = {}
    for (let i = 0; i < argv.length; i++) {
        const a = argv[i]
        if (a.startsWith('--')) {
            out[a.slice(2)] = argv[i + 1]
            i++
        }
    }
    return out
}

const args = parseArgs(process.argv.slice(2))
const url = args.url || 'http://127.0.0.1:37653/mcp'
const tokenFile = args['token-file']

function fail (message, code) {
    process.stderr.write(`[tabby-agent-bridge] ${message}\n`)
    process.exit(code || 1)
}

function readToken () {
    if (args.token) {
        return args.token
    }
    if (!tokenFile) {
        fail('缺少 --token-file 参数（或 --token）')
    }
    try {
        const token = fs.readFileSync(tokenFile, 'utf8').trim()
        if (!token) {
            fail(`令牌文件为空: ${tokenFile}`)
        }
        return token
    } catch (e) {
        fail(`无法读取令牌文件 ${tokenFile}: ${e.message}`)
    }
}

let token = readToken()

const target = new URL(url)
if (target.hostname !== '127.0.0.1' && target.hostname !== 'localhost' && target.hostname !== '::1') {
    fail('仅允许连接本机回环地址')
}

function post (payload, retried) {
    return new Promise(resolve => {
        const body = Buffer.from(JSON.stringify(payload), 'utf8')
        const req = http.request({
            hostname: target.hostname,
            port: target.port,
            path: target.pathname,
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Content-Length': body.length,
                Authorization: `Bearer ${token}`,
                'User-Agent': 'tabby-agent-bridge-stdio/0.1.0',
            },
            timeout: 1800000,
        }, res => {
            const chunks = []
            res.on('data', c => chunks.push(c))
            res.on('end', () => {
                if (res.statusCode === 401 && !retried) {
                    try {
                        token = readToken()
                    } catch (e) { /* keep old token */ }
                    resolve(post(payload, true))
                    return
                }
                const text = Buffer.concat(chunks).toString('utf8').trim()
                if (!text) {
                    resolve(null)
                    return
                }
                try {
                    resolve(JSON.parse(text))
                } catch (e) {
                    resolve({
                        jsonrpc: '2.0',
                        id: payload && Object.prototype.hasOwnProperty.call(payload, 'id') ? payload.id : null,
                        error: { code: -32000, message: `无效的服务器响应 (HTTP ${res.statusCode})` },
                    })
                }
            })
        })
        req.on('timeout', () => {
            req.destroy(new Error('请求超时'))
        })
        req.on('error', err => {
            if ((err.code === 'ECONNREFUSED' || err.code === 'ECONNRESET') && !retried) {
                setTimeout(() => resolve(post(payload, true)), 250)
                return
            }
            resolve({
                jsonrpc: '2.0',
                id: payload && Object.prototype.hasOwnProperty.call(payload, 'id') ? payload.id : null,
                error: { code: -32000, message: `Tabby 桥接服务不可达: ${err.message}` },
            })
        })
        req.end(body)
    })
}

let queue = Promise.resolve()

function enqueue (line) {
    queue = queue.then(async () => {
        let msg
        try {
            msg = JSON.parse(line)
        } catch (e) {
            process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }) + '\n')
            return
        }
        const isBatch = Array.isArray(msg)
        const hasId = isBatch ? msg.some(m => m && Object.prototype.hasOwnProperty.call(m, 'id')) : Object.prototype.hasOwnProperty.call(msg, 'id')
        if (!hasId) {
            // Notifications still need to reach the server (e.g. initialized),
            // but produce no stdout output.
            await post(msg, false).catch(() => null)
            return
        }
        const response = await post(msg, false)
        if (response) {
            process.stdout.write(JSON.stringify(response) + '\n')
        }
    }).catch(err => {
        process.stderr.write(`[tabby-agent-bridge] ${err && err.message}\n`)
    })
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity })
rl.on('line', line => {
    if (!line.trim()) {
        return
    }
    enqueue(line)
})
rl.on('close', () => {
    queue.finally(() => process.exit(0))
})

process.on('SIGINT', () => process.exit(0))
process.on('SIGTERM', () => process.exit(0))
