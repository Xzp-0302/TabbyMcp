/* eslint-disable */
'use strict'
const fs = require('fs')
const path = require('path')
const ssh2 = require('ssh2')
const { startServer } = require('./ssh-server')

async function main () {
    const root = process.argv[2]
    const baseDir = path.join(root, 'srv-app')
    const outsideDir = path.join(root, 'outside')
    const keyPath = path.join(root, 'id_test')
    fs.mkdirSync(baseDir, { recursive: true })
    fs.mkdirSync(outsideDir, { recursive: true })
    fs.writeFileSync(path.join(baseDir, 'hello.txt'), 'hello from test server\n')
    const key = ssh2.utils.generateKeyPairSync('ed25519')
    fs.writeFileSync(keyPath, key.private, { mode: 0o600 })
    const server = await startServer({
        baseDir,
        outsideDir,
        port: Number(process.env.E2E_SSH_PORT || 22222),
        authorizedPublicKey: key.public,
    })
    console.log('READY', server.port, keyPath)
}

main().catch(e => { console.error(e); process.exit(1) })
