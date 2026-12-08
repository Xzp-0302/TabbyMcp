/* eslint-disable */
'use strict'
// Usage: node test/screenshot.js "<setup expression>" "<output.png>"
const fs = require('fs')
async function main () {
    const expr = process.argv[2] || 'true'
    const out = process.argv[3] || 'shot.png'
    const list = await fetch('http://127.0.0.1:9333/json/list').then(r => r.json())
    const page = list.find(t => t.type === 'page')
    const ws = new WebSocket(page.webSocketDebuggerUrl)
    const pending = new Map()
    let id = 0
    await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej })
    ws.onmessage = ev => {
        const msg = JSON.parse(ev.data)
        if (msg.id && pending.has(msg.id)) {
            const { resolve, reject } = pending.get(msg.id)
            pending.delete(msg.id)
            msg.error ? reject(new Error(JSON.stringify(msg.error))) : resolve(msg.result)
        }
    }
    const send = (method, params = {}) => new Promise((resolve, reject) => {
        const mid = ++id
        pending.set(mid, { resolve, reject })
        ws.send(JSON.stringify({ id: mid, method, params }))
    })
    await send('Runtime.enable')
    await send('Page.enable')
    const width = Number(process.env.SHOT_W || 0)
    const height = Number(process.env.SHOT_H || 0)
    if (width) {
        await send('Emulation.setDeviceMetricsOverride', { width, height: height || 800, deviceScaleFactor: 1, mobile: false })
    }
    const r = await send('Runtime.evaluate', { expression: expr, awaitPromise: true, returnByValue: true })
    if (r.exceptionDetails) {
        console.error('eval error:', r.exceptionDetails.exception?.description || r.exceptionDetails.text)
    } else if (r.result && r.result.value !== undefined) {
        console.log(JSON.stringify(r.result.value))
    }
    await new Promise(res => setTimeout(res, 400))
    const shot = await send('Page.captureScreenshot', { format: 'png' })
    fs.writeFileSync(out, Buffer.from(shot.data, 'base64'))
    console.log('saved', out)
    ws.close()
}
main().catch(e => { console.error(e); process.exit(1) })
