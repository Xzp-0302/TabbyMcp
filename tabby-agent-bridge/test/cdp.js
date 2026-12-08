/* eslint-disable */
'use strict'
// Tiny CDP client used for E2E checks against an isolated Tabby instance.

async function main () {
    const expression = process.argv[2] || 'document.body.innerText.slice(0,3000)'
    const list = await fetch('http://127.0.0.1:9333/json/list').then(r => r.json())
    const page = list.find(t => t.type === 'page')
    if (!page) throw new Error('no page target')
    const ws = new WebSocket(page.webSocketDebuggerUrl)
    const pending = new Map()
    const events = []
    let id = 0
    await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej })
    ws.onmessage = ev => {
        const msg = JSON.parse(ev.data)
        if (msg.id && pending.has(msg.id)) {
            const { resolve, reject } = pending.get(msg.id)
            pending.delete(msg.id)
            msg.error ? reject(new Error(JSON.stringify(msg.error))) : resolve(msg.result)
        } else if (msg.method === 'Runtime.consoleAPICalled') {
            events.push({ type: msg.params.type, text: msg.params.args.map(a => a.value ?? a.description ?? '').join(' ') })
        } else if (msg.method === 'Runtime.exceptionThrown') {
            events.push({ type: 'exception', text: msg.params.exceptionDetails.exception?.description || msg.params.exceptionDetails.text })
        } else if (msg.method === 'Log.entryAdded') {
            events.push({ type: msg.params.entry.level, text: msg.params.entry.text })
        }
    }
    const send = (method, params = {}) => new Promise((resolve, reject) => {
        const mid = ++id
        pending.set(mid, { resolve, reject })
        ws.send(JSON.stringify({ id: mid, method, params }))
    })
    await send('Runtime.enable')
    await send('Log.enable')
    const result = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true })
    console.log(JSON.stringify(result.result.value ?? result.result.description, null, 2))
    if (events.length) {
        console.error('--- console/events ---')
        for (const e of events.slice(-40)) {
            console.error(`[${e.type}] ${String(e.text).slice(0, 800)}`)
        }
    }
    ws.close()
}
main().catch(e => { console.error(e); process.exit(1) })
