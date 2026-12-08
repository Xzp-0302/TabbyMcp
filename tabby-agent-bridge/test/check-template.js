/* eslint-disable */
'use strict'
require('./stubs')
const path = require('path')
const { parseTemplate } = require('@angular/compiler')
const mod = require('../test-build/components/settingsTab.component')
const meta = mod.AgentBridgeSettingsTabComponent.__componentMeta
if (!meta || !meta.template) {
    console.error('no template metadata captured')
    process.exit(1)
}
const parsed = parseTemplate(meta.template, 'agentBridge.html', { preserveWhitespaces: false })
const errors = (parsed.errors || []).filter(e => e.level === 'error')
if (errors.length) {
    for (const e of errors) {
        console.error(`line ${e.line}:${e.column} — ${e.msg}`)
    }
    process.exit(1)
}
console.log(`template parsed: ${parsed.nodes.length} top-level nodes, 0 errors; styles: ${meta.styles && meta.styles.length}`)
