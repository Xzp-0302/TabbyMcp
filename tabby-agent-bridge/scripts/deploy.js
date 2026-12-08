#!/usr/bin/env node
/**
 * Copies a built plugin into a Tabby plugins directory.
 *
 * Usage:
 *   node scripts/deploy.js [targetRoot]
 * Default target: %APPDATA%/tabby/plugins (Windows), ~/.config/tabby/plugins otherwise.
 */
'use strict'

const fs = require('fs')
const os = require('os')
const path = require('path')

const root = path.resolve(__dirname, '..')
const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'))

if (!/^tabby-[a-zA-Z0-9._-]+$/.test(pkg.name) || !(pkg.keywords || []).includes('tabby-plugin')) {
    console.error('package.json must have a tabby-* name and the "tabby-plugin" keyword')
    process.exit(1)
}
if (!fs.existsSync(path.join(root, 'dist', 'index.js'))) {
    console.error('dist/index.js is missing; run npm run build first')
    process.exit(1)
}

function defaultPluginsDir () {
    if (process.platform === 'win32') {
        return path.join(process.env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming'), 'tabby', 'plugins')
    }
    if (process.platform === 'darwin') {
        return path.join(os.homedir(), 'Library', 'Application Support', 'tabby', 'plugins')
    }
    return path.join(process.env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config'), 'tabby', 'plugins')
}

const pluginsDir = path.resolve(process.argv[2] || defaultPluginsDir())
// Tabby discovers user plugins through NODE_PATH entries of `<plugins>/node_modules`
// (this is also where its own plugin manager installs npm packages).
const modulesDir = path.join(pluginsDir, 'node_modules')
const dest = path.join(modulesDir, pkg.name)
const rootManifest = path.join(pluginsDir, 'package.json')

fs.mkdirSync(dest, { recursive: true })
if (!fs.existsSync(rootManifest)) {
    fs.writeFileSync(rootManifest, JSON.stringify({ name: 'tabby-user-plugins', private: true }, null, 2) + '\n')
}
for (const entry of ['package.json', 'dist', 'bin', 'README.md', 'SECURITY.md', 'DEPLOY.md', 'LICENSE']) {
    const from = path.join(root, entry)
    if (!fs.existsSync(from)) {
        continue
    }
    const to = path.join(dest, entry)
    fs.cpSync(from, to, { recursive: true })
}

console.log(`Deployed ${pkg.name}@${pkg.version} -> ${dest}`)
console.log('Restart Tabby, then open Settings -> Agent SSH Bridge.')
