/* eslint-disable */
// Minimal host stubs so the plugin's services can run headlessly under Node.
'use strict'

const Module = require('module')
const os = require('os')
const path = require('path')
const fs = require('fs')

const identityDecorator = (target) => target
const propertyDecorator = () => () => undefined

const angularCore = {
    Injectable: () => identityDecorator,
    Component: (meta) => (target) => { target.__componentMeta = meta; return target },
    NgModule: () => identityDecorator,
    Input: propertyDecorator,
    Output: propertyDecorator,
    HostBinding: propertyDecorator,
    Inject: () => identityDecorator,
    Optional: () => identityDecorator,
    ViewChild: propertyDecorator,
    NgZone: class {},
    ChangeDetectorRef: class {},
    ApplicationRef: class {},
    ElementRef: class {},
    LOCALE_ID: 'LOCALE_ID',
    EventEmitter: class {
        constructor () {
            this.listeners = []
        }
        subscribe (fn) {
            this.listeners.push(fn)
            return { unsubscribe: () => {} }
        }
        emit (v) {
            this.listeners.forEach(fn => fn(v))
        }
    },
}

class Logger {
    constructor (name) { this.name = name }
    debug () { if (process.env.TEST_VERBOSE) console.log('[debug]', ...arguments) }
    info () { if (process.env.TEST_VERBOSE) console.log('[info]', ...arguments) }
    warn () { if (process.env.TEST_VERBOSE) console.warn('[warn]', ...arguments) }
    error () { if (process.env.TEST_VERBOSE) console.error('[error]', ...arguments) }
}

class LogService {
    create (name) { return new Logger(name) }
}

class BaseComponent {
    constructor () { this.destroyed$ = { emit () {}, subscribe () { return { unsubscribe () {} } } } }
    ngOnDestroy () {}
}

class ConfigService {
    constructor () {
        this.store = { profiles: [] }
        this.ready$ = { subscribe (fn) { fn && fn(); return { unsubscribe () {} } }, toPromise: async () => undefined }
    }
    async save () {}
}

class PlatformService {
    constructor (configPath) { this.configPath = configPath }
    getConfigPath () { return this.configPath }
    getAppVersion () { return 'test' }
    setClipboard () {}
    readClipboard () { return '' }
    async showMessageBox () { return { response: 1 } }
    async pickDirectory () { return null }
    openPath () {}
    async openExternal () {}
    revealPath () {}
}

class VaultService {
    constructor (opts) {
        this.enabled = Boolean(opts && opts.enabled)
        this.secrets = (opts && opts.secrets) || {}
    }
    isEnabled () { return this.enabled }
    async isAvailable () { return this.enabled }
    async getSecret (type, key) { return this.secrets[type + ':' + JSON.stringify(key)] || null }
    async addSecret () {}
    async removeSecret () {}
    async load () { return null }
}

class FileProvidersService {
    async retrieveFile () { return Buffer.alloc(0) }
}

class AppService {
    constructor () { this.ready$ = { subscribe () { return { unsubscribe () {} } } } }
    openNewTabRaw () {}
}

class TranslateService {
    instant (s) { return s }
    get () { return { subscribe () {} } }
}

const tabbyCore = {
    BaseComponent,
    Logger,
    LogService,
    ConfigService,
    PlatformService,
    VaultService,
    FileProvidersService,
    AppService,
    TranslateService,
    ProfilesService: class {},
    BOOTSTRAP_DATA: 'BOOTSTRAP_DATA',
}

const tabbySettings = {
    SettingsTabProvider: class {},
}

const stubs = {
    '@angular/core': angularCore,
    '@angular/common': { CommonModule: class {} },
    '@angular/forms': { FormsModule: class {} },
    'tabby-core': tabbyCore,
    'tabby-settings': tabbySettings,
    '@electron/remote': {
        app: { getPath: () => process.env.TEST_TABBY_DATA || path.join(os.homedir(), '.tabby-test') },
        shell: { showItemInFolder () {}, openPath () {}, openExternal () {} },
        dialog: {},
        getCurrentWindow: () => ({}),
    },
}

const originalLoad = Module._load
Module._load = function (request, parent, isMain) {
    if (Object.prototype.hasOwnProperty.call(stubs, request)) {
        return stubs[request]
    }
    return originalLoad.call(this, request, parent, isMain)
}

// Provide a default Tabby-like ConfigService instance other modules can share.
let sharedConfig = new ConfigService()
tabbyCore.__setProfiles = (profiles) => {
    sharedConfig.store.profiles = profiles
}
tabbyCore.__config = sharedConfig

module.exports = {
    tabbyCore,
    sharedConfig,
    makePlatform: (dir) => new PlatformService(path.join(dir, 'config.yaml')),
    makeLog: () => new LogService(),
    makeVault: (opts) => new VaultService(opts),
    makeFileProviders: () => new FileProvidersService(),
}
