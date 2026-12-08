/**
 * Minimal ambient declarations for the host application.
 *
 * Tabby loads plugin bundles with webpack externals pointing at its own copies of
 * Angular / tabby-core / tabby-settings, so these declarations only exist to type the
 * small surface this plugin touches. They intentionally keep host APIs loose: the real
 * contracts live in the Tabby installation and vary between releases.
 */

declare module '@angular/core' {
    export const Component: any
    export const Injectable: any
    export const NgModule: any
    export const Input: any
    export const Output: any
    export const HostBinding: any
    export const Inject: any
    export const Optional: any
    export const ViewChild: any
    export class NgZone {
        run<T> (fn: () => T): T
        runOutsideAngular<T> (fn: () => T): T
    }
    export class ChangeDetectorRef {
        detectChanges (): void
        markForCheck (): void
    }
    export const ApplicationRef: any
    export const ElementRef: any
    export const LOCALE_ID: any
    export class EventEmitter<T = any> {
        subscribe (fn: (value: T) => void): { unsubscribe: () => void }
        emit (value: T): void
    }
    export interface OnDestroy {
        ngOnDestroy (): void
    }
    export interface OnInit {
        ngOnInit (): void
    }
}

declare module '@angular/common' {
    export const CommonModule: any
}

declare module '@angular/forms' {
    export const FormsModule: any
}

declare module '@angular/platform-browser' {
    export const BrowserModule: any
}

declare module '@ng-bootstrap/ng-bootstrap' {
    export const NgbModule: any
    export const NgbModal: any
}

declare module 'rxjs' {
    export interface Observable<T> {
        subscribe (next?: (value: T) => void, error?: (err: any) => void, complete?: () => void): { unsubscribe: () => void }
        toPromise (): Promise<T>
        pipe (...args: any[]): Observable<any>
        subscribe (observer: any): { unsubscribe: () => void }
    }
}

declare module 'tabby-core' {
    import { EventEmitter, OnDestroy } from '@angular/core'

    export class BaseComponent implements OnDestroy {
        destroyed$: EventEmitter<void>
        ngOnDestroy (): void
    }

    export class Logger {
        debug (...args: any[]): void
        info (...args: any[]): void
        warn (...args: any[]): void
        error (...args: any[]): void
    }

    export class LogService {
        create (name: string): Logger
    }

    export class ConfigService {
        store: any
        ready$: any
        save (): Promise<void>
    }

    export abstract class ConfigProvider {
        defaults: any
        platformDefaults: Record<string, any>
    }

    export class ProfilesService {
        getProfiles (): Promise<any[]>
        getProfileGroups (options?: any): Promise<any[]>
        openNewTabForProfile (profile: any): Promise<void>
    }

    export abstract class PlatformService {
        getConfigPath (): string | null
        getAppVersion (): string
        showMessageBox (options: any): Promise<{ response: number }>
        pickDirectory (): Promise<string | null>
        openPath (path: string): void
        openExternal (url: string): Promise<void>
        setClipboard (content: { text: string }): void
        readClipboard (): string
        exec (app: string, argv: string[]): Promise<void>
        isProcessRunning (name: string): Promise<boolean>
    }

    export class VaultService {
        isEnabled (): boolean
        isAvailable (): Promise<boolean>
        getSecret (type: string, key: any): Promise<{ type: string, key: any, value: string } | null>
        addSecret (secret: any): Promise<void>
        removeSecret (type: string, key: any): Promise<void>
        load (passphrase?: string): Promise<any>
    }

    export abstract class FileProvider { }

    export class FileProvidersService {
        retrieveFile (uri: string): Promise<Buffer>
    }

    export class AppService {
        ready$: any
        openNewTabRaw (params: any): void
    }

    export class TranslateService {
        instant (key: string, params?: any): string
        get (key: string): any
    }

    export interface Profile {
        id: string
        type: string
        name: string
        options?: any
    }

    export interface ProfileGroup {
        id: string
        name: string
    }

    export const BOOTSTRAP_DATA: any
}

declare module 'tabby-settings' {
    export abstract class SettingsTabProvider {
        id: string
        icon: string
        title: string
        weight: number
        prioritized: boolean
        getComponentType (): any
    }
}

declare module '@electron/remote' {
    export const app: {
        getPath (name: string): string
        getVersion (): string
        getAppPath (): string
        getName (): string
    }
    export const shell: {
        openPath (path: string): Promise<string>
        showItemInFolder (path: string): void
        openExternal (url: string): Promise<void>
    }
    export const dialog: {
        showSaveDialog (options: any): Promise<{ canceled: boolean, filePath?: string }>
        showOpenDialog (options: any): Promise<{ canceled: boolean, filePaths: string[] }>
    }
    export function getCurrentWindow (): any
}

declare module 'keytar' {
    export function setPassword (service: string, account: string, password: string): Promise<void>
    export function getPassword (service: string, account: string): Promise<string | null>
    export function deletePassword (service: string, account: string): Promise<boolean>
}

declare module 'ssh2' {
    export interface ClientChannel {
        stderr: NodeJS.ReadableStream
        stdout: NodeJS.ReadableStream
        on (event: string, listener: (...args: any[]) => void): this
        close (): void
        end (data?: string): void
        write (data: string | Buffer): boolean
    }

    export interface SFTPWrapper {
        readdir (path: string, cb: (err: Error | null, entries?: any[]) => void): void
        stat (path: string, cb: (err: Error | null, stats?: any) => void): void
        readFile (path: string, cb: (err: Error | null, data?: Buffer) => void): void
        writeFile (path: string, data: Buffer, cb: (err: Error | null) => void): void
        createReadStream (path: string, options?: any): any
        createWriteStream (path: string, options?: any): any
        rename (src: string, dest: string, cb: (err: Error | null) => void): void
        unlink (path: string, cb: (err: Error | null) => void): void
        mkdir (path: string, cb: (err: Error | null) => void): void
        realpath (path: string, cb: (err: Error | null, resolved?: string) => void): void
    }

    export interface ConnectConfig {
        host: string
        port?: number
        username?: string
        password?: string
        privateKey?: string | Buffer
        passphrase?: string
        agent?: string
        tryKeyboard?: boolean
        readyTimeout?: number
        keepaliveInterval?: number
        keepaliveCountMax?: number
        algorithms?: any
        hostVerifier?: (key: Buffer, callback?: (valid: boolean) => void) => boolean | void
        debug?: (message: string) => void
    }

    export const utils: {
        parseKey (data: Buffer | string, passphrase?: string): any
    }

    export class Client {
        connect (config: ConnectConfig): this
        on (event: string, listener: (...args: any[]) => void): this
        once (event: string, listener: (...args: any[]) => void): this
        exec (command: string, options?: any, callback?: (err: Error | null, channel?: ClientChannel) => void): void
        forwardOut (srcIP: string, srcPort: number, dstIP: string, dstPort: number, callback: (err: Error | null, stream?: any) => void): void
        sftp (callback: (err: Error | null, sftp?: SFTPWrapper) => void): void
        end (): this
        destroy (): void
    }
}
