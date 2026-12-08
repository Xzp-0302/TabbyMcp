/* eslint-disable */
'use strict'
// Minimal in-process SSH/SFTP server used to exercise the plugin's transport
// without touching real infrastructure. The SFTP view maps `/srv/app` onto a
// temporary directory; `/srv/app/escape` deliberately resolves outside it.

const fs = require('fs')
const path = require('path')
const { Server, utils } = require('ssh2')
const { STATUS_CODE, OPEN_MODE } = require('ssh2/lib/protocol/SFTP.js')

function attrsOf (p) {
    const st = fs.statSync(p)
    return {
        mode: st.mode,
        uid: 0,
        gid: 0,
        size: st.size,
        atime: Math.floor(st.atimeMs / 1000),
        mtime: Math.floor(st.mtimeMs / 1000),
    }
}

function startServer (opts) {
    const base = path.resolve(opts.baseDir)
    const outside = path.resolve(opts.outsideDir)
    const keys = opts.keys || [utils.generateKeyPairSync('ed25519').private]
    const authorized = opts.authorizedPublicKey ? utils.parseKey(opts.authorizedPublicKey) : null

    const rootRemote = '/srv/app'
    const toLocal = remote => {
        if (remote.startsWith(rootRemote + '/escape')) {
            return path.join(outside, remote.slice((rootRemote + '/escape').length).replace(/^\/+/, ''))
        }
        if (remote === rootRemote || remote === rootRemote + '/') {
            return base
        }
        if (remote.startsWith(rootRemote + '/')) {
            return path.join(base, remote.slice(rootRemote.length + 1))
        }
        const rel = remote.replace(/^\/+/, '')
        return path.join(base, rel)
    }
    const toRemote = local => {
        const normalBase = base.toLowerCase()
        const normal = path.resolve(local)
        if (normal.toLowerCase().startsWith(normalBase)) {
            const rel = normal.slice(base.length).replace(/\\/g, '/')
            return rootRemote + (rel.startsWith('/') ? rel : '/' + rel)
        }
        return '/outside/' + path.basename(normal)
    }

    const server = new Server({ hostKeys: keys }, client => {
        client.on('error', () => { })
        client.on('authentication', ctx => {
            if (ctx.method === 'publickey') {
                if (!authorized || (ctx.key && Buffer.compare(ctx.key.data, authorized.getPublicSSH()) === 0)) {
                    ctx.accept()
                } else {
                    ctx.reject(['publickey'])
                }
            } else {
                ctx.reject(['publickey'])
            }
        })
        client.on('ready', () => {
            client.on('session', accept => {
                const session = accept()
                session.on('exec', (acceptExec, rejectExec, info) => {
                    const stream = acceptExec()
                    stream.on('error', () => { })
                    if (/^sleep/.test(info.command)) {
                        setTimeout(() => {
                            stream.write('slept\n')
                            stream.exit(0)
                            stream.end()
                        }, 3000)
                        return
                    }
                    stream.write('ran:' + info.command + '\n')
                    stream.stderr.write('')
                    stream.exit(0)
                    stream.end()
                })
                session.on('sftp', acceptSftp => {
                    const sftp = acceptSftp()
                    const handles = new Map()
                    const dirs = new Map()
                    let nextHandle = 1

                    const status = (id, code) => sftp.status(id, code)
                    const fail = (id, e) => {
                        const code = e && (e.code === 'ENOENT' ? STATUS_CODE.NO_SUCH_FILE : STATUS_CODE.FAILURE)
                        status(id, code)
                    }

                    sftp.on('REALPATH', (id, remote) => {
                        try {
                            const local = toLocal(remote)
                            if (!fs.existsSync(local)) {
                                return status(id, STATUS_CODE.NO_SUCH_FILE)
                            }
                            const real = fs.realpathSync(local)
                            const shown = real.toLowerCase().startsWith(base.toLowerCase()) ? toRemote(real) : toRemote(real)
                            sftp.name(id, [{ filename: shown, longname: shown, attrs: attrsOf(local) }])
                        } catch (e) {
                            fail(id, e)
                        }
                    })
                    sftp.on('STAT', (id, remote) => {
                        try {
                            sftp.attrs(id, attrsOf(toLocal(remote)))
                        } catch (e) {
                            fail(id, e)
                        }
                    })
                    sftp.on('LSTAT', (id, remote) => {
                        try {
                            sftp.attrs(id, attrsOf(toLocal(remote)))
                        } catch (e) {
                            fail(id, e)
                        }
                    })
                    sftp.on('OPEN', (id, remote, flags) => {
                        try {
                            let f = 'r'
                            if (flags & OPEN_MODE.WRITE) {
                                f = (flags & OPEN_MODE.APPEND) ? 'a' : ((flags & OPEN_MODE.TRUNC) ? 'w' : 'r+')
                            }
                            if ((flags & OPEN_MODE.CREATE) && f === 'r') {
                                f = 'r+'
                            }
                            const fd = fs.openSync(toLocal(remote), f)
                            const handle = Buffer.from(String(nextHandle++))
                            handles.set(handle.toString(), fd)
                            sftp.handle(id, handle)
                        } catch (e) {
                            fail(id, e)
                        }
                    })
                    sftp.on('WRITE', (id, handle, offset, data) => {
                        const fd = handles.get(handle.toString())
                        if (fd === undefined) {
                            return status(id, STATUS_CODE.FAILURE)
                        }
                        fs.write(fd, data, 0, data.length, offset, err => {
                            status(id, err ? STATUS_CODE.FAILURE : STATUS_CODE.OK)
                        })
                    })
                    sftp.on('READ', (id, handle, offset, length) => {
                        const fd = handles.get(handle.toString())
                        if (fd === undefined) {
                            return status(id, STATUS_CODE.FAILURE)
                        }
                        const st = fs.fstatSync(fd)
                        if (offset >= st.size) {
                            return status(id, STATUS_CODE.EOF)
                        }
                        const size = Math.min(length, st.size - offset)
                        const buf = Buffer.alloc(size)
                        fs.read(fd, buf, 0, size, offset, (err, read) => {
                            if (err) {
                                return status(id, STATUS_CODE.FAILURE)
                            }
                            sftp.data(id, buf.subarray(0, read))
                        })
                    })
                    sftp.on('FSTAT', (id, handle) => {
                        const fd = handles.get(handle.toString())
                        const st = fs.fstatSync(fd)
                        sftp.attrs(id, {
                            mode: st.mode, uid: 0, gid: 0, size: st.size,
                            atime: Math.floor(st.atimeMs / 1000), mtime: Math.floor(st.mtimeMs / 1000),
                        })
                    })
                    sftp.on('CLOSE', (id, handle) => {
                        const fd = handles.get(handle.toString())
                        if (fd !== undefined) {
                            try {
                                fs.closeSync(fd)
                            } catch { }
                            handles.delete(handle.toString())
                        }
                        status(id, STATUS_CODE.OK)
                    })
                    sftp.on('OPENDIR', (id, remote) => {
                        try {
                            const local = toLocal(remote)
                            if (!fs.statSync(local).isDirectory()) {
                                return status(id, STATUS_CODE.FAILURE)
                            }
                            const key = 'd' + nextHandle++
                            dirs.set(key, { local, sent: false })
                            sftp.handle(id, Buffer.from(key))
                        } catch (e) {
                            fail(id, e)
                        }
                    })
                    sftp.on('READDIR', (id, handle) => {
                        const entry = dirs.get(handle.toString())
                        if (!entry) {
                            return status(id, STATUS_CODE.FAILURE)
                        }
                        if (entry.sent) {
                            return status(id, STATUS_CODE.EOF)
                        }
                        entry.sent = true
                        const names = fs.readdirSync(entry.local)
                        sftp.name(id, names.map(name => ({
                            filename: name,
                            longname: name,
                            attrs: attrsOf(path.join(entry.local, name)),
                        })))
                    })
                    sftp.on('RENAME', (id, oldRemote, newRemote) => {
                        try {
                            fs.renameSync(toLocal(oldRemote), toLocal(newRemote))
                            status(id, STATUS_CODE.OK)
                        } catch (e) {
                            fail(id, e)
                        }
                    })
                    sftp.on('UNLINK', (id, remote) => {
                        try {
                            fs.unlinkSync(toLocal(remote))
                            status(id, STATUS_CODE.OK)
                        } catch (e) {
                            fail(id, e)
                        }
                    })
                })
            })
        })
    })

    return new Promise((resolve, reject) => {
        server.once('error', reject)
        server.listen(opts.port || 0, '127.0.0.1', () => {
            const address = server.address()
            resolve({
                port: address.port,
                close: () => new Promise(res => server.close(() => res())),
            })
        })
    })
}

module.exports = { startServer }
