import { Injectable } from '@angular/core'
import { AgentRecord, Grant, ToolName } from '../api'
import { StoreService } from './store.service'
import { BridgeError } from './ssh.service'
import { findAllowlistViolation, isLocalPathAllowed, isRemotePathAllowed, matchesCommandPattern, normalizeCommandForDeny, splitShellSegments } from '../utils'

export interface AuthorizedCall {
    grant: Grant
    timeoutSec?: number
    maxOutputBytes?: number
}

/**
 * Central authorization: agent state, server grant, per-tool scope, command rules,
 * path roots, payload limits and rate limiting. Everything is deny-by-default.
 */
@Injectable({ providedIn: 'root' })
export class PolicyService {
    private windows = new Map<string, { start: number, count: number }>()
    private inFlight = 0

    constructor (private store: StoreService) { }

    get activeOperations (): number {
        return this.inFlight
    }

    acquireSlot (): () => void {
        const max = Math.max(1, this.store.store.settings.maxConcurrentOps)
        if (this.inFlight >= max) {
            throw new BridgeError('SERVER_BUSY', `并发操作数已达上限 (${max})，请稍后重试`)
        }
        this.inFlight++
        let released = false
        return () => {
            if (!released) {
                released = true
                this.inFlight = Math.max(0, this.inFlight - 1)
            }
        }
    }

    checkRate (agentId: string): void {
        const limit = Math.max(1, this.store.store.settings.rateLimitPerMin)
        const now = Date.now()
        const window = this.windows.get(agentId)
        if (!window || now - window.start > 60_000) {
            this.windows.set(agentId, { start: now, count: 1 })
            return
        }
        window.count++
        if (window.count > limit) {
            throw new BridgeError('RATE_LIMITED', `请求频率超过 ${limit} 次/分钟`)
        }
    }

    resetRate (agentId?: string): void {
        if (agentId) {
            this.windows.delete(agentId)
        } else {
            this.windows.clear()
        }
    }

    authorize (agent: AgentRecord, tool: ToolName, serverId: string | undefined, args: any): AuthorizedCall {
        if (!agent.enabled) {
            throw new BridgeError('AGENT_DISABLED', '该 Agent 已被禁用')
        }
        if (tool === 'get_audit_trail' || tool === 'list_servers') {
            return { grant: null }
        }
        if (!serverId) {
            throw new BridgeError('SERVER_REQUIRED', '缺少 server_id 参数')
        }
        const profile = this.store.profileById(serverId)
        if (!profile) {
            throw new BridgeError('SERVER_NOT_FOUND', '服务器不存在或已被从 Tabby 中删除')
        }
        const grant = this.store.getGrant(agent.id, serverId)
        if (!grant || !grant.enabled) {
            throw new BridgeError('NOT_GRANTED', '该 Agent 未被授权访问此服务器')
        }

        switch (tool) {
        case 'ssh_exec': {
            const policy = grant.exec
            if (policy.mode === 'none') {
                throw new BridgeError('TOOL_DISABLED', '该服务器未向此 Agent 开放 SSH 命令执行')
            }
            const command = String(args?.command ?? '')
            if (!command.trim()) {
                throw new BridgeError('INVALID_COMMAND', '命令不能为空')
            }
            const forDeny = normalizeCommandForDeny(command)
            const denied = (policy.deny ?? []).find(p =>
                matchesCommandPattern(p, command, true) ||
                matchesCommandPattern(p, forDeny, true) ||
                splitShellSegments(command).some(seg => matchesCommandPattern(p, seg, true)))
            if (denied) {
                throw new BridgeError('COMMAND_DENIED', `命令匹配拒绝规则: ${denied}`)
            }
            if (policy.mode === 'allowlist') {
                const violation = findAllowlistViolation(command)
                if (violation) {
                    throw new BridgeError('COMMAND_NOT_ALLOWED', violation)
                }
                const segments = splitShellSegments(command)
                if (!segments.length) {
                    throw new BridgeError('INVALID_COMMAND', '命令不能为空')
                }
                const blocked = segments.find(seg => !(policy.allow ?? []).some(p => matchesCommandPattern(p, seg)))
                if (blocked) {
                    throw new BridgeError('COMMAND_NOT_ALLOWED', `命令片段未匹配任何允许规则: ${blocked}`)
                }
            }
            return {
                grant,
                timeoutSec: Math.min(Number(args?.timeout_sec) || policy.maxTimeoutSec, policy.maxTimeoutSec),
                maxOutputBytes: Math.min(Number(args?.max_output_bytes) || policy.maxOutputBytes, policy.maxOutputBytes),
            }
        }
        case 'scp_upload': {
            const policy = grant.upload
            if (!policy.enabled) {
                throw new BridgeError('TOOL_DISABLED', '未向此 Agent 开放上传')
            }
            if (!policy.remoteRoots.length) {
                throw new BridgeError('NO_REMOTE_ROOTS', '上传未配置允许的远端目录')
            }
            const remotePath = String(args?.remote_path ?? '')
            if (!isRemotePathAllowed(remotePath, policy.remoteRoots)) {
                throw new BridgeError('PATH_NOT_ALLOWED', '目标路径不在授权范围内')
            }
            if (args?.local_path && !isLocalPathAllowed(String(args.local_path), grant.local.readRoots)) {
                throw new BridgeError('LOCAL_PATH_NOT_ALLOWED', '本地源路径不在授权的读取范围内')
            }
            return { grant }
        }
        case 'scp_download': {
            const policy = grant.download
            if (!policy.enabled) {
                throw new BridgeError('TOOL_DISABLED', '未向此 Agent 开放下载')
            }
            if (!policy.remoteRoots.length) {
                throw new BridgeError('NO_REMOTE_ROOTS', '下载未配置允许的远端目录')
            }
            const remotePath = String(args?.remote_path ?? '')
            if (!isRemotePathAllowed(remotePath, policy.remoteRoots)) {
                throw new BridgeError('PATH_NOT_ALLOWED', '源路径不在授权范围内')
            }
            if (args?.local_path && !isLocalPathAllowed(String(args.local_path), grant.local.writeRoots)) {
                throw new BridgeError('LOCAL_PATH_NOT_ALLOWED', '本地目标路径不在授权的写入范围内')
            }
            return { grant }
        }
        case 'sftp_list': {
            const policy = grant.list
            if (!policy.enabled) {
                throw new BridgeError('TOOL_DISABLED', '未向此 Agent 开放目录浏览')
            }
            if (!policy.remoteRoots.length) {
                throw new BridgeError('NO_REMOTE_ROOTS', '目录浏览未配置允许的远端目录')
            }
            if (!isRemotePathAllowed(String(args?.remote_path ?? ''), policy.remoteRoots)) {
                throw new BridgeError('PATH_NOT_ALLOWED', '目录不在授权范围内')
            }
            return { grant }
        }
        default:
            throw new BridgeError('UNKNOWN_TOOL', `未知工具: ${tool}`)
        }
    }
}
