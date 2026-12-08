import * as os from 'os'
import * as path from 'path'
import { ChangeDetectorRef, Component, ElementRef, HostBinding, Inject, NgZone, OnInit, OnDestroy } from '@angular/core'
import { BaseComponent, PlatformService } from 'tabby-core'
import { AgentRecord, AuditEntry, DiscoveredAgent, DiscoveredServer, Grant } from '../api'
import { BridgeService, ServerTestResult } from '../services/bridge.service'
import { formatBytes } from '../utils'

export interface ExecTemplate {
    id: string
    name: string
    group: string
    desc: string
    /** Extra warning shown before applying (e.g. write-capable presets). */
    risk?: string
    commands: string[]
}

/**
 * Curated allowlist presets. Every pattern is a single simple command: no
 * pipes, redirection or substitution, because allowlist mode validates each
 * shell segment and rejects those operators.
 */
export const EXEC_TEMPLATES: ExecTemplate[] = [
    {
        id: 'status',
        name: '基础状态',
        group: '基础',
        desc: '主机、负载、内存、磁盘',
        commands: [
            'uptime',
            'whoami',
            'hostname',
            'uname -a',
            'date',
            'df -h',
            'df -i',
            'free -m',
            'nproc',
        ],
    },
    {
        id: 'readonly',
        name: '只读运维',
        group: '基础',
        desc: '查看系统与目录，不改动任何内容',
        commands: [
            'id',
            'pwd',
            'ls',
            'ls -la *',
            'ls -lah *',
            'cat /etc/os-release',
            'cat /etc/hostname',
            'cat /proc/loadavg',
            'stat *',
            'file *',
            'wc -l *',
            'du -sh *',
            'env',
            'printenv',
        ],
    },
    {
        id: 'process',
        name: '进程与资源',
        group: '基础',
        desc: '进程列表、资源占用、端口持有者',
        commands: [
            'ps aux',
            'ps -ef',
            'top -b -n 1',
            'pgrep -a *',
            'pidof *',
            'lsof -p *',
        ],
    },
    {
        id: 'logs',
        name: '日志排查',
        group: '诊断',
        desc: '系统日志、内核日志、应用日志尾部',
        commands: [
            'journalctl -n 200',
            'journalctl -n 200 --no-pager',
            'journalctl -u * -n 200 --no-pager',
            'journalctl --since *',
            'dmesg -T',
            'tail -n 200 *',
            'tail -n 500 *',
            'cat /var/log/syslog',
            'cat /var/log/messages',
        ],
    },
    {
        id: 'systemd',
        name: 'systemd 服务',
        group: '运维',
        desc: '查看与控制服务（含重启、停止）',
        risk: '包含 start/stop/restart，会改变服务状态',
        commands: [
            'systemctl status *',
            'systemctl is-active *',
            'systemctl is-enabled *',
            'systemctl list-units *',
            'systemctl list-unit-files *',
            'systemctl start *',
            'systemctl stop *',
            'systemctl restart *',
            'systemctl reload *',
            'systemctl daemon-reload',
        ],
    },
    {
        id: 'network',
        name: '网络诊断',
        group: '诊断',
        desc: '监听端口、路由、连通性、DNS',
        commands: [
            'ss -tunlp',
            'ss -s',
            'netstat -tunlp',
            'ip addr',
            'ip route',
            'ip link',
            'ping -c 4 *',
            'curl -I *',
            'curl -sS -m 10 *',
            'dig *',
            'nslookup *',
            'traceroute -m 15 *',
        ],
    },
    {
        id: 'security',
        name: '安全审计',
        group: '诊断',
        desc: '登录记录、防火墙、SELinux 状态',
        commands: [
            'last -n 20',
            'who',
            'w',
            'ufw status',
            'ufw status verbose',
            'iptables -L -n',
            'firewall-cmd --list-all',
            'getenforce',
        ],
    },
    {
        id: 'docker',
        name: 'Docker 容器',
        group: '容器',
        desc: '列表、日志、巡检、资源占用',
        commands: [
            'docker ps',
            'docker ps -a',
            'docker ps --format *',
            'docker images',
            'docker logs --tail 200 *',
            'docker logs --tail 1000 *',
            'docker inspect *',
            'docker stats --no-stream',
            'docker version',
            'docker info',
            'docker port *',
            'docker top *',
            'docker system df',
            'docker volume ls',
            'docker network ls',
            'docker compose ps',
            'docker compose ps -a',
        ],
    },
    {
        id: 'compose',
        name: 'Docker Compose',
        group: '容器',
        desc: '编排状态、日志、配置与启停',
        risk: '包含 up/down/restart，会改变容器状态',
        commands: [
            'docker compose ps',
            'docker compose ps -a',
            'docker compose logs --tail 200 *',
            'docker compose logs --tail 1000 *',
            'docker compose config',
            'docker compose images',
            'docker compose top',
            'docker compose up -d',
            'docker compose up -d *',
            'docker compose restart *',
            'docker compose stop *',
            'docker compose pull',
            'docker compose pull *',
        ],
    },
    {
        id: 'k8s-read',
        name: 'Kubernetes 只读',
        group: '容器',
        desc: '查询资源、日志、事件、滚动状态',
        commands: [
            'kubectl get *',
            'kubectl describe *',
            'kubectl logs *',
            'kubectl logs --tail=200 *',
            'kubectl logs --tail=1000 *',
            'kubectl top *',
            'kubectl version',
            'kubectl cluster-info',
            'kubectl config view',
            'kubectl config current-context',
            'kubectl api-resources',
            'kubectl explain *',
            'kubectl rollout status *',
            'kubectl rollout history *',
        ],
    },
    {
        id: 'k8s-write',
        name: 'Kubernetes 变更',
        group: '容器',
        desc: '发布、伸缩、重启、回滚',
        risk: '会修改集群资源，请仅在确有需要时授予',
        commands: [
            'kubectl apply -f *',
            'kubectl set image *',
            'kubectl scale *',
            'kubectl rollout restart *',
            'kubectl rollout undo *',
            'kubectl delete pod *',
            'kubectl annotate *',
            'kubectl label *',
        ],
    },
    {
        id: 'git',
        name: 'Git 部署',
        group: '运维',
        desc: '查看仓库状态与拉取代码',
        risk: '包含 pull/fetch，会改动工作目录',
        commands: [
            'git -C * status',
            'git -C * log --oneline -n 20',
            'git -C * rev-parse HEAD',
            'git -C * branch --show-current',
            'git -C * fetch',
            'git -C * pull',
        ],
    },
    {
        id: 'runtime',
        name: '运行时版本',
        group: '运维',
        desc: 'Node、Python、Java、Go、PHP 版本',
        commands: [
            'node -v',
            'npm -v',
            'npm run *',
            'python3 --version',
            'pip3 --version',
            'java -version',
            'go version',
            'php -v',
            'ruby -v',
            'docker --version',
        ],
    },
    {
        id: 'db',
        name: '数据库只读',
        group: '运维',
        desc: 'Redis/MySQL/PostgreSQL 健康检查',
        commands: [
            'redis-cli ping',
            'redis-cli info',
            'redis-cli info *',
            'redis-cli dbsize',
            'pg_isready',
            'psql -l',
            'mysqladmin status',
            'mysqladmin ping',
        ],
    },
    {
        id: 'web',
        name: 'Web 服务',
        group: '运维',
        desc: 'Nginx/Apache/PM2 状态与重载',
        risk: '包含 reload/restart，会重载服务',
        commands: [
            'nginx -t',
            'nginx -v',
            'systemctl status nginx',
            'systemctl reload nginx',
            'apachectl configtest',
            'pm2 list',
            'pm2 status',
            'pm2 logs --nostream *',
            'pm2 restart *',
        ],
    },
]

const USER_SUGGESTIONS = ['root', 'ubuntu', 'deploy', 'admin', 'ec2-user', 'centos', 'opc', 'git']
const ROOT_PRESETS = ['/srv/app', '/var/www', '/home', '/opt', '/tmp']

/**
 * Independent management surface for the bridge, registered as a Tabby settings
 * tab. All privileged actions go through BridgeService, which audits them.
 */
@Component({
    selector: 'agent-bridge-settings-tab',
    template: `
<div class="ab-root">
    <header class="ab-header">
        <div class="ab-title">
            <div class="ab-logo"><i class="fas fa-shield-alt"></i></div>
            <div>
                <h2>Agent SSH Bridge</h2>
                <div class="ab-sub">让本机 Agent 以最小权限、可审计的方式使用 Tabby 中已配置的 SSH 服务器</div>
            </div>
        </div>
        <div class="ab-server-state">
            <span class="ab-dot" [class.on]="status.running" [class.off]="!status.running"></span>
            <div>
                <div class="ab-state-label">{{ status.running ? '服务运行中' : '服务未运行' }}</div>
                <div class="ab-muted">{{ stateDetail }}</div>
            </div>
            <button class="btn btn-sm" [ngClass]="status.running ? 'btn-outline-danger' : 'btn-primary'" (click)="toggleServer()" [disabled]="busy">
                {{ status.running ? '停止' : '启动' }}
            </button>
        </div>
    </header>

    <div class="ab-message" *ngIf="message" [class.err]="messageType === 'error'" [class.ok]="messageType === 'ok'">
        <i class="fas" [ngClass]="messageType === 'error' ? 'fa-exclamation-triangle' : 'fa-check-circle'"></i>
        <span>{{ message }}</span>
        <button class="ab-close" (click)="message = ''">&times;</button>
    </div>

    <div class="ab-token-banner" *ngIf="revealedToken && section === 'agents'">
        <div class="ab-token-line">
            <i class="fas fa-key"></i>
            <span class="ab-token-label">新令牌</span>
            <code class="ab-token">{{ revealedToken }}</code>
            <button class="btn btn-sm btn-primary" (click)="copyRevealedToken()">复制</button>
            <button class="btn btn-sm btn-secondary" (click)="revealedToken = null">保存并关闭</button>
        </div>
        <div class="ab-muted ab-small">仅显示一次；同时写入 0600 令牌文件供 stdio 桥接使用。请勿粘贴到聊天或版本库。</div>
    </div>

    <nav class="ab-tabs">
        <button *ngFor="let s of sections" class="ab-tab" [class.ab-active]="section === s.id" (click)="selectSection(s.id)">
            <i class="fas" [ngClass]="s.icon"></i> {{ s.label }}
        </button>
    </nav>

    <!-- ============================= STATUS ============================= -->
    <section *ngIf="section === 'status'">
        <div class="ab-grid-4">
            <div class="ab-stat">
                <div class="ab-stat-label">端点</div>
                <div class="ab-stat-value ab-mono ab-small">{{ endpoint }}</div>
                <button class="btn btn-sm btn-link p-0" (click)="copy(endpoint)">复制 MCP 地址</button>
            </div>
            <div class="ab-stat">
                <div class="ab-stat-label">运行时长</div>
                <div class="ab-stat-value">{{ uptimeText() }}</div>
                <div class="ab-muted">端口 {{ status.port || settings.port }}</div>
            </div>
            <div class="ab-stat">
                <div class="ab-stat-label">已处理请求</div>
                <div class="ab-stat-value">{{ status.requests }}</div>
                <div class="ab-muted">工具调用 {{ status.toolCalls }} 次</div>
            </div>
            <div class="ab-stat">
                <div class="ab-stat-label">拒绝 / 错误</div>
                <div class="ab-stat-value">{{ status.denied }}</div>
                <div class="ab-muted">全部记录在审计日志</div>
            </div>
        </div>

        <div class="ab-card" *ngIf="status.error || startError">
            <div class="ab-card-title"><i class="fas fa-exclamation-circle"></i> 启动问题</div>
            <div class="ab-error-text">{{ status.error || startError }}</div>
            <div class="ab-muted">如果端口被占用，通常是另一个 Tabby 窗口已启动桥接；也可在“安全设置”中更换端口。</div>
        </div>

        <div class="ab-two-col">
            <div class="ab-card">
                <div class="ab-card-title"><i class="fas fa-list-ol"></i> 三步接入</div>
                <ol class="ab-steps">
                    <li><b>创建 Agent</b>：在“Agent 与接入”中发现本机 Agent 并一键创建身份，每个 Agent 拥有独立令牌。</li>
                    <li><b>授权服务器</b>：只勾选允许的 Tabby 服务器，并设置命令白名单、远端目录与传输上限。</li>
                    <li><b>写入配置</b>：一键把 stdio 启动项写入 Agent 配置（自动备份），或复制命令手动执行。</li>
                </ol>
                <div class="ab-note">首次连接新服务器需要人工确认主机指纹，防止中间人攻击。</div>
            </div>
            <div class="ab-card">
                <div class="ab-card-title"><i class="fas fa-lock"></i> 安全边界</div>
                <ul class="ab-checks">
                    <li><i class="fas fa-check"></i> 仅绑定 <code>127.0.0.1</code>，校验 Host/Origin，拒绝 DNS rebinding。</li>
                    <li><i class="fas fa-check"></i> Bearer 令牌按 Agent 隔离，服务端仅存 scrypt 哈希。</li>
                    <li><i class="fas fa-check"></i> 权限默认全拒绝：命令、上传、下载、目录浏览分别授权。</li>
                    <li><i class="fas fa-check"></i> 凭据在调用时从 Tabby 保险库/系统钥匙串读取，不复制、不返回、不落盘。</li>
                    <li><i class="fas fa-check"></i> 审计日志哈希链式串联，可在“审计”页校验完整性。</li>
                </ul>
            </div>
        </div>

        <div class="ab-card">
            <div class="ab-card-title"><i class="fas fa-folder-open"></i> 数据目录</div>
            <div class="ab-mono ab-small ab-break">{{ dataDir }}</div>
            <div class="ab-row">
                <button class="btn btn-sm btn-secondary" (click)="openDataDir()">打开目录</button>
                <span class="ab-muted">store.json / agents/*.token / audit/*.jsonl</span>
            </div>
        </div>
    </section>

    <!-- ============================= AGENTS ============================= -->
    <section *ngIf="section === 'agents'">
        <div class="ab-card">
            <div class="ab-card-head">
                <div>
                    <div class="ab-card-title"><i class="fas fa-robot"></i> 本机 Agent <span class="ab-muted">({{ discovered.length }})</span></div>
                    <div class="ab-muted">自动发现 · 写入前备份 · 配置中不含令牌</div>
                </div>
                <div class="ab-actions">
                    <button class="btn btn-sm btn-secondary" (click)="toggleDiscovery()">{{ discoveryOpen ? '收起' : '展开' }}</button>
                    <button class="btn btn-sm btn-secondary" (click)="refreshAgents()" [disabled]="busy" title="重新扫描本机进程与已知 Agent 配置路径"><i class="fas fa-sync"></i> 重新扫描</button>
                </div>
            </div>

            <div *ngIf="discoveryOpen">
            <div class="ab-list ab-scroll">
                <div class="ab-listrow" *ngFor="let d of discovered">
                    <div class="ab-list-icon"><i class="fas" [ngClass]="agentIcon(d)"></i></div>
                    <div class="ab-list-main">
                        <div class="ab-list-title">
                            {{ d.name }}
                            <span class="ab-pill" [ngClass]="d.running ? 'ok' : 'muted'">{{ d.running ? '运行中' : '未运行' }}</span>
                            <span class="ab-pill" [ngClass]="d.configured ? 'info' : 'muted'">{{ d.configured ? '已写入配置' : '未写入配置' }}</span>
                            <span class="ab-pill warn" *ngIf="d.configExists && !d.writable">需手动配置</span>
                        </div>
                        <div class="ab-muted ab-small ab-break">{{ d.configPath || '未找到配置文件' }}</div>
                    </div>
                    <div class="ab-actions">
                        <button class="btn btn-sm btn-primary" (click)="oneClick(d)" [disabled]="busy" title="创建 Agent 身份并写入该客户端的 MCP 配置（先备份，不含令牌）">接入</button>
                        <button class="btn btn-sm btn-secondary" *ngIf="d.configured" (click)="disconnectTarget(d)" [disabled]="busy">移除</button>
                    </div>
                </div>
                <div class="ab-empty" *ngIf="!discovered.length">未发现本机 Agent，可在下方手动创建。</div>
            </div>

            <div class="ab-inline-create">
                <span class="ab-muted">未发现？</span>
                <input class="form-control form-control-sm" placeholder="自定义 Agent 名称" [(ngModel)]="newAgentName" />
                <button class="btn btn-sm btn-secondary" (click)="createManualAgent()" [disabled]="busy || !newAgentName.trim()">创建</button>
            </div>
            </div>
        </div>

        <div class="ab-split">
            <div class="ab-card ab-agent-list">
                <div class="ab-card-title"><i class="fas fa-users"></i> 已创建的身份</div>
                <div class="ab-empty" *ngIf="!agents.length">还没有 Agent。先在上方“接入”，或手动创建。</div>
                <button *ngFor="let a of agents" class="ab-agent-item" [class.ab-active]="a.id === selectedAgentId" (click)="selectAgent(a.id)">
                    <div class="ab-agent-name">
                        <i class="fas fa-circle" [class.ab-on]="a.enabled" [class.ab-off]="!a.enabled"></i>
                        {{ a.name }}
                    </div>
                    <div class="ab-muted ab-small">{{ a.tokenPrefix }} · {{ a.requestCount }} 次调用</div>
                </button>
            </div>

            <div class="ab-card ab-agent-detail" *ngIf="selectedAgent">
                <div class="ab-card-head">
                    <div class="ab-card-title"><i class="fas fa-user-shield"></i> {{ selectedAgent.name }}</div>
                    <label class="ab-switch">
                        <input type="checkbox" [checked]="selectedAgent.enabled" (change)="toggleAgent($event.target.checked)" />
                        <span>{{ selectedAgent.enabled ? '已启用' : '已禁用' }}</span>
                    </label>
                </div>

                <div class="ab-chiprow">
                    <div class="ab-chip"><span>令牌</span><code>{{ selectedAgent.tokenPrefix }}</code></div>
                    <div class="ab-chip"><span>创建</span>{{ fmtTime(selectedAgent.createdAt) }}</div>
                    <div class="ab-chip"><span>最近</span>{{ selectedAgent.lastSeenAt ? fmtTime(selectedAgent.lastSeenAt) : '从未调用' }}</div>
                    <div class="ab-chip"><span>客户端</span>{{ selectedAgent.lastClient || '—' }}</div>
                </div>

                <div class="ab-actions ab-mb">
                    <button class="btn btn-sm btn-secondary" (click)="rotateToken()" title="生成新令牌，旧令牌立即失效">轮换令牌</button>
                    <button class="btn btn-sm btn-secondary" (click)="copyToken()" title="把明文令牌复制到剪贴板，仅用于排查，用完请清空">复制令牌</button>
                    <button class="btn btn-sm btn-outline-danger" (click)="deleteAgent()" title="删除 Agent、令牌文件及所有服务器授权">删除</button>
                </div>

                <div class="ab-subhead">
                    <i class="fas fa-plug"></i> 接入配置
                    <span class="ab-muted">{{ configuredTargets.length }} / {{ discovered.length }} 已写入</span>
                </div>
                <div class="ab-config-line">
                    <select class="form-select form-select-sm" [(ngModel)]="configTargetId" title="选择要写入 stdio MCP 启动项的客户端；写入前会自动备份其配置">
                        <option value="">选择要接入的 Agent…</option>
                        <option *ngFor="let d of discovered" [value]="d.id">{{ d.name }}{{ d.configured ? '（已写入）' : '' }}{{ !d.writable ? '（需手动）' : '' }}</option>
                    </select>
                    <button class="btn btn-sm btn-primary" (click)="writeSelectedConfig()" [disabled]="busy || !configTargetId" title="把桥接启动项写入所选客户端配置（先备份，令牌不写入配置）">写入</button>
                    <button class="btn btn-sm btn-secondary" (click)="showSelectedSnippet()" [disabled]="busy || !configTargetId" title="生成可手动粘贴的 TOML/JSON 片段或 CLI 命令，不含令牌明文">命令</button>
                </div>
                <div class="ab-chiprow" *ngIf="configuredTargets.length">
                    <span class="ab-chip" *ngFor="let d of configuredTargets">
                        {{ d.name }}
                        <button class="ab-chip-x" (click)="removeConfig(d)" title="移除配置">&times;</button>
                    </span>
                </div>
                <div class="ab-note" *ngIf="configuredTargets.length">
                    配置已写入，但客户端不会热加载：请<strong>重启客户端或新开会话</strong>。WorkBuddy 还需在右上角「连接器管理 → 我的 MCP」点击<strong>信任</strong>，确认开关为开、工具数 6。
                    <br />对话中可以直接说：“用 Tabby 桥接列出服务器，然后在 Ubuntu-Docker-首尔 上执行 df -h”。
                </div>
                <div class="ab-snippet" *ngIf="snippetText">
                    <div class="ab-snippet-head">
                        <span>配置片段（不含令牌）</span>
                        <button class="btn btn-sm btn-link p-0" (click)="copy(snippetText)">复制</button>
                    </div>
                    <pre>{{ snippetText }}</pre>
                </div>

                <div class="ab-subhead"><i class="fas fa-server"></i> 服务器授权 <span class="ab-muted">未勾选 = 禁止访问</span></div>
                <div class="ab-list compact">
                    <div class="ab-grantrow" *ngFor="let s of servers">
                        <label class="ab-check">
                            <input type="checkbox" [checked]="hasGrant(s.id)" (change)="toggleGrant(s, $event.target.checked)" title="勾选授予此 Agent 访问该服务器的资格；命令/上传/下载仍需在“策略”里逐项开启" />
                            <b>{{ s.name }}</b>
                        </label>
                        <div class="ab-grant-meta">
                            <span class="ab-mono ab-small">{{ s.user || '未设置用户' }}@{{ s.host }}:{{ s.port }}</span>
                            <span class="ab-pill" *ngIf="hasGrant(s.id)">{{ grantSummary(s.id) }}</span>
                        </div>
                        <button class="btn btn-sm btn-secondary" *ngIf="hasGrant(s.id)" (click)="editGrant(s)" title="配置该 Agent 在此服务器上的命令白名单、传输目录与大小限制">策略</button>
                    </div>
                    <div class="ab-empty" *ngIf="!servers.length">Tabby 中还没有 SSH 服务器配置。</div>
                </div>

                <div class="ab-policy" *ngIf="selectedGrant && edit">
                    <div class="ab-policy-head">
                        <div>
                            <b>{{ serverName(selectedGrant.serverId) }}</b>
                            <span class="ab-muted ab-small">仅作用于当前 Agent · 悬停字段可查看说明 · 保存后立即生效</span>
                        </div>
                        <button class="btn btn-sm btn-outline-danger" (click)="removeGrant()">撤销授权</button>
                    </div>

                    <div class="ab-form-grid">
                        <div class="ab-form-panel">
                            <div class="ab-form-title">SSH 命令</div>
                            <div class="ab-form-row">
                                <label title="禁用：完全不开放命令；仅白名单：按规则逐段匹配；任意命令：把完整 shell 交给 Agent（高风险）">模式</label>
                                <select class="form-select form-select-sm" [(ngModel)]="edit.execMode" title="禁用：完全不开放命令；仅白名单：按规则逐段匹配；任意命令：把完整 shell 交给 Agent（高风险）">
                                    <option value="none">禁用</option>
                                    <option value="allowlist">仅白名单（推荐）</option>
                                    <option value="any">任意命令（高风险）</option>
                                </select>
                            </div>
                            <div class="ab-form-row ab-tpl-row" *ngIf="edit.execMode === 'allowlist'">
                                <label title="可多选；套用后把所选模板的命令合并进允许列表，不会删除已有规则">模板</label>
                                <div class="ab-tpl">
                                    <button class="btn btn-sm btn-secondary" (click)="templatePanelOpen = !templatePanelOpen" title="可多选，套用后合并到允许列表">
                                        <i class="fas fa-layer-group"></i> 选择模板
                                        <span class="ab-muted" *ngIf="selectedTemplates.length">已选 {{ selectedTemplates.length }}</span>
                                        <i class="fas" [ngClass]="templatePanelOpen ? 'fa-chevron-up' : 'fa-chevron-down'"></i>
                                    </button>
                                    <div class="ab-tpl-panel" *ngIf="templatePanelOpen">
                                        <div class="ab-tpl-head">
                                            <span class="ab-muted ab-small">可多选，套用后合并进允许列表（不覆盖已有规则）</span>
                                            <div class="ab-row">
                                                <button class="btn btn-sm btn-link p-0" (click)="selectAllTemplates()">全选</button>
                                                <button class="btn btn-sm btn-link p-0" (click)="selectedTemplates = []">清空</button>
                                            </div>
                                        </div>
                                        <div class="ab-tpl-grid">
                                            <label class="ab-tpl-item" *ngFor="let t of execTemplates" [class.ab-tpl-on]="selectedTemplates.includes(t.id)" [title]="t.desc + (t.risk ? ' · ' + t.risk : '')">
                                                <input type="checkbox" [checked]="selectedTemplates.includes(t.id)" (change)="toggleTemplate(t.id)" />
                                                <span class="ab-tpl-text">
                                                    <span class="ab-tpl-name">{{ t.name }} <span class="ab-pill muted">{{ t.commands.length }} 条</span></span>
                                                    <span class="ab-muted ab-small">{{ t.desc }}</span>
                                                    <span class="ab-tpl-risk" *ngIf="t.risk"><i class="fas fa-exclamation-triangle"></i> {{ t.risk }}</span>
                                                </span>
                                            </label>
                                        </div>
                                        <div class="ab-tpl-actions">
                                            <span class="ab-muted ab-small">将新增 {{ templateAddCount }} 条</span>
                                            <button class="btn btn-sm btn-secondary" (click)="templatePanelOpen = false">取消</button>
                                            <button class="btn btn-sm btn-primary" (click)="applySelectedTemplates()" [disabled]="!selectedTemplates.length">套用所选（{{ selectedTemplates.length }}）</button>
                                        </div>
                                    </div>
                                </div>
                            </div>
                            <div class="ab-form-row" *ngIf="edit.execMode !== 'none'">
                                <label title="单次命令最长运行时间，超时后关闭 SSH 通道">超时</label>
                                <select class="form-select form-select-sm" [(ngModel)]="edit.timeout" title="单次命令最长运行时间，超时后关闭 SSH 通道">
                                    <option [ngValue]="15">15 秒</option>
                                    <option [ngValue]="30">30 秒</option>
                                    <option [ngValue]="60">60 秒</option>
                                    <option [ngValue]="120">120 秒</option>
                                    <option [ngValue]="300">300 秒</option>
                                </select>
                                <label title="stdout 与 stderr 各自的上限，超出会截断并标记 truncated">输出</label>
                                <select class="form-select form-select-sm" [(ngModel)]="edit.outputKB" title="stdout 与 stderr 各自的上限，超出会截断并标记 truncated">
                                    <option [ngValue]="64">64 KB</option>
                                    <option [ngValue]="128">128 KB</option>
                                    <option [ngValue]="256">256 KB</option>
                                    <option [ngValue]="512">512 KB</option>
                                    <option [ngValue]="1024">1 MB</option>
                                </select>
                            </div>
                            <div class="ab-field" *ngIf="edit.execMode === 'allowlist'">
                                <label title="每行一条；* 匹配任意字符，? 匹配单个字符；命令按 ; && || | 分段逐段匹配；白名单模式还会拒绝命令替换与重定向">允许命令（{{ allowCount }} 条，每行一条，支持 * 和 ?）</label>
                                <textarea class="form-control ab-mono" rows="4" [(ngModel)]="edit.allow" title="每行一条；* 匹配任意字符，? 匹配单个字符；命令按 ; && || | 分段逐段匹配；白名单模式还会拒绝命令替换与重定向"></textarea>
                            </div>
                            <div class="ab-warn" *ngIf="edit.execMode === 'any'">
                                <i class="fas fa-exclamation-triangle"></i> 相当于把该 SSH 账号的完整 shell 交给 Agent。
                            </div>
                            <details class="ab-advanced" *ngIf="edit.execMode !== 'none'">
                                <summary title="拒绝规则优先于允许规则，大小写不敏感；默认已包含 rm -rf /、mkfs、shutdown 等">高级：拒绝规则（默认已拦截危险命令）</summary>
                                <textarea class="form-control ab-mono" rows="3" [(ngModel)]="edit.deny" title="每行一条；拒绝规则优先且大小写不敏感"></textarea>
                            </details>
                        </div>

                        <div class="ab-form-panel">
                            <div class="ab-form-title">文件传输</div>
                            <div class="ab-switches">
                                <label class="ab-check" title="允许 Agent 通过 SFTP 上传文件到此服务器"><input type="checkbox" [(ngModel)]="edit.uploadEnabled" /> 上传</label>
                                <label class="ab-check" title="允许 Agent 从该服务器下载文件"><input type="checkbox" [(ngModel)]="edit.downloadEnabled" /> 下载</label>
                                <label class="ab-check" title="允许 Agent 列出授权目录中的文件"><input type="checkbox" [(ngModel)]="edit.listEnabled" /> 目录浏览</label>
                            </div>

                            <div class="ab-subblock" *ngIf="edit.uploadEnabled">
                                <div class="ab-form-row">
                                    <label title="把常用远端目录加入下方允许列表">加入目录</label>
                                    <select class="form-select form-select-sm" (change)="addRoot('upload', $event)" title="选择一个常用远端目录，自动追加到下方允许列表">
                                        <option value="">常用远端目录…</option>
                                        <option *ngFor="let r of rootPresets" [value]="r">{{ r }}</option>
                                    </select>
                                </div>
                                <textarea class="form-control ab-mono" rows="2" placeholder="/srv/app/**" [(ngModel)]="edit.uploadRoots" title="绝对 POSIX 路径，每行一个；目录本身含子目录；支持 * 和 ** 通配；目标必须落在这些范围内"></textarea>
                                <div class="ab-form-row">
                                    <label title="单文件大小上限；选择不限制时使用流式传输，不占内存">上限</label>
                                    <select class="form-select form-select-sm" [(ngModel)]="edit.uploadMaxMB" title="单文件上传上限；选择“不限制”时使用流式传输，不把文件读入内存">
                                        <option [ngValue]="1">1 MB</option>
                                        <option [ngValue]="8">8 MB</option>
                                        <option [ngValue]="32">32 MB</option>
                                        <option [ngValue]="64">64 MB</option>
                                        <option [ngValue]="256">256 MB</option>
                                        <option [ngValue]="1024">1 GB</option>
                                        <option [ngValue]="0">不限制</option>
                                    </select>
                                    <label class="ab-check" title="允许替换远端已存在的同名文件"><input type="checkbox" [(ngModel)]="edit.uploadOverwrite" /> 覆盖</label>
                                </div>
                            </div>

                            <div class="ab-subblock" *ngIf="edit.downloadEnabled">
                                <div class="ab-form-row">
                                    <label title="把常用远端目录加入下方允许列表">加入目录</label>
                                    <select class="form-select form-select-sm" (change)="addRoot('download', $event)" title="选择一个常用远端目录，自动追加到下方允许列表">
                                        <option value="">常用远端目录…</option>
                                        <option *ngFor="let r of rootPresets" [value]="r">{{ r }}</option>
                                    </select>
                                </div>
                                <textarea class="form-control ab-mono" rows="2" placeholder="/srv/app" [(ngModel)]="edit.downloadRoots" title="绝对 POSIX 路径，每行一个；源文件必须落在这些范围内；符号链接会经 realpath 复查"></textarea>
                                <div class="ab-form-row">
                                    <label title="单文件大小上限；选择不限制时使用流式传输，不占内存">上限</label>
                                    <select class="form-select form-select-sm" [(ngModel)]="edit.downloadMaxMB" title="单文件下载上限；选择“不限制”时流式写入本地磁盘">
                                        <option [ngValue]="1">1 MB</option>
                                        <option [ngValue]="8">8 MB</option>
                                        <option [ngValue]="32">32 MB</option>
                                        <option [ngValue]="64">64 MB</option>
                                        <option [ngValue]="256">256 MB</option>
                                        <option [ngValue]="1024">1 GB</option>
                                        <option [ngValue]="0">不限制</option>
                                    </select>
                                    <label class="ab-check" title="允许覆盖本机已存在的同名文件"><input type="checkbox" [(ngModel)]="edit.downloadOverwrite" /> 覆盖本地</label>
                                </div>
                            </div>

                            <div class="ab-subblock" *ngIf="edit.listEnabled">
                                <div class="ab-form-row">
                                    <label title="把常用远端目录加入下方允许列表">加入目录</label>
                                    <select class="form-select form-select-sm" (change)="addRoot('list', $event)" title="选择一个常用远端目录，自动追加到下方允许列表">
                                        <option value="">常用远端目录…</option>
                                        <option *ngFor="let r of rootPresets" [value]="r">{{ r }}</option>
                                    </select>
                                </div>
                                <textarea class="form-control ab-mono" rows="2" [(ngModel)]="edit.listRoots" title="绝对 POSIX 路径，每行一个；只允许浏览这些目录及其子目录"></textarea>
                            </div>

                            <div class="ab-warn" *ngIf="(edit.uploadEnabled && edit.uploadMaxMB === 0) || (edit.downloadEnabled && edit.downloadMaxMB === 0)">
                                <i class="fas fa-info-circle"></i> “不限制”通过 local_path 流式传输生效，需要在下方“本机文件访问”中配置可读写目录；base64 内联内容仍受 256 KB / 请求体大小限制。
                            </div>
                            <div class="ab-muted ab-small" *ngIf="!edit.uploadEnabled && !edit.downloadEnabled && !edit.listEnabled">三种传输均未开启。</div>
                        </div>

                        <details class="ab-form-panel ab-span-2 ab-advanced-panel">
                            <summary title="开启后允许 Agent 读取本机文件作为上传源，或把下载写入本机目录；不开启时只能用小体积 base64 内容">本机文件访问（默认关闭，通常无需开启）</summary>
                            <div class="ab-grid-2">
                                <div>
                                    <div class="ab-field-label" title="仅这些本机目录下的文件可作为上传源；会做真实路径复核，阻止符号链接逃逸">允许读取（上传源）</div>
                                    <select class="form-select form-select-sm" (change)="addLocalRoot('read', $event)" title="选择常用本机目录并追加到允许列表">
                                        <option value="">常用本机目录…</option>
                                        <option *ngFor="let p of localPresets" [value]="p.value">{{ p.label }}</option>
                                    </select>
                                    <textarea class="form-control ab-mono mt-1" rows="2" [(ngModel)]="edit.localRead" title="本机绝对路径，每行一个；只有这些目录下的文件可被读取上传"></textarea>
                                </div>
                                <div>
                                    <div class="ab-field-label" title="仅这些本机目录允许作为下载目标；会校验真实路径并拒绝符号链接写入">允许写入（下载目标）</div>
                                    <select class="form-select form-select-sm" (change)="addLocalRoot('write', $event)" title="选择常用本机目录并追加到允许列表">
                                        <option value="">常用本机目录…</option>
                                        <option *ngFor="let p of localPresets" [value]="p.value">{{ p.label }}</option>
                                    </select>
                                    <textarea class="form-control ab-mono mt-1" rows="2" [(ngModel)]="edit.localWrite" title="本机绝对路径，每行一个；只有这些目录下的文件可被写入"></textarea>
                                </div>
                            </div>
                        </details>
                    </div>

                    <div class="ab-policy-actions">
                        <button class="btn btn-sm btn-secondary" (click)="closePolicy()">关闭</button>
                        <button class="btn btn-sm btn-primary" (click)="saveGrant()" [disabled]="busy">保存策略</button>
                    </div>
                </div>
            </div>

            <div class="ab-card ab-empty" *ngIf="!selectedAgent">选择或创建一个 Agent 以配置权限。</div>
        </div>
    </section>

    <!-- ============================= SERVERS ============================= -->
    <section *ngIf="section === 'servers'">
        <div class="ab-card">
            <div class="ab-card-head">
                <div>
                    <div class="ab-card-title"><i class="fas fa-server"></i> Tabby SSH 服务器</div>
                    <div class="ab-muted">凭据由 Tabby 管理 · 登录用户可直接在此设置 · 首次连接需信任主机指纹</div>
                </div>
                <button class="btn btn-sm btn-secondary" (click)="reloadServers()"><i class="fas fa-sync"></i> 刷新</button>
            </div>

            <div class="ab-warn" *ngIf="serversWithoutUser">
                <i class="fas fa-exclamation-triangle"></i> 有 {{ serversWithoutUser }} 台服务器未设置登录用户。Tabby 连接时会弹窗询问，Agent 无法代答；请填写登录用户或点“用 root”。
            </div>

            <div class="ab-list">
                <div class="ab-serverrow" *ngFor="let s of servers">
                    <div class="ab-server-main">
                        <div class="ab-list-title">
                            {{ s.name }}
                            <span class="ab-pill ok" *ngIf="s.hasHostKey && !pendingFor(s.id)">密钥已信任</span>
                            <span class="ab-pill warn" *ngIf="pendingFor(s.id)">待确认</span>
                            <span class="ab-pill muted" *ngIf="!s.hasHostKey && !pendingFor(s.id)">未验证</span>
                            <span class="ab-pill warn" *ngIf="!s.user">未设置用户</span>
                        </div>
                        <div class="ab-muted ab-small ab-break">{{ s.user || '—' }}@{{ s.host }}:{{ s.port }} · {{ s.auth }}</div>
                    </div>

                    <div class="ab-server-login">
                        <label class="ab-small">登录用户</label>
                        <div class="ab-login-line">
                            <input
                                class="form-control form-control-sm"
                                list="ab-user-list"
                                [value]="s.user"
                                (change)="saveUsername(s, $event.target.value)"
                                placeholder="例如 root"
                                title="SSH 登录用户名。Tabby 配置未填写时会在连接时弹窗询问，Agent 无法代答，请在此指定"
                            />
                            <button class="btn btn-sm btn-link p-0 ab-left" *ngIf="!s.user" (click)="saveUsername(s, 'root')" title="一键把登录用户设为 root（仅适用于 root 登录的服务器）">用 root</button>
                        </div>
                    </div>

                    <div class="ab-actions">
                        <button class="btn btn-sm btn-secondary" (click)="testServer(s)" [disabled]="testingServerId === s.id" title="使用当前登录用户和 Tabby 保存的凭据发起一次真实 SSH 连接">{{ testingServerId === s.id ? '测试中…' : '测试' }}</button>
                        <button class="btn btn-sm btn-primary" *ngIf="pendingFor(s.id)" (click)="trustPending(s)" title="核对指纹无误后信任该主机密钥；之后指纹变化会被拒绝">信任</button>
                        <button class="btn btn-sm btn-outline-danger" *ngIf="s.hasHostKey" (click)="forgetKeys(s)" title="删除已信任的主机指纹，下次连接需重新确认">清除</button>
                    </div>

                    <div class="ab-callout ab-span-all" *ngIf="testResults[s.id]" [class.err]="!testResults[s.id].ok">
                        <div>
                            <b>{{ testResults[s.id].ok ? '连接成功' : '连接失败' }}</b>
                            <span *ngIf="testResults[s.id].ok" class="ab-muted">· 用户 {{ testResults[s.id].username || s.user }}</span>
                            <span *ngIf="!testResults[s.id].ok">· {{ codeLabel(testResults[s.id].code) }}</span>
                        </div>
                        <div *ngIf="!testResults[s.id].ok" class="ab-small">{{ testResults[s.id].message }}</div>
                        <div *ngIf="!testResults[s.id].ok && testResults[s.id].code === 'NO_USERNAME'" class="ab-muted ab-small">在上方“登录用户”填写后重新测试。</div>
                        <div *ngIf="!testResults[s.id].ok && testResults[s.id].fingerprint" class="ab-muted ab-small">核对指纹后点“信任”。</div>
                    </div>
                </div>
            </div>

            <div class="ab-empty" *ngIf="!servers.length">未在 Tabby 中找到 SSH 配置。请先在 Tabby 中创建服务器。</div>
        </div>
        <datalist id="ab-user-list">
            <option *ngFor="let u of userSuggestions" [value]="u"></option>
        </datalist>
    </section>

    <!-- ============================= AUDIT ============================= -->
    <section *ngIf="section === 'audit'">
        <div class="ab-card">
            <div class="ab-card-head">
                <div class="ab-card-title"><i class="fas fa-clipboard-list"></i> 审计日志</div>
                <div class="ab-row">
                    <button class="btn btn-sm btn-secondary" (click)="loadAudit()">刷新</button>
                    <button class="btn btn-sm btn-secondary" (click)="verifyAudit()">校验完整性</button>
                    <button class="btn btn-sm btn-secondary" (click)="exportAudit()">导出</button>
                    <button class="btn btn-sm btn-outline-danger" (click)="archiveAudit()">归档并重建</button>
                </div>
            </div>
            <div class="ab-audit-meta">
                <span>记录 {{ auditStats.entries }} 条</span>
                <span>分段 {{ auditStats.segments }}</span>
                <span>大小 {{ fmtBytes(auditStats.bytes) }}</span>
                <span *ngIf="auditStats.outputs">输出 {{ auditStats.outputs }} 份 / {{ fmtBytes(auditStats.outputBytes) }}</span>
                <span class="ab-mono ab-small">{{ auditStats.dir }}</span>
            </div>
            <div class="ab-verify" *ngIf="verifyResult" [class.ok]="verifyResult.ok" [class.err]="!verifyResult.ok">
                <i class="fas" [ngClass]="verifyResult.ok ? 'fa-check-circle' : 'fa-times-circle'"></i>
                <span *ngIf="verifyResult.ok">哈希链完整，共校验 {{ verifyResult.entries }} 条记录 / {{ verifyResult.segments }} 个分段。</span>
                <span *ngIf="!verifyResult.ok">校验失败：第 {{ verifyResult.brokenAt || '?' }} 条，{{ verifyResult.reason }}</span>
            </div>
            <div class="ab-filter-row">
                <select class="form-select form-select-sm" [(ngModel)]="auditFilter.agentId" (change)="loadAudit()">
                    <option value="">全部 Agent</option>
                    <option *ngFor="let a of agents" [value]="a.id">{{ a.name }}</option>
                </select>
                <input class="form-control form-control-sm" placeholder="工具名过滤（如 ssh_exec）" [(ngModel)]="auditFilter.tool" (change)="loadAudit()" />
                <select class="form-select form-select-sm" [(ngModel)]="auditFilter.decision" (change)="loadAudit()">
                    <option value="">全部结果</option>
                    <option value="allow">允许</option>
                    <option value="deny">拒绝</option>
                    <option value="error">错误</option>
                </select>
            </div>
            <div class="ab-table-wrap">
                <table class="ab-table ab-audit-table">
                    <thead>
                        <tr>
                            <th class="ab-col-seq">#</th>
                            <th>时间</th>
                            <th>Agent</th>
                            <th>操作</th>
                            <th>服务器</th>
                            <th>结果</th>
                            <th>耗时</th>
                            <th class="ab-col-toggle"></th>
                        </tr>
                    </thead>
                    <tbody>
                        <ng-container *ngFor="let e of auditPageEntries">
                            <tr (click)="toggleAudit(e)" class="ab-clickable" [class.ab-row-open]="expandedSeq === e.seq">
                                <td class="ab-col-seq">{{ e.seq }}</td>
                                <td class="ab-nowrap">{{ fmtTime(e.ts) }}</td>
                                <td>{{ e.agentName || e.agentId }}</td>
                                <td class="ab-mono">{{ e.tool }}</td>
                                <td class="ab-small">{{ serverName(e.serverId) }}</td>
                                <td><span class="ab-pill" [ngClass]="e.decision === 'allow' ? 'ok' : (e.decision === 'deny' ? 'warn' : 'err')">{{ e.decision }}</span></td>
                                <td class="ab-nowrap">{{ e.durationMs || 0 }} ms</td>
                                <td class="ab-col-toggle"><i class="fas" [ngClass]="expandedSeq === e.seq ? 'fa-chevron-up' : 'fa-chevron-down'"></i></td>
                            </tr>
                            <tr class="ab-detail-row" *ngIf="expandedSeq === e.seq">
                                <td colspan="8" (click)="$event.stopPropagation()">
                                    <div class="ab-audit-detail">
                                        <div class="ab-audit-detail-head">
                                            <b>#{{ e.seq }}</b>
                                            <span class="ab-mono ab-small">{{ e.requestId }}</span>
                                            <span class="ab-muted" *ngIf="e.errorCode">{{ e.errorCode }} · {{ e.reason }}</span>
                                        </div>
                                        <div class="ab-detail-grid">
                                            <div><div class="ab-field-label">参数（已脱敏）</div><pre class="ab-pre">{{ auditParamsText(e) }}</pre></div>
                                            <div><div class="ab-field-label">结果摘要</div><pre class="ab-pre">{{ auditResultText(e) }}</pre></div>
                                        </div>
                                        <div class="ab-output-block">
                                            <div class="ab-output-head">
                                                <button class="btn btn-sm btn-secondary" *ngIf="e.output" (click)="revealOutput(e)" [disabled]="loadingOutput === e.seq">
                                                    <i class="fas" [ngClass]="outputTexts[e.seq] ? 'fa-eye-slash' : 'fa-lock-open'"></i>
                                                    {{ loadingOutput === e.seq ? '解密中…' : (outputTexts[e.seq] ? '收起输出' : '解密查看输出') }}
                                                </button>
                                                <span class="ab-muted ab-small" *ngIf="e.output">
                                                    {{ fmtBytes(e.output.bytes) }}<span *ngIf="e.output.truncated"> · 已截断，仅保存前 {{ fmtBytes(e.output.storedBytes) }}</span>
                                                    · AES-256-GCM 加密存储
                                                </span>
                                                <span class="ab-muted ab-small" *ngIf="!e.output && e.tool === 'ssh_exec'">该记录没有保存输出（0.1.5 之前的记录不含输出）</span>
                                                <button class="btn btn-sm btn-link p-0 ab-output-copy" *ngIf="outputTexts[e.seq]?.text" (click)="copy(outputTexts[e.seq].text)">复制</button>
                                            </div>
                                            <pre class="ab-output" *ngIf="outputTexts[e.seq]">{{ outputTexts[e.seq].error ? outputTexts[e.seq].error : outputTexts[e.seq].text }}</pre>
                                        </div>
                                        <div class="ab-hash">
                                            <span class="ab-mono ab-small ab-break">prev {{ e.prevHash }}</span>
                                            <span class="ab-mono ab-small ab-break">hash {{ e.hash }}</span>
                                            <span class="ab-mono ab-small ab-break" *ngIf="e.output">output sha256 {{ e.output.sha256 }}</span>
                                        </div>
                                    </div>
                                </td>
                            </tr>
                        </ng-container>
                    </tbody>
                </table>
            </div>
            <div class="ab-empty" *ngIf="!auditEntries.length">暂无审计记录。</div>
            <div class="ab-pager" *ngIf="auditEntries.length">
                <span class="ab-muted ab-small">共 {{ auditEntries.length }} 条 · 第 {{ auditPage + 1 }} / {{ auditPageCount }} 页</span>
                <select class="form-select form-select-sm" [(ngModel)]="auditPageSize" (change)="changeAuditPageSize()" title="每页显示的审计记录数">
                    <option [ngValue]="50">50 条/页</option>
                    <option [ngValue]="100">100 条/页</option>
                    <option [ngValue]="200">200 条/页</option>
                    <option [ngValue]="500">500 条/页</option>
                </select>
                <button class="btn btn-sm btn-secondary" (click)="prevAuditPage()" [disabled]="auditPage === 0" title="上一页">上一页</button>
                <button class="btn btn-sm btn-secondary" (click)="nextAuditPage()" [disabled]="auditPage >= auditPageCount - 1" title="下一页">下一页</button>
            </div>
        </div>
    </section>

    <!-- ============================= SETTINGS ============================= -->
    <section *ngIf="section === 'settings'">
        <div class="ab-card">
            <div class="ab-card-title"><i class="fas fa-sliders-h"></i> 桥接服务</div>
            <div class="ab-grid-2">
                <div class="ab-field" title="MCP 服务监听端口，只绑定 127.0.0.1；修改后会重启服务"><label>监听端口（仅 127.0.0.1）</label><input type="number" class="form-control" [(ngModel)]="settings.port" min="1024" max="65535" /></div>
                <div class="ab-field" title="每个 Agent 每分钟最多发起的 MCP 请求数"><label>每分钟请求上限（每 Agent）</label><input type="number" class="form-control" [(ngModel)]="settings.rateLimitPerMin" min="1" max="600" /></div>
                <div class="ab-field" title="同时执行的 SSH/SCP 操作上限，防止资源耗尽"><label>最大并发操作数</label><input type="number" class="form-control" [(ngModel)]="settings.maxConcurrentOps" min="1" max="32" /></div>
                <div class="ab-field" title="单个审计日志文件达到该大小后轮转到新分段，哈希链保持连续"><label>审计分段大小（MB）</label><input type="number" class="form-control" [(ngModel)]="settings.auditMaxMB" min="1" max="256" /></div>
            </div>
            <label class="ab-check" title="开启后 Tabby 启动即监听 MCP 端口；关闭后可手工启动"><input type="checkbox" [(ngModel)]="settings.autoStart" /> Tabby 启动时自动运行桥接服务</label>
            <label class="ab-check" title="默认返回 10.1.•••.••• 形式的掩码；开启后 list_servers 会返回真实主机名"><input type="checkbox" [(ngModel)]="settings.exposeHostToAgent" /> 向 Agent 返回真实主机名（默认掩码，降低信息泄露）</label>
            <div class="ab-warn">
                <i class="fas fa-user-secret"></i> 默认不暴露主机名。Agent 只需要 server_id；真实主机信息保留在 Tabby 与审计日志中。
            </div>
            <div class="ab-row ab-justify-end">
                <button class="btn btn-primary" (click)="saveSettings()" [disabled]="busy">保存设置</button>
            </div>
        </div>

        <div class="ab-card">
            <div class="ab-card-title"><i class="fas fa-shield-alt"></i> 凭据与数据</div>
            <ul class="ab-checks">
                <li><i class="fas fa-check"></i> SSH 密码/私钥口令从 Tabby Vault 或系统钥匙串按调用读取。</li>
                <li><i class="fas fa-check"></i> 桥接存储仅包含策略、授权、令牌哈希和主机指纹。</li>
                <li><i class="fas fa-check"></i> 每 Agent 令牌文件权限 0600，目录 0700（Windows 继承用户配置目录 ACL）。</li>
                <li><i class="fas fa-check"></i> 命令输出以 AES-256-GCM 加密保存在 <code>audit/output</code>，密钥 0600 单独存放、不随导出包提供；查看需在审计页手动解密，且该动作本身也会被记录。文件内容与凭据不写入审计。</li>
            </ul>
            <div class="ab-row">
                <button class="btn btn-sm btn-secondary" (click)="openDataDir()">打开数据目录</button>
                <button class="btn btn-sm btn-secondary" (click)="reloadServers()">重新读取服务器列表</button>
            </div>
        </div>
    </section>
</div>
`,
    styles: [`
:host { display: block; }
.ab-root label[title], .ab-root .ab-field-label[title], .ab-root summary[title] { cursor: help; }
.ab-root input[type="checkbox"] {
    appearance: none;
    -webkit-appearance: none;
    width: 15px;
    height: 15px;
    border: 1px solid var(--theme-secondary);
    border-radius: 4px;
    background: var(--theme-bg);
    position: relative;
    cursor: pointer;
    flex: 0 0 auto;
    margin: 0;
}
.ab-root input[type="checkbox"]:checked {
    background: var(--theme-primary);
    border-color: var(--theme-primary);
}
.ab-root input[type="checkbox"]:checked::after {
    content: '';
    position: absolute;
    left: 4px;
    top: 1px;
    width: 4px;
    height: 8px;
    border: solid var(--theme-primary-fg, #fff);
    border-width: 0 2px 2px 0;
    transform: rotate(45deg);
}
.ab-root input[type="checkbox"]:focus-visible { outline: 2px solid var(--theme-primary); outline-offset: 1px; }
.ab-root { color: var(--theme-fg); padding: 8px 4px 48px; max-width: 1180px; }
.ab-header { display: flex; align-items: center; justify-content: space-between; gap: 16px; flex-wrap: wrap; margin-bottom: 14px; }
.ab-title { display: flex; align-items: center; gap: 12px; }
.ab-logo { width: 44px; height: 44px; border-radius: 12px; display: flex; align-items: center; justify-content: center; font-size: 20px; background: var(--theme-primary); color: var(--theme-primary-fg, #fff); }
.ab-title h2 { margin: 0; font-size: 19px; font-weight: 600; }
.ab-sub { color: var(--theme-fg-more); font-size: 12px; margin-top: 2px; }
.ab-server-state { display: flex; align-items: center; gap: 10px; background: var(--theme-bg-more); border: 1px solid var(--theme-secondary); border-radius: 10px; padding: 8px 12px; }
.ab-dot { width: 9px; height: 9px; border-radius: 50%; display: inline-block; }
.ab-dot.on { background: #37c871; box-shadow: 0 0 0 3px rgba(55,200,113,.18); }
.ab-dot.off { background: #d9534f; }
.ab-state-label { font-size: 12px; font-weight: 600; }
.ab-muted { color: var(--theme-fg-more); font-size: 12px; }
.ab-small { font-size: 11px; }
.ab-mono { font-family: var(--theme-font-family-monospace, Consolas, monospace); }
.ab-break { word-break: break-all; }
.ab-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.ab-justify-end { justify-content: flex-end; }
.mb-2 { margin-bottom: 8px; }
.mt-4 { margin-top: 24px; }

.ab-message { position: fixed; bottom: 22px; right: 22px; z-index: 100; max-width: 380px; box-shadow: 0 6px 24px rgba(0,0,0,.35); display: flex; align-items: center; gap: 8px; border-radius: 8px; padding: 8px 12px; margin-bottom: 12px; font-size: 13px; background: rgba(55,200,113,.12); border: 1px solid rgba(55,200,113,.35); }
.ab-message.err { background: rgba(217,83,79,.12); border-color: rgba(217,83,79,.4); }
.ab-close { margin-left: auto; background: none; border: 0; color: inherit; font-size: 18px; line-height: 1; cursor: pointer; opacity: .7; }

.ab-token-banner { border: 1px solid var(--theme-primary); border-radius: 8px; padding: 8px 10px; margin-bottom: 10px; background: rgba(255,193,7,.07); }
.ab-token-head { font-weight: 600; font-size: 13px; margin-bottom: 6px; }
.ab-token-line { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.ab-token-line > i { color: var(--theme-primary); }
.ab-token-label { font-size: 12px; font-weight: 600; }
.ab-token { flex: 1 1 220px; min-width: 0; padding: 5px 8px; border-radius: 5px; background: var(--theme-bg-more); white-space: nowrap; overflow-x: auto; user-select: all; font-size: 11px; }
.ab-token-banner .ab-muted { margin-top: 4px; }

.ab-tabs { display: flex; gap: 4px; border-bottom: 1px solid var(--theme-secondary); margin-bottom: 14px; flex-wrap: wrap; }
.ab-tab { border: 0; background: transparent; color: var(--theme-fg-more); padding: 8px 14px; font-size: 13px; border-bottom: 2px solid transparent; cursor: pointer; }
.ab-tab:hover { color: var(--theme-fg); }
.ab-tab.ab-active { color: var(--theme-primary); border-bottom-color: var(--theme-primary); font-weight: 600; }

.ab-card { background: var(--theme-bg-more); border: 1px solid var(--theme-secondary); border-radius: 10px; padding: 14px; margin-bottom: 12px; }
.ab-card-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; margin-bottom: 8px; }
.ab-card-title { font-weight: 600; font-size: 13px; margin-bottom: 8px; display: flex; align-items: center; gap: 7px; }
.ab-card-title i { color: var(--theme-primary); }
.ab-grid-4 { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 10px; margin-bottom: 12px; }
.ab-grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 12px; }
.ab-two-col { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 12px; }
.ab-stat { background: var(--theme-bg-more); border: 1px solid var(--theme-secondary); border-radius: 10px; padding: 12px; }
.ab-stat-label { color: var(--theme-fg-more); font-size: 11px; text-transform: uppercase; letter-spacing: .04em; }
.ab-stat-value { font-size: 18px; font-weight: 600; margin: 4px 0; }
.ab-steps { margin: 0; padding-left: 18px; font-size: 13px; line-height: 1.7; }
.ab-checks { list-style: none; margin: 0; padding: 0; font-size: 12.5px; line-height: 1.9; }
.ab-checks i { color: #37c871; margin-right: 6px; }
.ab-note { margin-top: 10px; font-size: 12px; color: var(--theme-fg-more); border-left: 3px solid var(--theme-primary); padding-left: 8px; }
.ab-error-text { color: #e05a56; font-size: 13px; margin-bottom: 4px; }

.ab-split { display: grid; grid-template-columns: 280px minmax(0, 1fr); gap: 12px; align-items: start; }
@media (max-width: 900px) { .ab-split { grid-template-columns: 1fr; } }
.ab-agent-list { padding: 10px; }
.ab-agent-item { display: block; width: 100%; text-align: left; border: 1px solid transparent; background: transparent; color: var(--theme-fg); border-radius: 8px; padding: 8px 10px; margin-bottom: 4px; cursor: pointer; }
.ab-agent-item:hover { background: var(--theme-secondary); }
.ab-agent-item.ab-active { border-color: var(--theme-primary); background: var(--theme-secondary); }
.ab-agent-name { font-size: 13px; font-weight: 600; display: flex; align-items: center; gap: 7px; }
.ab-on { color: #37c871; font-size: 8px; }
.ab-off { color: #d9534f; font-size: 8px; }

.ab-targets { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 8px; }
.ab-target { border: 1px solid var(--theme-secondary); border-radius: 8px; padding: 10px; display: flex; justify-content: space-between; gap: 10px; }
.ab-target-main { min-width: 0; }
.ab-target-name { font-size: 13px; font-weight: 600; display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.ab-target-actions { display: flex; flex-direction: column; gap: 6px; align-items: flex-end; }
.ab-target-row { display: flex; justify-content: space-between; gap: 10px; padding: 8px 0; border-bottom: 1px dashed var(--theme-secondary); align-items: center; flex-wrap: wrap; }
.ab-inline-create { display: flex; gap: 8px; margin-top: 12px; }
.ab-inline-create .form-control { max-width: 420px; }

.ab-pill { display: inline-block; font-size: 10.5px; padding: 1px 7px; border-radius: 999px; border: 1px solid var(--theme-secondary); color: var(--theme-fg-more); white-space: nowrap; }
.ab-pill.ok { color: #37c871; border-color: rgba(55,200,113,.5); background: rgba(55,200,113,.1); }
.ab-pill.warn { color: #e0a52e; border-color: rgba(224,165,46,.5); background: rgba(224,165,46,.1); }
.ab-pill.err { color: #e05a56; border-color: rgba(224,90,86,.5); background: rgba(224,90,86,.1); }
.ab-pill.info { color: #4aa3f0; border-color: rgba(74,163,240,.5); background: rgba(74,163,240,.1); }
.ab-pill.muted { opacity: .8; }

.ab-kv { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 8px 16px; font-size: 12px; margin: 8px 0; }
.ab-kv span { display: block; color: var(--theme-fg-more); font-size: 11px; }
.ab-switch { display: flex; align-items: center; gap: 6px; font-size: 12px; }
.ab-divider { height: 1px; background: var(--theme-secondary); margin: 14px 0; }

.ab-grant-row { display: flex; align-items: center; gap: 10px; padding: 6px 0; border-bottom: 1px dashed var(--theme-secondary); flex-wrap: wrap; }
.ab-check { display: flex; align-items: center; gap: 6px; font-size: 12.5px; margin: 4px 0; }
.ab-grant-name { font-weight: 600; }
.ab-grant-meta { margin-left: auto; display: flex; align-items: center; gap: 8px; font-size: 11px; color: var(--theme-fg-more); }

.ab-policy { margin-top: 14px; border-top: 2px solid var(--theme-primary); padding-top: 12px; }
.ab-policy-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; }
.ab-policy-group { border: 1px solid var(--theme-secondary); border-radius: 8px; padding: 10px; margin-bottom: 10px; }
.ab-policy-title { font-weight: 600; font-size: 12.5px; margin-bottom: 8px; }
.ab-field { margin: 8px 0; }
.ab-field label, .ab-field-label { display: block; font-size: 11.5px; color: var(--theme-fg-more); margin-bottom: 4px; }
.ab-field-label { margin-top: 8px; }
.ab-warn { background: rgba(224,165,46,.1); border: 1px solid rgba(224,165,46,.35); border-radius: 6px; padding: 7px 9px; font-size: 12px; margin: 8px 0; }
.ab-empty { color: var(--theme-fg-more); font-size: 12.5px; padding: 14px; text-align: center; }
.ab-snippet { margin-top: 8px; }
.ab-snippet-head { display: flex; justify-content: space-between; font-size: 11.5px; color: var(--theme-fg-more); }
.ab-snippet pre, .ab-audit-detail pre { background: var(--theme-bg); border: 1px solid var(--theme-secondary); border-radius: 6px; padding: 8px; font-size: 11px; max-height: 260px; overflow: auto; white-space: pre-wrap; word-break: break-all; }

.ab-table { width: 100%; border-collapse: collapse; font-size: 12px; }
.ab-table th { text-align: left; color: var(--theme-fg-more); font-weight: 500; font-size: 11px; text-transform: uppercase; letter-spacing: .03em; padding: 6px 8px; border-bottom: 1px solid var(--theme-secondary); }
.ab-table td { padding: 7px 8px; border-bottom: 1px solid var(--theme-secondary); vertical-align: middle; }
.ab-actions-cell { display: flex; gap: 6px; flex-wrap: wrap; }
.ab-nowrap { white-space: nowrap; }
.ab-clickable { cursor: pointer; }
.ab-clickable:hover { background: var(--theme-secondary); }
.ab-test-result { font-size: 12px; margin-top: 6px; }
.ab-ok-text { color: #37c871; }
.ab-err-text { color: #e05a56; }
.ab-audit-meta { display: flex; gap: 14px; flex-wrap: wrap; font-size: 11.5px; color: var(--theme-fg-more); margin-bottom: 8px; }
.ab-filter-row { display: flex; gap: 8px; margin: 10px 0; flex-wrap: wrap; }
.ab-filter-row select, .ab-filter-row input { max-width: 240px; }
.ab-verify { display: flex; align-items: center; gap: 8px; border-radius: 7px; padding: 8px 10px; font-size: 12px; margin: 8px 0; }
.ab-verify.ok { background: rgba(55,200,113,.1); border: 1px solid rgba(55,200,113,.35); }
.ab-verify.err { background: rgba(224,90,86,.1); border: 1px solid rgba(224,90,86,.35); }
.ab-audit-detail { border: 1px solid var(--theme-secondary); border-radius: 8px; padding: 10px; margin-top: 10px; }
.ab-audit-detail-head { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; margin-bottom: 6px; }

/* --- compact list primitives (v2) --- */
.ab-root { max-width: 1120px; overflow-x: hidden; }
.ab-header { margin-bottom: 10px; }
.ab-logo { width: 36px; height: 36px; font-size: 17px; border-radius: 10px; }
.ab-title h2 { font-size: 17px; }
.ab-card { padding: 13px 14px; margin-bottom: 10px; }
.ab-card-head { margin-bottom: 9px; }
.ab-list.ab-scroll { max-height: 318px; overflow-y: auto; }
.ab-list { border: 1px solid var(--theme-secondary); border-radius: 8px; overflow: hidden; background: rgba(0,0,0,.06); }
.ab-listrow { display: flex; align-items: center; gap: 12px; padding: 9px 12px; border-bottom: 1px solid var(--theme-secondary); min-height: 52px; }
.ab-listrow:last-child { border-bottom: 0; }
.ab-listrow:hover { background: rgba(255,255,255,.025); }
.ab-list.compact .ab-listrow { min-height: 44px; padding: 6px 10px; }
.ab-list-icon { width: 26px; height: 26px; border-radius: 7px; display: flex; align-items: center; justify-content: center; flex: 0 0 auto; background: var(--theme-secondary); color: var(--theme-primary); font-size: 12px; }
.ab-list-main { flex: 1 1 auto; min-width: 0; }
.ab-list-title { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; font-size: 13px; font-weight: 600; }
.ab-actions { display: flex; align-items: center; gap: 6px; flex: 0 0 auto; }
.ab-actions .btn { white-space: nowrap; padding: 3px 10px; font-size: 12px; }
.ab-mb { margin-bottom: 8px; }
.ab-config-line { display: flex; align-items: center; gap: 8px; margin: 8px 0; }
.ab-config-line .form-select { flex: 1 1 160px; min-width: 140px; max-width: 320px; height: 30px; font-size: 12px; }
.ab-config-line .btn { flex: 0 0 auto; white-space: nowrap; }
.ab-chip-x { border: 0; background: transparent; color: var(--theme-fg-more); font-size: 14px; line-height: 1; padding: 0 2px; cursor: pointer; }
.ab-chip-x:hover { color: #e05a56; }
.ab-subhead { display: flex; align-items: baseline; gap: 8px; margin: 14px 0 7px; font-size: 12.5px; font-weight: 600; }
.ab-subhead i { color: var(--theme-primary); }
.ab-chiprow { display: flex; gap: 6px; flex-wrap: wrap; margin: 6px 0 10px; }
.ab-split .ab-card { min-width: 0; }
.ab-chip { display: flex; align-items: center; gap: 6px; border: 1px solid var(--theme-secondary); border-radius: 999px; padding: 3px 9px; font-size: 11px; max-width: 100%; }
.ab-chip span { color: var(--theme-fg-more); }
.ab-chip code { font-size: 11px; }
.ab-agent-item { padding: 7px 9px; }
.ab-agent-name { font-size: 12.5px; }
.ab-split { grid-template-columns: 250px minmax(0, 1fr); gap: 10px; }
.ab-inline-create { margin-top: 10px; align-items: center; }
.ab-inline-create .form-control { max-width: 240px; }
.ab-inline-create .btn { white-space: nowrap; }
.ab-grantrow { display: flex; align-items: center; gap: 10px; padding: 7px 10px; border-bottom: 1px solid var(--theme-secondary); flex-wrap: wrap; }
.ab-grantrow:last-child { border-bottom: 0; }
.ab-grantrow .ab-grant-meta { margin-left: auto; display: flex; align-items: center; gap: 8px; color: var(--theme-fg-more); }
.ab-grantrow .ab-check { margin: 0; min-width: 180px; }
.ab-subblock { border-top: 1px dashed var(--theme-secondary); padding-top: 8px; margin-top: 8px; }
.ab-subblock:first-of-type { border-top: 0; padding-top: 0; margin-top: 0; }

/* --- servers --- */
.ab-serverrow { display: grid; grid-template-columns: minmax(220px, 1fr) 220px auto; gap: 14px; align-items: center; padding: 9px 12px; border-bottom: 1px solid var(--theme-secondary); }
.ab-serverrow:last-child { border-bottom: 0; }
.ab-serverrow:hover { background: rgba(255,255,255,.025); }
.ab-server-main { min-width: 0; }
.ab-server-login { display: flex; flex-direction: column; gap: 3px; min-width: 0; }
.ab-server-login label { color: var(--theme-fg-more); }
.ab-server-login input { height: 28px; padding: 2px 8px; font-size: 12px; }
.ab-login-line { display: flex; align-items: center; gap: 6px; }
.ab-login-line input { flex: 1; }
.ab-login-line .btn { flex: 0 0 auto; font-size: 11px; }
.ab-server-key { display: flex; flex-direction: column; gap: 4px; align-items: flex-start; min-width: 0; }
.ab-span-all { grid-column: 1 / -1; }
.ab-callout { border: 1px solid rgba(55,200,113,.35); background: rgba(55,200,113,.08); border-radius: 7px; padding: 7px 10px; font-size: 12px; line-height: 1.5; }
.ab-callout.err { border-color: rgba(224,90,86,.4); background: rgba(224,90,86,.08); }
.ab-callout b { margin-right: 4px; }
@media (max-width: 980px) {
    .ab-serverrow {
        grid-template-columns: minmax(0, 1fr) auto;
        grid-template-areas: "main main" "login actions" "callout callout";
        row-gap: 8px;
    }
    .ab-server-main { grid-area: main; }
    .ab-server-login { grid-area: login; max-width: 280px; }
    .ab-serverrow .ab-actions { grid-area: actions; justify-self: end; }
    .ab-serverrow .ab-callout { grid-area: callout; }
}

/* --- policy editor v2 --- */
.ab-policy { margin-top: 12px; border-top: 2px solid var(--theme-primary); padding-top: 10px; }
.ab-policy-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 10px; margin-bottom: 10px; }
.ab-policy-head .btn { flex: 0 0 auto; white-space: nowrap; }
.ab-policy-head .ab-muted { display: block; }
.ab-form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(330px, 1fr)); gap: 10px; }
.ab-form-panel { border: 1px solid var(--theme-secondary); border-radius: 8px; padding: 10px 11px; background: rgba(0,0,0,.05); min-width: 0; }
.ab-form-panel.ab-span-2 { grid-column: 1 / -1; }
.ab-form-title { font-size: 12.5px; font-weight: 600; margin-bottom: 8px; }
.ab-form-row { display: flex; align-items: center; gap: 8px; margin: 7px 0; font-size: 12px; flex-wrap: wrap; }
.ab-form-row > label { color: var(--theme-fg-more); min-width: 40px; }
.ab-form-row .form-select { width: auto; min-width: 108px; max-width: 190px; height: 28px; padding: 1px 26px 1px 8px; font-size: 12px; }
.ab-form-row .ab-check { min-width: 0; }
.ab-switches { display: flex; gap: 14px; flex-wrap: wrap; margin: 8px 0; }
.ab-form-panel .ab-field { margin: 8px 0 0; }
.ab-form-panel textarea { font-size: 11px; line-height: 1.5; }
.ab-advanced { margin-top: 8px; }
.ab-advanced > summary { cursor: pointer; font-size: 11.5px; color: var(--theme-fg-more); outline: none; }
.ab-advanced[open] > summary { margin-bottom: 6px; }
.ab-advanced-panel > summary { font-size: 12px; font-weight: 600; color: var(--theme-fg); }
.ab-policy-actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 10px; }
.mt-1 { margin-top: 4px; }
.ab-left { text-align: left; font-size: 11px; padding: 0; }
/* --- audit table v2: seq column, inline detail, pager --- */
.ab-table-wrap { width: 100%; overflow-x: auto; }
.ab-col-seq { width: 54px; color: var(--theme-fg-more); font-variant-numeric: tabular-nums; }
.ab-col-toggle { width: 28px; text-align: right; color: var(--theme-fg-more); }
.ab-audit-table tbody tr.ab-clickable:hover { background: rgba(255,255,255,.035); }
.ab-audit-table tbody tr.ab-row-open { background: rgba(255,255,255,.055); }
.ab-detail-row > td { padding: 0 8px 10px !important; background: rgba(0,0,0,.14); border-bottom: 1px solid var(--theme-secondary); }
.ab-detail-row .ab-audit-detail { margin-top: 0; border-top: 0; border-radius: 0 0 8px 8px; background: transparent; }
.ab-detail-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 10px; }
.ab-detail-grid pre { margin: 0; }
.ab-output-block { margin-top: 8px; border-top: 1px dashed var(--theme-secondary); padding-top: 8px; }
.ab-output-head { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.ab-output-head .btn { white-space: nowrap; }
.ab-output-copy { margin-left: auto; }
.ab-output {
    margin: 7px 0 0;
    padding: 8px 10px;
    background: var(--theme-bg);
    border: 1px solid var(--theme-secondary);
    border-radius: 6px;
    font-family: var(--theme-font-family-mono, monospace);
    font-size: 11px;
    line-height: 1.5;
    max-height: 360px;
    overflow: auto;
    white-space: pre-wrap;
    word-break: break-word;
}
.ab-hash { display: flex; flex-direction: column; gap: 2px; margin-top: 7px; opacity: .7; }
.ab-pager { display: flex; align-items: center; justify-content: flex-end; gap: 8px; margin-top: 10px; flex-wrap: wrap; }
.ab-pager .form-select { width: auto; height: 28px; padding: 1px 24px 1px 8px; font-size: 12px; }
.ab-pager span { margin-right: auto; }

/* --- multi-select template picker --- */
.ab-tpl-row { align-items: flex-start; }
.ab-tpl { flex: 1 1 100%; min-width: 0; }
.ab-tpl > .btn { display: inline-flex; align-items: center; gap: 6px; }
.ab-tpl-panel { margin-top: 6px; border: 1px solid var(--theme-secondary); border-radius: 8px; padding: 8px 9px; background: rgba(0,0,0,.1); }
.ab-tpl-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; margin-bottom: 7px; }
.ab-tpl-head .ab-row { gap: 10px; }
.ab-tpl-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(232px, 1fr)); gap: 4px; max-height: 268px; overflow-y: auto; }
.ab-tpl-item { display: flex; align-items: flex-start; gap: 8px; padding: 6px 8px; border: 1px solid transparent; border-radius: 6px; cursor: pointer; margin: 0; }
.ab-tpl-item:hover { background: rgba(255,255,255,.04); }
.ab-tpl-item.ab-tpl-on { border-color: var(--theme-primary); background: rgba(255,255,255,.05); }
.ab-tpl-item input[type="checkbox"] { margin-top: 1px; }
.ab-tpl-text { display: flex; flex-direction: column; gap: 1px; min-width: 0; }
.ab-tpl-name { display: flex; align-items: center; gap: 6px; font-size: 12px; font-weight: 600; }
.ab-tpl-risk { color: #d9a441; font-size: 11px; }
.ab-tpl-actions { display: flex; align-items: center; justify-content: flex-end; gap: 8px; margin-top: 8px; }
.ab-tpl-actions > span { margin-right: auto; }

@media (max-width: 1000px) {
    .ab-split { grid-template-columns: 1fr; }
    .ab-agent-list { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }
    .ab-agent-list .ab-card-title { width: 100%; margin-bottom: 2px; }
    .ab-agent-list .ab-agent-item { width: auto; margin-bottom: 0; }
    .ab-agent-list .ab-empty { width: 100%; }
}
`],
})
export class AgentBridgeSettingsTabComponent extends BaseComponent implements OnInit, OnDestroy {
    @HostBinding('class.content-box') true

    sections = [
        { id: 'status', label: '概览', icon: 'fa-chart-line' },
        { id: 'agents', label: 'Agent 与接入', icon: 'fa-robot' },
        { id: 'servers', label: '服务器', icon: 'fa-server' },
        { id: 'audit', label: '审计', icon: 'fa-clipboard-list' },
        { id: 'settings', label: '安全设置', icon: 'fa-sliders-h' },
    ]
    section = 'status'
    status: any = { running: false, port: 0, startedAt: null, requests: 0, toolCalls: 0, denied: 0, error: null }
    startError: string | null = null
    agents: AgentRecord[] = []
    servers: DiscoveredServer[] = []
    discovered: DiscoveredAgent[] = []
    selectedAgentId: string | null = null
    selectedGrantServerId: string | null = null
    selectedGrant: Grant | null = null
    edit: any = null
    auditEntries: AuditEntry[] = []
    expandedSeq: number | null = null
    auditFilter = { agentId: '', tool: '', decision: '' }
    auditPage = 0
    auditPageSize = 50
    auditStats: any = { entries: 0, segments: 0, bytes: 0, outputs: 0, outputBytes: 0, dir: '' }
    outputTexts: Record<number, { text?: string, bytes?: number, storedBytes?: number, truncated?: boolean, sha256?: string, error?: string }> = {}
    loadingOutput: number | null = null
    templatePanelOpen = false
    selectedTemplates: string[] = []
    verifyResult: any = null
    message = ''
    messageType: 'ok' | 'error' = 'ok'
    busy = false
    revealedToken: string | null = null
    snippetText = ''
    testResults: Record<string, ServerTestResult> = {}
    testingServerId: string | null = null
    newAgentName = ''
    configTargetId = ''
    discoveryOpen = true
    discoveryTouched = false
    settings: any = {}
    private timer: any = null
    private previousMaxWidth: string | null = null

    constructor (
        public bridge: BridgeService,
        private platform: PlatformService,
        @Inject(ElementRef) private el: any,
        private zone: NgZone,
        private cdr: ChangeDetectorRef,
    ) {
        super()
    }

    async ngOnInit (): Promise<void> {
        // The generic settings-tab-body caps content at 600px; the bridge needs
        // room for its permission matrix. Scope the override to this instance.
        try {
            const parent = (this.el.nativeElement as HTMLElement).parentElement
            if (parent) {
                this.previousMaxWidth = parent.style.maxWidth
                parent.style.maxWidth = 'none'
            }
        } catch { }
        await this.bridge.init()
        this.settings = { ...this.bridge.store.store.settings, auditMaxMB: Math.round(this.bridge.store.store.settings.auditMaxBytes / 1024 / 1024) }
        await this.loadAll()
        // Electron exposes Node timers that zone.js does not patch; run the poll
        // inside the Angular zone and force a tick so status updates are visible.
        this.timer = setInterval(() => {
            this.zone.run(() => {
                this.refreshStatus()
                this.render()
            })
        }, 1500)
        this.render()
    }

    private render (): void {
        try {
            this.cdr.detectChanges()
        } catch { }
    }

    ngOnDestroy (): void {
        if (this.timer) {
            clearInterval(this.timer)
        }
        try {
            const parent = (this.el.nativeElement as HTMLElement).parentElement
            if (parent && this.previousMaxWidth !== null) {
                parent.style.maxWidth = this.previousMaxWidth
            }
        } catch { }
        super.ngOnDestroy()
    }

    get stateDetail (): string {
        if (this.status.running) {
            return this.endpoint
        }
        const err = this.status.error || this.startError || ''
        if (/EADDRINUSE|占用/.test(err)) {
            return '端口被占用，请检查其他 Tabby 窗口'
        }
        return '点击启动以启用 Agent 接入'
    }

    get dataDir (): string {
        return this.bridge.dataDir
    }

    get endpoint (): string {
        return this.bridge.getEndpoint()
    }

    get selectedAgent (): AgentRecord | null {
        return this.agents.find(a => a.id === this.selectedAgentId) ?? null
    }

    get auditPageCount (): number {
        return Math.max(1, Math.ceil(this.auditEntries.length / this.auditPageSize))
    }

    get auditPageEntries (): AuditEntry[] {
        const start = this.auditPage * this.auditPageSize
        return this.auditEntries.slice(start, start + this.auditPageSize)
    }

    get execTemplates (): ExecTemplate[] {
        return EXEC_TEMPLATES
    }

    get allowCount (): number {
        return this.lines(this.edit?.allow ?? '').length
    }

    /** How many rules the selected templates would add (deduplicated). */
    get templateAddCount (): number {
        if (!this.edit) {
            return 0
        }
        const existing = new Set(this.lines(this.edit.allow))
        let count = 0
        for (const t of EXEC_TEMPLATES) {
            if (!this.selectedTemplates.includes(t.id)) {
                continue
            }
            for (const cmd of t.commands) {
                if (!existing.has(cmd)) {
                    existing.add(cmd)
                    count++
                }
            }
        }
        return count
    }

    async loadAll (): Promise<void> {
        this.servers = this.bridge.store.servers()
        this.agents = [...this.bridge.store.agents()]
        try {
            this.discovered = await this.bridge.discovery.discover()
        } catch (e: any) {
            this.discovered = []
            this.toast('Agent 发现失败: ' + (e?.message ?? e), 'error')
        }
        if (!this.selectedAgentId && this.agents.length) {
            this.selectedAgentId = this.agents[0].id
        }
        if (!this.discoveryTouched && this.agents.length) {
            this.discoveryOpen = false
        }
        if (this.selectedAgentId && !this.agents.some(a => a.id === this.selectedAgentId)) {
            this.selectedAgentId = this.agents[0]?.id ?? null
        }
        if (this.selectedGrantServerId) {
            this.selectedGrant = this.bridge.getGrant(this.selectedAgentId!, this.selectedGrantServerId)
            if (!this.selectedGrant) {
                this.selectedGrantServerId = null
                this.edit = null
            }
        }
        this.auditStats = this.bridge.audit.status()
        this.refreshStatus()
        this.render()
        if (this.bridge.repairs.length) {
            const targets = Array.from(new Set(this.bridge.repairs.map(r => this.bridge.discovery.targetById(r.targetId)?.name ?? r.targetId)))
            this.toast(`已自动修复 ${this.bridge.repairs.length} 个客户端启动配置（${targets.join('、')}）。请重启客户端并完成“信任”。`)
            this.bridge.repairs = []
        }
        if (this.section === 'audit') {
            this.loadAudit()
        }
    }

    refreshStatus (): void {
        this.status = this.bridge.mcp.getStatus()
        this.startError = this.bridge.startError
    }

    selectSection (id: string): void {
        this.section = id
        this.snippetText = ''
        if (id === 'audit') {
            this.loadAudit()
        } else if (id === 'servers') {
            this.servers = this.bridge.store.servers()
        }
    }

    selectAgent (id: string): void {
        this.selectedAgentId = id
        this.selectedGrantServerId = null
        this.selectedGrant = null
        this.edit = null
        this.snippetText = ''
    }

    private toast (text: string, type: 'ok' | 'error' = 'ok'): void {
        this.message = text
        this.messageType = type
        setTimeout(() => {
            if (this.message === text) {
                this.message = ''
            }
        }, 6000)
    }

    async copy (text: string): Promise<void> {
        this.platform.setClipboard({ text })
        this.toast('已复制到剪贴板')
    }

    fmtTime (ts?: number): string {
        if (!ts) {
            return '—'
        }
        try {
            return new Date(ts).toLocaleString()
        } catch {
            return String(ts)
        }
    }

    fmtBytes (n: number): string {
        return formatBytes(n)
    }

    uptimeText (): string {
        if (!this.status.running || !this.status.startedAt) {
            return '—'
        }
        const sec = Math.floor((Date.now() - this.status.startedAt) / 1000)
        const h = Math.floor(sec / 3600)
        const m = Math.floor((sec % 3600) / 60)
        const s = sec % 60
        return h ? `${h}h ${m}m` : (m ? `${m}m ${s}s` : `${s}s`)
    }

    openDataDir (): void {
        this.bridge.revealPath(this.bridge.dataDir)
    }

    async toggleServer (): Promise<void> {
        this.busy = true
        try {
            if (this.status.running) {
                this.bridge.stopServer()
                this.toast('桥接服务已停止')
            } else {
                const r = await this.bridge.startServer()
                this.toast(r.ok ? '桥接服务已启动' : `启动失败: ${r.error}`, r.ok ? 'ok' : 'error')
            }
        } finally {
            this.busy = false
            this.refreshStatus()
        }
    }

    // ---------------- agents ----------------

    serverName (id?: string): string {
        if (!id) {
            return '—'
        }
        if (id === 'system') {
            return '本地管理'
        }
        return this.servers.find(s => s.id === id)?.name ?? id
    }

    async refreshAgents (): Promise<void> {
        this.busy = true
        try {
            this.discovered = await this.bridge.discovery.discover()
            this.toast('已重新扫描本机 Agent')
        } finally {
            this.busy = false
        }
    }

    oneClick (d: DiscoveredAgent): void {
        this.doOneClick(d).catch(e => this.toast(e?.message ?? String(e), 'error'))
    }

    private async doOneClick (d: DiscoveredAgent): Promise<void> {
        this.busy = true
        try {
            let agent = this.agents.find(a => a.configTargets.some(t => t.targetId === d.id))
            if (!agent) {
                const created = this.bridge.createAgent(d.name, 'discovered')
                agent = created.agent
                this.revealedToken = created.token
                this.agents = [...this.bridge.store.agents()]
            }
            this.selectedAgentId = agent.id
            this.section = 'agents'
            this.discoveryTouched = true
            this.discoveryOpen = false

            if (!d.writable) {
                this.snippetText = await this.bridge.discovery.snippet(agent, d.id)
                this.toast(`${d.name} 需要手动配置，已生成命令`, 'error')
                return
            }
            const owner = this.agents.find(a => a.id !== agent!.id && a.configTargets.some(t => t.targetId === d.id))
            if (owner) {
                const r = await this.platform.showMessageBox({
                    type: 'warning',
                    message: `${d.name} 已被 Agent “${owner.name}” 接入`,
                    detail: '继续会覆盖该配置中的桥接条目，并使其改用当前 Agent 的令牌。',
                    buttons: ['覆盖', '取消'],
                    defaultId: 1,
                    cancelId: 1,
                })
                if (r.response !== 0) {
                    return
                }
            }
            const result = await this.bridge.configureAgent(agent, d.id)
            this.toast(`已写入 ${d.name} 配置${result.backup ? '（已备份）' : ''}；请重启客户端或新开会话，WorkBuddy 还需点“信任”。`)
            await this.loadAll()
        } finally {
            this.busy = false
        }
    }

    async disconnectTarget (d: DiscoveredAgent): Promise<void> {
        const agent = this.agents.find(a => a.configTargets.some(t => t.targetId === d.id))
        if (!agent) {
            return
        }
        const r = await this.platform.showMessageBox({
            type: 'warning',
            message: `从 ${d.name} 中移除桥接配置？`,
            detail: '会删除配置文件中的 tabby-agent-bridge 条目（先创建备份）。',
            buttons: ['移除', '取消'],
            defaultId: 1,
            cancelId: 1,
        })
        if (r.response !== 0) {
            return
        }
        try {
            await this.bridge.unconfigureAgent(agent, d.id)
            this.toast('已移除配置')
            await this.loadAll()
        } catch (e: any) {
            this.toast(e?.message ?? String(e), 'error')
        }
    }

    createManualAgent (): void {
        if (!this.newAgentName.trim()) {
            return
        }
        const created = this.bridge.createAgent(this.newAgentName.trim(), 'manual')
        this.discoveryTouched = true
        this.discoveryOpen = false
        this.revealedToken = created.token
        this.newAgentName = ''
        this.loadAll()
        this.toast('Agent 已创建，请保存令牌并为其配置权限')
    }

    async toggleAgent (enabled: boolean): Promise<void> {
        if (!this.selectedAgent) {
            return
        }
        this.bridge.setAgentEnabled(this.selectedAgent.id, enabled)
        this.selectedAgent.enabled = enabled
        this.toast(enabled ? 'Agent 已启用' : 'Agent 已禁用')
    }

    async rotateToken (): Promise<void> {
        if (!this.selectedAgent) {
            return
        }
        const r = await this.platform.showMessageBox({
            type: 'warning',
            message: `轮换 “${this.selectedAgent.name}” 的令牌？`,
            detail: '旧令牌立即失效。使用该令牌的 Agent 需要重启或重新读取令牌文件。',
            buttons: ['轮换', '取消'],
            defaultId: 1,
            cancelId: 1,
        })
        if (r.response !== 0) {
            return
        }
        this.revealedToken = this.bridge.rotateToken(this.selectedAgent.id)
        this.toast('令牌已轮换')
    }

    async copyToken (): Promise<void> {
        if (!this.selectedAgent) {
            return
        }
        const r = await this.platform.showMessageBox({
            type: 'warning',
            message: '将明文令牌复制到剪贴板？',
            detail: '剪贴板可能被其他程序读取。仅在排查问题时使用，完成后请清空剪贴板。',
            buttons: ['复制', '取消'],
            defaultId: 1,
            cancelId: 1,
        })
        if (r.response !== 0) {
            return
        }
        const token = await this.bridge.copyAgentTokenOnce(this.selectedAgent.id)
        if (!token) {
            this.toast('令牌文件不存在，请轮换令牌', 'error')
            return
        }
        this.platform.setClipboard({ text: token })
        this.toast('令牌已复制，请及时清空剪贴板')
    }

    copyRevealedToken (): void {
        if (this.revealedToken) {
            this.platform.setClipboard({ text: this.revealedToken })
            this.toast('已复制新令牌')
        }
    }

    async deleteAgent (): Promise<void> {
        if (!this.selectedAgent) {
            return
        }
        const agent = this.selectedAgent
        const r = await this.platform.showMessageBox({
            type: 'warning',
            message: `删除 Agent “${agent.name}”？`,
            detail: '其令牌立即失效，所有服务器授权与令牌文件会一并删除。此操作不可撤销。',
            buttons: ['删除', '取消'],
            defaultId: 1,
            cancelId: 1,
        })
        if (r.response !== 0) {
            return
        }
        this.bridge.deleteAgent(agent.id)
        this.selectedAgentId = null
        this.selectedGrantServerId = null
        this.selectedGrant = null
        this.edit = null
        await this.loadAll()
        this.toast('Agent 已删除')
    }

    get configuredTargets (): DiscoveredAgent[] {
        return this.discovered.filter(d => this.isTargetConfigured(d))
    }

    writeSelectedConfig (): void {
        const d = this.discovered.find(x => x.id === this.configTargetId)
        if (d) {
            this.writeConfig(d)
        }
    }

    showSelectedSnippet (): void {
        const d = this.discovered.find(x => x.id === this.configTargetId)
        if (d) {
            this.showSnippet(d)
        }
    }

    toggleDiscovery (): void {
        this.discoveryTouched = true
        this.discoveryOpen = !this.discoveryOpen
    }

    isTargetConfigured (d: DiscoveredAgent): boolean {
        return Boolean(this.selectedAgent?.configTargets.some(t => t.targetId === d.id))
    }

    configBadgeText (d: DiscoveredAgent): string {
        if (this.isTargetConfigured(d)) {
            return '已写入配置'
        }
        if (d.configured) {
            return '已被其他 Agent 写入'
        }
        if (!d.writable) {
            return '需手动配置'
        }
        return '未写入配置'
    }

    configBadgeClass (d: DiscoveredAgent): string {
        if (this.isTargetConfigured(d)) {
            return 'ok'
        }
        if (d.configured) {
            return 'warn'
        }
        return 'muted'
    }

    async writeConfig (d: DiscoveredAgent): Promise<void> {
        if (!this.selectedAgent) {
            return
        }
        const agent = this.selectedAgent
        this.busy = true
        try {
            if (d.configured && !this.isTargetConfigured(d)) {
                const r = await this.platform.showMessageBox({
                    type: 'warning',
                    message: `${d.name} 已存在桥接配置`,
                    detail: '继续会覆盖现有条目，并改用当前 Agent 的令牌。',
                    buttons: ['覆盖', '取消'],
                    defaultId: 1,
                    cancelId: 1,
                })
                if (r.response !== 0) {
                    return
                }
            }
            const result = await this.bridge.configureAgent(agent, d.id)
            this.toast(`已写入配置：${result.path}${result.backup ? '（已备份）' : ''}；请重启客户端并确认已连接。`)
            await this.loadAll()
        } catch (e: any) {
            this.toast(e?.message ?? String(e), 'error')
        } finally {
            this.busy = false
        }
    }

    async showSnippet (d: DiscoveredAgent): Promise<void> {
        if (!this.selectedAgent) {
            return
        }
        try {
            this.snippetText = await this.bridge.discovery.snippet(this.selectedAgent, d.id)
        } catch (e: any) {
            this.toast(e?.message ?? String(e), 'error')
        }
    }

    async removeConfig (d: DiscoveredAgent): Promise<void> {
        if (!this.selectedAgent) {
            return
        }
        const r = await this.platform.showMessageBox({
            type: 'warning',
            message: `从 ${d.name} 移除桥接配置？`,
            detail: '会先备份再删除配置中的条目。',
            buttons: ['移除', '取消'],
            defaultId: 1,
            cancelId: 1,
        })
        if (r.response !== 0) {
            return
        }
        try {
            await this.bridge.unconfigureAgent(this.selectedAgent, d.id)
            this.toast('已移除配置')
            await this.loadAll()
        } catch (e: any) {
            this.toast(e?.message ?? String(e), 'error')
        }
    }

    // ---------------- grants ----------------

    hasGrant (serverId: string): boolean {
        return Boolean(this.selectedAgent && this.bridge.getGrant(this.selectedAgent.id, serverId))
    }

    grantSummary (serverId: string): string {
        const g = this.selectedAgent ? this.bridge.getGrant(this.selectedAgent.id, serverId) : null
        if (!g) {
            return ''
        }
        const parts: string[] = []
        parts.push(g.exec.mode === 'none' ? '命令禁用' : (g.exec.mode === 'any' ? '任意命令' : `白名单 ${g.exec.allow.length} 条`))
        if (g.upload.enabled) {
            parts.push(g.upload.maxBytes === 0 ? '上传不限' : '可上传')
        }
        if (g.download.enabled) {
            parts.push(g.download.maxBytes === 0 ? '下载不限' : '可下载')
        }
        if (g.list.enabled) {
            parts.push('可浏览')
        }
        return parts.join(' · ')
    }

    async toggleGrant (server: DiscoveredServer, checked: boolean): Promise<void> {
        if (!this.selectedAgent) {
            return
        }
        if (checked) {
            const grant = this.bridge.ensureGrant(this.selectedAgent.id, server.id)
            this.selectedGrantServerId = server.id
            this.selectedGrant = grant
            this.loadEdit(grant)
            this.toast('已授权，请配置最小权限策略')
        } else {
            const r = await this.platform.showMessageBox({
                type: 'warning',
                message: `撤销对 “${server.name}” 的访问？`,
                detail: '该 Agent 的所有 SSH/SCP 权限将立即失效。',
                buttons: ['撤销', '取消'],
                defaultId: 1,
                cancelId: 1,
            })
            if (r.response !== 0) {
                return
            }
            this.bridge.removeGrant(this.selectedAgent.id, server.id)
            if (this.selectedGrantServerId === server.id) {
                this.selectedGrantServerId = null
                this.selectedGrant = null
                this.edit = null
            }
            this.toast('授权已撤销')
        }
    }

    editGrant (server: DiscoveredServer): void {
        if (!this.selectedAgent) {
            return
        }
        const grant = this.bridge.getGrant(this.selectedAgent.id, server.id)
        if (!grant) {
            return
        }
        this.selectedGrantServerId = server.id
        this.selectedGrant = grant
        this.loadEdit(grant)
        setTimeout(() => {
            try {
                ;(document.querySelector('.ab-policy') as HTMLElement)?.scrollIntoView({ block: 'start', behavior: 'smooth' })
            } catch { }
        }, 80)
    }

    private loadEdit (grant: Grant): void {
        this.templatePanelOpen = false
        this.selectedTemplates = []
        this.edit = {
            execMode: grant.exec.mode,
            allow: (grant.exec.allow ?? []).join('\n'),
            deny: (grant.exec.deny ?? []).join('\n'),
            timeout: grant.exec.maxTimeoutSec,
            outputKB: Math.round(grant.exec.maxOutputBytes / 1024),
            uploadEnabled: grant.upload.enabled,
            uploadRoots: grant.upload.remoteRoots.join('\n'),
            uploadMaxMB: Math.max(1, Math.round(grant.upload.maxBytes / 1024 / 1024)),
            uploadOverwrite: grant.upload.overwrite,
            downloadEnabled: grant.download.enabled,
            downloadRoots: grant.download.remoteRoots.join('\n'),
            downloadMaxMB: Math.max(1, Math.round(grant.download.maxBytes / 1024 / 1024)),
            downloadOverwrite: grant.download.overwrite,
            listEnabled: grant.list.enabled,
            listRoots: grant.list.remoteRoots.join('\n'),
            localRead: grant.local.readRoots.join('\n'),
            localWrite: grant.local.writeRoots.join('\n'),
        }
    }

    get serversWithoutUser (): number {
        return this.servers.filter(s => !s.user).length
    }

    get userSuggestions (): string[] {
        const current = process.env.USERNAME || process.env.USER || ''
        return Array.from(new Set([...USER_SUGGESTIONS, ...(current ? [current] : [])]))
    }

    get rootPresets (): string[] {
        return ROOT_PRESETS
    }

    get localPresets (): { label: string, value: string }[] {
        const home = os.homedir()
        return [
            { label: '下载目录', value: path.join(home, 'Downloads') },
            { label: '桌面', value: path.join(home, 'Desktop') },
            { label: '文档', value: path.join(home, 'Documents') },
            { label: '桥接数据目录', value: this.bridge.dataDir },
        ]
    }

    agentIcon (d: DiscoveredAgent): string {
        const icons: Record<string, string> = {
            'claude-desktop': 'fa-comment-dots',
            'claude-code': 'fa-terminal',
            codex: 'fa-code',
            cursor: 'fa-mouse-pointer',
            vscode: 'fa-code-branch',
            windsurf: 'fa-wind',
            workbuddy: 'fa-briefcase',
            cline: 'fa-robot',
            trae: 'fa-paper-plane',
        }
        return icons[d.id] ?? 'fa-plug'
    }

    toggleTemplate (id: string): void {
        const idx = this.selectedTemplates.indexOf(id)
        if (idx >= 0) {
            this.selectedTemplates = this.selectedTemplates.filter(x => x !== id)
        } else {
            this.selectedTemplates = [...this.selectedTemplates, id]
        }
        this.render()
    }

    selectAllTemplates (): void {
        this.selectedTemplates = EXEC_TEMPLATES.map(t => t.id)
        this.render()
    }

    /** Merge (never replace) the selected presets into the allowlist. */
    applySelectedTemplates (): void {
        if (!this.edit) {
            return
        }
        const current = this.lines(this.edit.allow)
        const existing = new Set(current)
        let added = 0
        const names: string[] = []
        for (const t of EXEC_TEMPLATES) {
            if (!this.selectedTemplates.includes(t.id)) {
                continue
            }
            names.push(t.name)
            for (const cmd of t.commands) {
                if (!existing.has(cmd)) {
                    existing.add(cmd)
                    current.push(cmd)
                    added++
                }
            }
        }
        this.edit.allow = current.join('\n')
        this.edit.execMode = 'allowlist'
        this.selectedTemplates = []
        this.templatePanelOpen = false
        this.toast(added
            ? `已套用 ${names.join('、')}，新增 ${added} 条规则（共 ${current.length} 条）`
            : `所选模板的命令已全部存在（共 ${current.length} 条）`)
        this.render()
    }

    addRoot (kind: 'upload' | 'download' | 'list', event: any): void {
        const value = event?.target?.value
        if (!value) {
            return
        }
        const field = kind === 'upload' ? 'uploadRoots' : (kind === 'download' ? 'downloadRoots' : 'listRoots')
        const roots = this.lines(this.edit[field])
        if (!roots.includes(value)) {
            roots.push(value)
        }
        this.edit[field] = roots.join('\n')
        if (event.target) {
            event.target.value = ''
        }
    }

    addLocalRoot (kind: 'read' | 'write', event: any): void {
        const value = event?.target?.value
        if (!value) {
            return
        }
        const field = kind === 'read' ? 'localRead' : 'localWrite'
        const roots = this.lines(this.edit[field])
        if (!roots.includes(value)) {
            roots.push(value)
        }
        this.edit[field] = roots.join('\n')
        if (event.target) {
            event.target.value = ''
        }
    }

    saveUsername (server: DiscoveredServer, value: string): void {
        this.bridge.setServerUsername(server.id, value)
        delete this.testResults[server.id]
        this.servers = this.bridge.store.servers()
        const next = this.servers.find(s => s.id === server.id)
        this.toast(next?.user ? `登录用户已设为 ${next.user}` : '已清除登录用户覆盖')
    }

    closePolicy (): void {
        this.selectedGrantServerId = null
        this.selectedGrant = null
        this.edit = null
    }

    codeLabel (code?: string): string {
        const labels: Record<string, string> = {
            NO_USERNAME: '缺少登录用户',
            AUTH_FAILED: '认证失败',
            NO_CREDENTIALS: '无可用凭据',
            NO_AGENT: '未找到 SSH Agent',
            HOST_KEY_UNTRUSTED: '主机密钥未信任',
            HOST_KEY_CHANGED: '主机密钥已变更',
            CONNECT_FAILED: '连接失败',
            CONNECT_TIMEOUT: '连接超时',
            UNSUPPORTED_PROFILE_FEATURE: '配置暂不支持',
            JUMP_HOST_NOT_FOUND: '跳板机不存在',
            JUMP_FORWARD_FAILED: '跳板通道失败',
            SERVER_NOT_FOUND: '服务器不存在',
            NODE_REQUIRED: '需要 Node.js',
            BRIDGE_MISSING: '桥接脚本缺失',
        }
        return code ? (labels[code] ?? code) : ''
    }

    private mbToBytes (value: any, fallbackMB: number): number {
        if (value === 0 || value === '0') {
            return 0
        }
        const mb = Number(value)
        const safe = Math.min(4096, Math.max(1, Number.isFinite(mb) && mb > 0 ? mb : fallbackMB))
        return safe * 1024 * 1024
    }

    private lines (text: string): string[] {
        return String(text ?? '')
            .split('\n')
            .map(x => x.trim())
            .filter(Boolean)
    }

    saveGrant (): void {
        if (!this.selectedGrant || !this.edit) {
            return
        }
        const g = this.selectedGrant
        g.exec.mode = this.edit.execMode
        g.exec.allow = this.lines(this.edit.allow)
        g.exec.deny = this.lines(this.edit.deny)
        g.exec.maxTimeoutSec = Math.min(600, Math.max(1, Number(this.edit.timeout) || 60))
        g.exec.maxOutputBytes = Math.min(4 * 1024 * 1024, Math.max(1024, (Number(this.edit.outputKB) || 256) * 1024))
        g.upload.enabled = this.edit.uploadEnabled
        g.upload.remoteRoots = this.lines(this.edit.uploadRoots)
        g.upload.maxBytes = this.mbToBytes(this.edit.uploadMaxMB, 8)
        g.upload.overwrite = this.edit.uploadOverwrite
        g.download.enabled = this.edit.downloadEnabled
        g.download.remoteRoots = this.lines(this.edit.downloadRoots)
        g.download.maxBytes = this.mbToBytes(this.edit.downloadMaxMB, 8)
        g.download.overwrite = this.edit.downloadOverwrite
        g.list.enabled = this.edit.listEnabled
        g.list.remoteRoots = this.lines(this.edit.listRoots)
        g.local.readRoots = this.lines(this.edit.localRead)
        g.local.writeRoots = this.lines(this.edit.localWrite)
        this.bridge.saveGrant(g)
        this.toast('策略已保存并立即生效')
    }

    async removeGrant (): Promise<void> {
        if (!this.selectedGrant || !this.selectedAgent) {
            return
        }
        const serverId = this.selectedGrant.serverId
        const r = await this.platform.showMessageBox({
            type: 'warning',
            message: `撤销对 “${this.serverName(serverId)}” 的授权？`,
            buttons: ['撤销', '取消'],
            defaultId: 1,
            cancelId: 1,
        })
        if (r.response !== 0) {
            return
        }
        this.bridge.removeGrant(this.selectedAgent.id, serverId)
        this.selectedGrant = null
        this.selectedGrantServerId = null
        this.edit = null
        this.toast('授权已撤销')
    }

    // ---------------- servers ----------------

    reloadServers (): void {
        this.servers = this.bridge.store.servers()
        this.toast('服务器列表已刷新')
    }

    pendingFor (serverId: string): any {
        return this.bridge.ssh.pendingHostKeyFor(serverId)
    }

    async testServer (s: DiscoveredServer): Promise<void> {
        this.testingServerId = s.id
        try {
            this.testResults[s.id] = await this.bridge.testServer(s.id)
            this.servers = this.bridge.store.servers()
        } finally {
            this.testingServerId = null
        }
    }

    async trustPending (s: DiscoveredServer): Promise<void> {
        const pending = this.pendingFor(s.id)
        const changed = Boolean(pending && pending.mismatch)
        const r = await this.platform.showMessageBox({
            type: 'warning',
            message: changed ? `主机密钥已变更：${s.name}` : `信任 ${s.name} 的主机密钥？`,
            detail: changed
                ? '新指纹与已信任的记录不一致，存在中间人攻击可能。只有在确认服务器确实更换了密钥时才继续。'
                : '仅在你能核对指纹来源时确认。信任后，未来指纹变化将被拒绝。',
            buttons: ['信任', '取消'],
            defaultId: 1,
            cancelId: 1,
        })
        if (r.response !== 0) {
            return
        }
        const trusted = this.bridge.trustHostKey(s.id)
        if (trusted) {
            this.toast('主机密钥已信任')
        }
        await this.testServer(s)
    }

    async forgetKeys (s: DiscoveredServer): Promise<void> {
        const r = await this.platform.showMessageBox({
            type: 'warning',
            message: `清除 ${s.name} 的主机密钥信任？`,
            detail: '下次连接需要重新确认指纹。',
            buttons: ['清除', '取消'],
            defaultId: 1,
            cancelId: 1,
        })
        if (r.response !== 0) {
            return
        }
        this.bridge.forgetHostKeys(s.id)
        this.servers = this.bridge.store.servers()
        this.toast('已清除主机密钥信任')
    }

    // ---------------- audit ----------------

    loadAudit (): void {
        const filter: any = {}
        if (this.auditFilter.agentId) {
            filter.agentId = this.auditFilter.agentId
        }
        if (this.auditFilter.tool) {
            filter.tool = this.auditFilter.tool
        }
        if (this.auditFilter.decision) {
            filter.decision = this.auditFilter.decision
        }
        // Load a deeper window so pagination is meaningful; the table only renders
        // one page at a time.
        this.auditEntries = this.bridge.recentAudit(2000, filter)
        this.auditStats = this.bridge.audit.status()
        this.auditPage = 0
        this.outputTexts = {}
        this.render()
    }

    verifyAudit (): void {
        this.verifyResult = this.bridge.verifyAudit()
        this.auditStats = this.bridge.audit.status()
    }

    toggleAudit (e: AuditEntry): void {
        const opening = this.expandedSeq !== e.seq
        this.expandedSeq = opening ? e.seq : null
        this.render()
        if (opening) {
            // Keep the detail visible when the row sits at the bottom of the viewport.
            setTimeout(() => {
                try {
                    ;(document.querySelector('tr.ab-detail-row') as HTMLElement | null)
                        ?.scrollIntoView({ block: 'nearest', behavior: 'smooth' })
                } catch { }
            }, 60)
        }
    }

    changeAuditPageSize (): void {
        this.auditPage = 0
        this.render()
    }

    prevAuditPage (): void {
        this.auditPage = Math.max(0, this.auditPage - 1)
        this.render()
    }

    nextAuditPage (): void {
        this.auditPage = Math.min(this.auditPageCount - 1, this.auditPage + 1)
        this.render()
    }

    /**
     * Decrypt (or hide) the stored output for one record. The backend verifies the
     * blob hash against the audit chain and records the reveal itself.
     */
    revealOutput (e: AuditEntry): void {
        if (this.outputTexts[e.seq]) {
            const next = { ...this.outputTexts }
            delete next[e.seq]
            this.outputTexts = next
            this.render()
            return
        }
        this.loadingOutput = e.seq
        this.render()
        try {
            const result = this.bridge.readAuditOutput(e.seq)
            this.outputTexts = { ...this.outputTexts, [e.seq]: result }
            this.auditStats = this.bridge.audit.status()
        } catch (err: any) {
            this.outputTexts = { ...this.outputTexts, [e.seq]: { error: err?.message ?? String(err) } }
        } finally {
            this.loadingOutput = null
            this.render()
        }
    }

    auditParamsText (e: AuditEntry): string {
        try {
            return JSON.stringify(e.params ?? {}, null, 2)
        } catch {
            return '(unserializable)'
        }
    }

    auditResultText (e: AuditEntry): string {
        try {
            return JSON.stringify({ ...(e.result ?? {}), decision: e.decision, error: e.errorCode, reason: e.reason }, null, 2)
        } catch {
            return '(unserializable)'
        }
    }

    async exportAudit (): Promise<void> {
        try {
            const bundle = await this.bridge.exportAudit()
            if (bundle) {
                this.toast('审计日志已导出到 ' + bundle)
            }
        } catch (e: any) {
            this.toast(e?.message ?? String(e), 'error')
        }
    }

    async archiveAudit (): Promise<void> {
        const r = await this.platform.showMessageBox({
            type: 'warning',
            message: '归档现有审计日志并重建空链？',
            detail: '旧日志会保存在 audit/archive-* 目录，新链从零开始，并记录一条归档事件。',
            buttons: ['归档', '取消'],
            defaultId: 1,
            cancelId: 1,
        })
        if (r.response !== 0) {
            return
        }
        try {
            const dir = this.bridge.archiveAudit()
            this.expandedSeq = null
            this.verifyResult = null
            this.outputTexts = {}
            this.loadAudit()
            this.toast('已归档到 ' + dir)
        } catch (e: any) {
            this.toast(e?.message ?? String(e), 'error')
        }
    }

    // ---------------- settings ----------------

    async saveSettings (): Promise<void> {
        this.busy = true
        try {
            const patch: any = {
                port: Math.min(65535, Math.max(1024, Number(this.settings.port) || 37653)),
                autoStart: Boolean(this.settings.autoStart),
                exposeHostToAgent: Boolean(this.settings.exposeHostToAgent),
                maxConcurrentOps: Math.min(32, Math.max(1, Number(this.settings.maxConcurrentOps) || 4)),
                rateLimitPerMin: Math.min(600, Math.max(1, Number(this.settings.rateLimitPerMin) || 60)),
                auditMaxBytes: Math.min(256, Math.max(1, Number(this.settings.auditMaxMB) || 5)) * 1024 * 1024,
            }
            const r = await this.bridge.updateSettings(patch)
            this.bridge.audit.maxBytes = patch.auditMaxBytes
            this.settings = { ...this.bridge.store.store.settings, auditMaxMB: Math.round(patch.auditMaxBytes / 1024 / 1024) }
            if (r.ok) {
                this.toast('设置已保存' + (patch.port !== undefined ? '（服务已重启）' : ''))
            } else {
                this.toast('设置已保存，但服务重启失败: ' + r.error, 'error')
            }
            this.refreshStatus()
        } catch (e: any) {
            this.toast(e?.message ?? String(e), 'error')
        } finally {
            this.busy = false
        }
    }
}
