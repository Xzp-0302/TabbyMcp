import { NgModule } from '@angular/core'
import { CommonModule } from '@angular/common'
import { FormsModule } from '@angular/forms'
import TabbyCoreModule, { AppService } from 'tabby-core'
import { SettingsTabProvider } from 'tabby-settings'
import { AgentBridgeSettingsTabComponent } from './components/settingsTab.component'
import { AgentBridgeSettingsTabProvider } from './components/settingsTab.provider'
import { BridgeService } from './services/bridge.service'

/**
 * Tabby plugin entry point.
 *
 * The module starts the local MCP server after the host app is ready and adds a
 * dedicated management tab under Settings.
 */
@NgModule({
    imports: [
        CommonModule,
        FormsModule,
        TabbyCoreModule,
    ],
    declarations: [
        AgentBridgeSettingsTabComponent,
    ],
    providers: [
        { provide: SettingsTabProvider, useClass: AgentBridgeSettingsTabProvider, multi: true },
    ],
})
export default class AgentBridgeModule {
    constructor (
        bridge: BridgeService,
        app: AppService,
    ) {
        app.ready$.subscribe(() => {
            bridge.init().catch(() => null)
        })
    }
}
