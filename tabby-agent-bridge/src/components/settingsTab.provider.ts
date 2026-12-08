import { Injectable } from '@angular/core'
import { SettingsTabProvider } from 'tabby-settings'
import { AgentBridgeSettingsTabComponent } from './settingsTab.component'

/** @hidden */
@Injectable()
export class AgentBridgeSettingsTabProvider extends SettingsTabProvider {
    id = 'agent-ssh-bridge'
    icon = 'robot'
    title = 'Agent SSH Bridge'
    weight = 5

    getComponentType (): any {
        return AgentBridgeSettingsTabComponent
    }
}
