/**
 * Shared typed error. `code` is a stable machine-readable identifier that the
 * UI maps to a human-readable label; `message` is safe to show to the user and
 * to the calling agent.
 */
export class BridgeError extends Error {
    constructor (public code: string, message: string, public detail?: any) {
        super(message)
        this.name = 'BridgeError'
    }
}
