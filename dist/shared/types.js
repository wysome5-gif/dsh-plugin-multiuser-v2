/**
 * Shared types for dsh-plugin-multiuser v0.2 (Host + Client).
 */
export function buildUiFlags(role, sandboxEnabled, ldapEnabled = false) {
    if (role === 'admin') {
        return {
            showPluginManager: true,
            showPluginMarket: true,
            showModelSettings: true,
            showCredentialsSettings: true,
            showAdminPanel: true,
            showExecHostSelector: true,
            sandboxEnabled,
            ldapEnabled,
        };
    }
    return {
        showPluginManager: false,
        showPluginMarket: false,
        showModelSettings: false,
        showCredentialsSettings: false,
        showAdminPanel: false,
        showExecHostSelector: false,
        sandboxEnabled,
        ldapEnabled,
    };
}
//# sourceMappingURL=types.js.map