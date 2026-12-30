import type { AuditLogRecord, AuditResult, AuthSource, DailyUsageRecord, EffectiveSandboxPolicy, EffectiveUserPermissions, LdapConfig, ModelGrant, ModelGrantSpec, PluginGrant, PublicAuthSession, PublicLdapConfig, PublicUser, ResolvedMultiuserConfig, RoleGroup, UserRole, UserSandboxPolicy, UserStatus } from '../../shared/types.js';
export interface UserRow {
    id: string;
    username: string;
    display_name?: string;
    email?: string;
    auth_source?: AuthSource;
    external_dn?: string | null;
    ldap_groups_json?: string;
    password_hash: string;
    role: UserRole;
    status: UserStatus;
    group_id?: string | null;
    extra_group_ids_json?: string;
    workspace_path: string;
    daily_token_limit: number;
    max_sessions?: number;
    must_change_password: number;
    expires_at?: number | null;
    last_login_at?: number | null;
    sandbox_policy_json?: string;
    denied_plugins_json?: string;
    note?: string;
    created_at: number;
    updated_at: number;
}
export interface SessionRow {
    token_hash: string;
    user_id: string;
    ip_address: string | null;
    user_agent: string | null;
    auth_source: AuthSource;
    last_seen_at: number;
    expires_at: number;
    created_at: number;
}
/** Validate userId format so it is always safe for container names and workspace directory names. */
export declare function sanitizeUserId(userId: string): string;
export declare function formatUtcDate(nowMs?: number): string;
/** Check whether a user account is currently active and not past `expiresAt`. */
export declare function isUserCurrentlyActive(user: Pick<PublicUser, 'status' | 'expiresAt'>, nowMs?: number): {
    active: boolean;
    reason?: 'disabled' | 'expired';
};
/** Built-in seeded enterprise Role Group templates. */
export declare const BUILTIN_ROLE_GROUPS: ReadonlyArray<Omit<RoleGroup, 'createdAt' | 'updatedAt'>>;
/**
 * Compute effective per-user sandbox policy by layering:
 * Host ResolvedMultiuserConfig -> User's RoleGroup(s) -> User's personal SandboxPolicy override.
 */
export declare function computeEffectiveSandboxPolicy(baseConfig: ResolvedMultiuserConfig, groups: readonly RoleGroup[], userOverride: UserSandboxPolicy): EffectiveSandboxPolicy;
/**
 * SQLite persistence repository built on Node.js built-in `node:sqlite`.
 * Zero native C++ dependencies; enforces 0600 file permissions on disk and
 * seamlessly migrates existing v0.1 databases in-place.
 */
export declare class MultiuserRepository {
    private readonly db;
    readonly dbPath: string;
    private closed;
    constructor(dbPath: string);
    private getTableColumns;
    private runAutoMigrations;
    private seedBuiltinRoleGroups;
    /**
     * One-time idempotent migration for v0.3 capability matrix:
     * - Merges any missing built-in `basic_chat` + `sandbox_exec` plugins into existing
     *   `grp_standard` and `grp_developer` while preserving admin-added grants (e.g.
     *   standalone `tool-web` or approved third-party plugins).
     * - Merges any missing built-in `basic_chat` plugins into existing `grp_readonly`.
     * - Records completion in `system_settings['migration.plugin_matrix_v3'] = '1'`.
     */
    private migratePluginMatrixV3;
    close(): void;
    listRoleGroups(): RoleGroup[];
    getRoleGroup(id: string): RoleGroup | undefined;
    getDefaultRoleGroup(): RoleGroup;
    createRoleGroup(input: {
        id?: string;
        name: string;
        description?: string;
        isDefault?: boolean;
        dailyTokenLimit?: number;
        maxSessions?: number;
        sandboxPolicy?: UserSandboxPolicy;
        modelGrants?: readonly ModelGrantSpec[];
        pluginGrants?: readonly {
            pluginId: string;
            allowedTools: '*' | readonly string[];
        }[];
    }): RoleGroup;
    updateRoleGroup(id: string, patch: {
        name?: string;
        description?: string;
        isDefault?: boolean;
        dailyTokenLimit?: number;
        maxSessions?: number;
        sandboxPolicy?: UserSandboxPolicy;
        modelGrants?: readonly ModelGrantSpec[];
        pluginGrants?: readonly {
            pluginId: string;
            allowedTools: '*' | readonly string[];
        }[];
    }): RoleGroup | undefined;
    deleteRoleGroup(id: string): boolean;
    countUsers(): number;
    countAdmins(): number;
    createUser(input: {
        id?: string;
        username: string;
        displayName?: string;
        email?: string;
        authSource?: AuthSource;
        externalDn?: string | null;
        ldapGroups?: readonly string[];
        passwordHash: string;
        role: UserRole;
        groupId?: string | null;
        extraGroupIds?: readonly string[];
        workspacePath: string;
        dailyTokenLimit?: number;
        maxSessions?: number;
        mustChangePassword?: boolean;
        expiresAt?: number | null;
        sandboxPolicy?: UserSandboxPolicy;
        deniedPlugins?: readonly string[];
        note?: string;
    }): PublicUser;
    getUserRowByUsername(username: string): UserRow | undefined;
    getUserRowByExternalDn(externalDn: string): UserRow | undefined;
    getUserRowById(id: string): UserRow | undefined;
    getUserById(id: string): PublicUser | undefined;
    listUsers(): PublicUser[];
    recordUserLogin(id: string, nowMs?: number): void;
    updateUser(id: string, patch: {
        displayName?: string;
        email?: string;
        authSource?: AuthSource;
        externalDn?: string | null;
        ldapGroups?: readonly string[];
        role?: UserRole;
        status?: UserStatus;
        groupId?: string | null;
        extraGroupIds?: readonly string[];
        dailyTokenLimit?: number;
        maxSessions?: number;
        mustChangePassword?: boolean;
        passwordHash?: string;
        expiresAt?: number | null;
        lastLoginAt?: number | null;
        sandboxPolicy?: UserSandboxPolicy;
        deniedPlugins?: readonly string[];
        note?: string;
    }): PublicUser | undefined;
    deleteUser(id: string): boolean;
    getGroupsForUser(user: PublicUser): RoleGroup[];
    resolveEffectivePermissions(userId: string, baseConfig?: ResolvedMultiuserConfig, nowMs?: number): EffectiveUserPermissions;
    createAuthSession(input: {
        tokenHash: string;
        userId: string;
        ipAddress?: string | null;
        userAgent?: string | null;
        authSource?: AuthSource;
        expiresAt: number;
    }): void;
    /**
     * Enforce per-user concurrent session limit; evicts oldest sessions beyond `maxSessions`
     * and returns the evicted `tokenHash` strings so live sockets can be closed.
     */
    enforceMaxSessionsForUser(userId: string, maxSessions: number): string[];
    listSessionsForUser(userId: string, currentTokenHash?: string, nowMs?: number): PublicAuthSession[];
    countActiveSessions(nowMs?: number): number;
    deleteSessionByPrefixForUser(userId: string, sessionIdPrefix: string): string | undefined;
    getActiveSessionWithUser(tokenHash: string, nowMs?: number): {
        session: SessionRow;
        user: PublicUser;
    } | undefined;
    deleteAuthSession(tokenHash: string): boolean;
    deleteSessionsForUser(userId: string): number;
    pruneExpiredSessions(nowMs?: number): number;
    listModelGrants(userId: string): ModelGrant[];
    replaceModelGrants(userId: string, grants: readonly {
        providerId: string;
        modelId: string;
        isDefault?: boolean;
    }[]): ModelGrant[];
    /**
     * Checks whether `userId` is authorized to use `providerId/modelId` via EITHER
     * direct `user_model_grants` OR any assigned `RoleGroup` model grants (supporting `*` wildcards).
     */
    hasModelGrant(userId: string, providerId: string, modelId: string): boolean;
    listPluginGrants(userId: string): PluginGrant[];
    listEffectivePluginGrants(userId: string): PluginGrant[];
    replacePluginGrants(userId: string, grants: readonly {
        pluginId: string;
        allowedTools: '*' | readonly string[];
    }[]): PluginGrant[];
    assignSessionOwner(sessionId: string, ownerUserId: string): void;
    getSessionOwner(sessionId: string): string | undefined;
    listSessionIdsForUser(ownerUserId: string): string[];
    deleteSessionAcl(sessionId: string): boolean;
    addTokenUsage(userId: string, promptTokens: number, completionTokens: number, dateStr?: string): void;
    getDailyTokenUsage(userId: string, dateStr?: string): DailyUsageRecord;
    listDailyUsageRanking(dateStr?: string, limit?: number): DailyUsageRecord[];
    writeAuditLog(entry: {
        userId?: string | null;
        action: string;
        target?: string | null;
        result: AuditResult;
        meta?: Record<string, unknown> | null;
    }): void;
    listAuditLogs(options?: {
        userId?: string;
        action?: string;
        actionPrefix?: string;
        result?: AuditResult;
        query?: string;
        limit?: number;
        offset?: number;
    }): AuditLogRecord[];
    getSystemSetting<T>(key: string): T | undefined;
    setSystemSetting(key: string, value: unknown): void;
    /**
     * Load active LDAP configuration by merging stored DB overrides over `config.ldapDefaults`.
     * Decrypts `bindPassword` on the fly using `sessionKey`.
     */
    getLdapConfig(defaults: LdapConfig, sessionKey?: string): LdapConfig;
    getPublicLdapConfig(defaults: LdapConfig, sessionKey?: string): PublicLdapConfig;
    /**
     * Persist updated LDAP configuration in SQLite, encrypting `bindPassword` via AES-256-GCM.
     * If `input.bindPassword` is omitted (`undefined`), preserves the existing stored password.
     * If `input.clearBindPassword` is `true` or `input.bindPassword === ''`, clears it.
     */
    saveLdapConfig(input: Partial<LdapConfig> & {
        clearBindPassword?: boolean;
    }, defaults: LdapConfig, sessionKey: string): PublicLdapConfig;
}
