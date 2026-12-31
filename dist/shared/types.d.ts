/**
 * Shared types for dsh-plugin-multiuser v0.2 (Host + Client).
 */
export type UserRole = 'admin' | 'user';
export type UserStatus = 'active' | 'disabled';
export type AuthSource = 'local' | 'ldap';
export type AuditResult = 'allow' | 'deny' | 'error';
export type SandboxRuntime = 'podman' | 'docker';
export type SandboxProviderName = 'bwrap' | 'landlock' | 'docker' | 'podman' | 'unsafe-local';
export type SandboxProviderPreference = 'auto' | SandboxProviderName;
export type SandboxNetworkMode = 'none' | 'restricted-proxy';
export type CookieSecureMode = 'auto' | 'true' | 'false';
export type SandboxExecutionMode = 'inherited' | 'enabled' | 'readonly' | 'disabled';
export type SandboxNetworkPolicy = 'inherited' | 'isolated' | 'restricted-proxy' | 'allow';
/** Per-group or per-user sandbox policy override. */
export interface UserSandboxPolicy {
    readonly executionMode?: SandboxExecutionMode;
    readonly networkPolicy?: SandboxNetworkPolicy;
    readonly memoryLimitMb?: number;
    readonly cpuLimitSec?: number;
    readonly maxProcs?: number;
    readonly timeoutMs?: number;
    readonly maxDiskMb?: number;
    readonly maxConcurrentExecs?: number;
}
/** Fully resolved runtime sandbox policy for a specific user. */
export interface EffectiveSandboxPolicy {
    readonly executionMode: 'enabled' | 'readonly' | 'disabled';
    readonly networkPolicy: 'isolated' | 'restricted-proxy' | 'allow';
    readonly proxyUrl?: string;
    readonly memoryLimitBytes: number;
    readonly cpuLimitSec: number;
    readonly maxProcs: number;
    readonly timeoutMs: number;
    readonly maxDiskBytes: number;
    readonly maxSingleFileBytes: number;
    readonly maxConcurrentExecs: number;
    readonly maxOutputBytes: number;
}
export interface UserStorageStats {
    readonly workspaceBytes: number;
    readonly uploadsBytes: number;
    readonly venvBytes: number;
    readonly tmpBytes: number;
    readonly totalBytes: number;
    readonly fileCount: number;
    readonly venvInitialized: boolean;
    readonly scannedAt: number;
}
export interface UserSandboxRuntimeStatus {
    readonly userId: string;
    readonly provider: SandboxProviderName | 'disabled' | 'unavailable';
    readonly state: 'idle' | 'running' | 'disabled' | 'stopped' | 'missing' | 'unavailable';
    readonly containerName?: string;
    readonly workspacePath: string;
    readonly activeExecutions: number;
    readonly totalExecutions: number;
    readonly totalFailures: number;
    readonly totalTimeouts: number;
    readonly lastActiveAt: number | null;
    readonly lastCommandPreview?: string;
    readonly policy: EffectiveSandboxPolicy;
    readonly storage: UserStorageStats;
}
/** Non-owner DSH principal attached to authenticated regular users. */
export interface MultiuserPrincipal {
    readonly kind: 'dsh-user';
    readonly userId: string;
    readonly username: string;
    readonly role: 'user';
}
/** Public user profile (never exposes passwordHash). */
export interface PublicUser {
    readonly id: string;
    readonly username: string;
    readonly displayName: string;
    readonly email: string;
    readonly authSource: AuthSource;
    readonly externalDn: string | null;
    readonly ldapGroups: readonly string[];
    readonly role: UserRole;
    readonly status: UserStatus;
    readonly groupId: string | null;
    readonly extraGroupIds: readonly string[];
    readonly workspacePath: string;
    readonly dailyTokenLimit: number;
    readonly maxSessions: number;
    readonly mustChangePassword: boolean;
    readonly expiresAt: number | null;
    readonly lastLoginAt: number | null;
    readonly sandboxPolicy: UserSandboxPolicy;
    readonly deniedPlugins: readonly string[];
    readonly note: string;
    readonly createdAt: number;
    readonly updatedAt: number;
}
export interface PublicAuthSession {
    readonly sessionId: string;
    readonly userId: string;
    readonly ipAddress: string | null;
    readonly userAgent: string | null;
    readonly authSource: AuthSource;
    readonly createdAt: number;
    readonly lastSeenAt: number;
    readonly expiresAt: number;
    readonly isCurrent?: boolean;
}
export interface UserDirectories {
    readonly userRoot: string;
    readonly workspaceDir: string;
    readonly uploadsDir: string;
    readonly venvDir: string;
    readonly tmpDir: string;
}
export interface ModelGrantSpec {
    readonly providerId: string;
    readonly modelId: string;
    readonly isDefault?: boolean;
}
export interface ModelGrant extends ModelGrantSpec {
    readonly id: number;
    readonly userId: string;
    readonly isDefault: boolean;
    readonly source?: 'user' | 'group';
    readonly sourceGroupId?: string;
}
export interface PluginGrantSpec {
    readonly pluginId: string;
    readonly allowedTools: '*' | readonly string[];
}
export interface PluginGrant {
    readonly id: number;
    readonly userId: string;
    readonly pluginId: string;
    readonly allowedTools: '*' | string[];
    readonly source?: 'user' | 'group';
    readonly sourceGroupId?: string;
}
/** Enterprise Role Group / Permission Policy Template. */
export interface RoleGroup {
    readonly id: string;
    readonly name: string;
    readonly description: string;
    readonly isSystem: boolean;
    readonly isDefault: boolean;
    readonly dailyTokenLimit: number;
    readonly maxSessions: number;
    readonly sandboxPolicy: UserSandboxPolicy;
    readonly modelGrants: readonly ModelGrantSpec[];
    readonly pluginGrants: readonly {
        pluginId: string;
        allowedTools: '*' | string[];
    }[];
    readonly createdAt: number;
    readonly updatedAt: number;
}
/** Computed union of group policies + per-user overrides for a given user. */
export interface EffectiveUserPermissions {
    readonly userId: string;
    readonly isAccountActive: boolean;
    readonly inactiveReason?: 'not_found' | 'disabled' | 'expired';
    readonly groups: readonly RoleGroup[];
    readonly dailyTokenLimit: number;
    readonly maxSessions: number;
    readonly modelGrants: readonly ModelGrant[];
    readonly pluginGrants: readonly PluginGrant[];
    readonly deniedPlugins: readonly string[];
    readonly sandboxPolicy: EffectiveSandboxPolicy;
}
export type LdapBindStrategy = 'search_bind' | 'direct_dn';
export interface LdapGroupMappingRule {
    /** Group CN or full DN substring/exact match (case-insensitive). */
    readonly ldapGroup: string;
    /** Mapped DSH Role ('user' by default, or 'admin'). */
    readonly targetRole?: UserRole;
    /** Mapped DSH Role Group ID (e.g. 'grp_developer'). */
    readonly targetGroupId?: string;
}
export interface LdapConfig {
    readonly enabled: boolean;
    /** e.g. ldap://ldap.corp.local:389 or ldaps://ldap.corp.local:636 */
    readonly url: string;
    readonly startTls: boolean;
    readonly tlsRejectUnauthorized: boolean;
    readonly caCertPem?: string;
    readonly timeoutMs: number;
    readonly bindStrategy: LdapBindStrategy;
    /** Service account DN for `search_bind` (leave empty for anonymous search). */
    readonly bindDn: string;
    /** Service account password (encrypted at rest in SQLite; never sent back to browser). */
    readonly bindPassword?: string;
    /** Search root DN, e.g. dc=example,dc=com */
    readonly baseDn: string;
    /** RFC 4515 filter with `{{username}}` placeholder, e.g. (&(objectClass=person)(|(uid={{username}})(sAMAccountName={{username}}))) */
    readonly userFilter: string;
    /** Direct bind DN template for `direct_dn`, e.g. uid={{username}},ou=People,dc=example,dc=com */
    readonly userDnTemplate: string;
    /** Optional group search base DN (defaults to baseDn when groupFilter is set). */
    readonly groupBaseDn: string;
    /** Optional group search filter with `{{dn}}` / `{{username}}` placeholders. */
    readonly groupFilter: string;
    /** Attribute mappings */
    readonly usernameAttr: string;
    readonly displayNameAttr: string;
    readonly emailAttr: string;
    readonly memberOfAttr: string;
    /** Optional whitelist of LDAP groups allowed to log in (empty = any matched LDAP user). */
    readonly allowedGroups: readonly string[];
    /** LDAP groups automatically promoted to DSH `admin` role. */
    readonly adminGroups: readonly string[];
    /** Default DSH Role Group ID assigned to LDAP users when no group rule matches. */
    readonly defaultGroupId: string;
    /** Specific LDAP group -> DSH Role / Role Group mapping rules. */
    readonly groupMappings: readonly LdapGroupMappingRule[];
    /** Auto-create local DSH account & sandbox workspace on first LDAP login (JIT). */
    readonly autoCreateUser: boolean;
    /** Sync user displayName/email/groups/mapped groupId on every subsequent LDAP login. */
    readonly syncAttributesOnLogin: boolean;
    /** Allow local accounts (especially emergency local admins) to log in alongside LDAP. */
    readonly allowLocalFallback: boolean;
}
/** Browser-safe LDAP configuration view (never exposes plaintext bindPassword). */
export type PublicLdapConfig = Omit<LdapConfig, 'bindPassword'> & {
    readonly hasBindPassword: boolean;
};
export interface LdapResolvedIdentity {
    readonly dn: string;
    readonly username: string;
    readonly displayName: string;
    readonly email: string;
    readonly groups: readonly string[];
    readonly mappedRole: UserRole;
    readonly mappedGroupIds: readonly string[];
}
export interface LdapTestResult {
    readonly ok: boolean;
    readonly latencyMs: number;
    readonly stage: 'connect' | 'starttls' | 'service_bind' | 'user_search' | 'group_search' | 'user_bind' | 'complete';
    readonly message: string;
    readonly resolvedIdentity?: LdapResolvedIdentity;
}
export interface DailyUsageRecord {
    readonly userId: string;
    readonly username?: string;
    readonly displayName?: string;
    readonly usageDate: string;
    readonly promptTokens: number;
    readonly completionTokens: number;
    readonly totalTokens: number;
}
export interface AuditLogRecord {
    readonly id: number;
    readonly timestamp: number;
    readonly userId: string | null;
    readonly username?: string;
    readonly action: string;
    readonly target: string | null;
    readonly result: AuditResult;
    readonly meta: Record<string, unknown> | null;
}
/** UI flags projected into the browser page via webserver/index-inject. */
export interface MultiuserUiFlags {
    readonly showPluginManager: boolean;
    readonly showPluginMarket: boolean;
    readonly showModelSettings: boolean;
    readonly showCredentialsSettings: boolean;
    readonly showAdminPanel: boolean;
    readonly showExecHostSelector: boolean;
    readonly sandboxEnabled: boolean;
    readonly ldapEnabled?: boolean;
}
/** Snapshot injected as `globalThis.__DSH_MULTIUSER__`. */
export interface MultiuserSnapshot {
    readonly userId: string;
    readonly username: string;
    readonly displayName?: string;
    readonly authSource?: AuthSource;
    readonly groupName?: string;
    readonly role: UserRole;
    readonly mustChangePassword: boolean;
    readonly dailyTokenLimit: number;
    readonly expiresAt?: number | null;
    readonly maxUploadBytes?: number;
    readonly uiFlags: MultiuserUiFlags;
}
/** 3-layer plugin authorization architecture. */
export type PluginLayer = 'system_core' | 'admin_only' | 'business';
/** Business capability groups for regular-user plugin authorization. */
export type BusinessPluginGroup = 'basic_chat' | 'sandbox_exec' | 'network_web' | 'third_party_mcp' | 'unclassified';
/** Honest 4-tier plugin risk rating (unknown plugins MUST be `unverified`, never `safe`). */
export type PluginRiskLevel = 'safe' | 'network' | 'unverified' | 'forbidden';
export interface InstalledPluginInfo {
    readonly id: string;
    readonly name: string;
    readonly moduleName?: string;
    readonly description: string;
    readonly enabled?: boolean;
    readonly layer: PluginLayer;
    readonly group?: BusinessPluginGroup;
    readonly riskLevel: PluginRiskLevel;
    readonly riskReason?: string;
    readonly capabilities: readonly string[];
    readonly tools: readonly string[];
    /** Whether admins are permitted to grant this plugin to regular users. */
    readonly grantable: boolean;
    /** Whether this plugin is part of the recommended base set for regular users. */
    readonly recommended?: boolean;
}
export interface CatalogModelInfo {
    readonly providerId: string;
    readonly modelId: string;
    readonly displayName?: string;
}
export interface WorkspaceFileEntry {
    readonly name: string;
    readonly relativePath: string;
    readonly isDirectory: boolean;
    readonly size: number;
    readonly mtimeMs: number;
}
export interface MultiuserPluginConfig {
    /** Unified plugin data root directory (default: env DSH_MULTIUSER_DATA_DIR or $DSH_HOME/multiuser). */
    dataDir?: string;
    /** Optional explicit session signing/HMAC key override (default: env DSH_SESSION_KEY or <dataDir>/secrets/session.key). */
    sessionKey?: string;
    /** Path to SQLite database file (default: env DSH_AUTH_DB_PATH or <dataDir>/db/auth.db). */
    dbPath?: string;
    /** Root directory containing per-user workspace mounts. */
    workspacesDir?: string;
    /** Initial admin username if users table is empty. */
    initAdminUser?: string;
    /** Initial admin password if users table is empty. */
    initAdminPass?: string;
    /** Cookie name for session token. */
    cookieName?: string;
    /** Cookie Secure flag policy. */
    cookieSecure?: CookieSecureMode;
    /** Session lifetime in hours. */
    sessionTtlHours?: number;
    /** Default max concurrent sessions per regular user (0 = unlimited, default 5). */
    defaultMaxSessionsPerUser?: number;
    /** Fail-closed startup self-check; abort boot if critical hooks cannot register. */
    failClosed?: boolean;
    /** Sliding window length for login rate limiting (ms). */
    rateLimitWindowMs?: number;
    /** Max failed login attempts per window before lock. */
    rateLimitMaxAttempts?: number;
    /** Account/IP lock duration after exceeding max attempts (ms). */
    rateLimitLockMs?: number;
    /** Enable per-user sandbox execution. When false, disables bash/fs for regular users. */
    sandboxEnabled?: boolean;
    /** Sandbox provider preference: 'auto' (bwrap -> landlock -> fail-closed), or explicit provider. */
    sandboxProvider?: SandboxProviderPreference;
    /** Dev-only opt-in to allow bare host execution when no sandbox is available (ALLOW_UNSAFE_LOCAL_EXEC). */
    allowUnsafeLocalExec?: boolean;
    /** Allow network access inside sandbox by default (false = isolated via --unshare-net). */
    sandboxAllowNetwork?: boolean;
    /** Hard memory limit in bytes for prlimit wrapper (default 1 GiB). */
    sandboxMemoryLimitBytes?: number;
    /** Max process count limit for prlimit wrapper (default 64). */
    sandboxMaxProcs?: number;
    /** Hard CPU time limit in seconds for prlimit wrapper (default 30s). */
    sandboxCpuLimitSec?: number;
    /** Hard wall-clock command timeout in ms (default 30_000ms). */
    sandboxTimeoutMs?: number;
    /** Max stdout/stderr bytes captured per stream before truncation (default 512 KiB). */
    sandboxMaxOutputBytes?: number;
    /** Default per-user workspace + venv + tmp disk quota in bytes (default 2 GiB). */
    sandboxMaxDiskBytes?: number;
    /** Kernel RLIMIT_FSIZE max single file size written by sandboxed commands (default 256 MiB). */
    sandboxMaxSingleFileBytes?: number;
    /** Max concurrent sandbox executions per user (default 4). */
    sandboxMaxConcurrentPerUser?: number;
    /** Max concurrent sandbox executions across the whole host (default 32). */
    sandboxMaxConcurrentGlobal?: number;
    /** Optional explicit path to a landlock-run launcher binary. */
    landlockLauncherPath?: string;
    /** Legacy container runtime binary (used only when sandboxProvider is 'docker' or 'podman'). */
    sandboxRuntime?: SandboxRuntime;
    /** Container image for per-user sandboxes. */
    sandboxImage?: string;
    /** Idle timeout before auto-stopping a user container (minutes). */
    sandboxIdleTimeoutMin?: number;
    /** Network mode: 'none' (default isolated) or 'restricted-proxy'. */
    sandboxNetworkMode?: SandboxNetworkMode;
    /** Proxy URL required when sandboxNetworkMode === 'restricted-proxy'. */
    sandboxProxyUrl?: string;
    /** Path to dsh daemon entry inside the sandbox image. */
    sandboxDaemonPath?: string;
    /** Max file upload size in bytes for /files/upload and /api/session/uploadFileBinary. */
    maxUploadBytes?: number;
    /** Optional custom system prompt guidelines injected in Task Mode (`standard`). */
    taskModePrompt?: string;
    /** Hard-coded optional list of high-risk plugins explicitly marked unsafe for regular users. */
    dangerousPlugins?: string[];
    /** Custom password-free login paths allowed without session cookie. */
    publicPaths?: string[];
    /** Optional initial LDAP configuration defaults (can be updated dynamically via Admin UI). */
    ldap?: Partial<LdapConfig>;
}
export interface ResolvedMultiuserConfig {
    readonly dataDir: string;
    readonly secretsDir: string;
    readonly sessionKeyPath: string;
    readonly sessionKey?: string;
    readonly usersDir: string;
    readonly explicitWorkspacesDir: boolean;
    readonly dbPath: string;
    readonly workspacesDir: string;
    readonly initAdminUser?: string;
    readonly initAdminPass?: string;
    readonly cookieName: string;
    readonly cookieSecure: CookieSecureMode;
    readonly sessionTtlHours: number;
    readonly defaultMaxSessionsPerUser: number;
    readonly failClosed: boolean;
    readonly rateLimitWindowMs: number;
    readonly rateLimitMaxAttempts: number;
    readonly rateLimitLockMs: number;
    readonly sandboxEnabled: boolean;
    readonly sandboxProvider: SandboxProviderPreference;
    readonly allowUnsafeLocalExec: boolean;
    readonly sandboxAllowNetwork: boolean;
    readonly sandboxMemoryLimitBytes: number;
    readonly sandboxMaxProcs: number;
    readonly sandboxCpuLimitSec: number;
    readonly sandboxTimeoutMs: number;
    readonly sandboxMaxOutputBytes: number;
    readonly sandboxMaxDiskBytes: number;
    readonly sandboxMaxSingleFileBytes: number;
    readonly sandboxMaxConcurrentPerUser: number;
    readonly sandboxMaxConcurrentGlobal: number;
    readonly landlockLauncherPath?: string;
    readonly sandboxRuntime: SandboxRuntime;
    readonly sandboxImage: string;
    readonly sandboxIdleTimeoutMin: number;
    readonly sandboxNetworkMode: SandboxNetworkMode;
    readonly sandboxProxyUrl?: string;
    readonly sandboxDaemonPath: string;
    readonly maxUploadBytes: number;
    readonly taskModePrompt: string;
    readonly dangerousPlugins: readonly string[];
    readonly publicPaths: readonly string[];
    readonly ldapDefaults: LdapConfig;
}
export declare function buildUiFlags(role: UserRole, sandboxEnabled: boolean, ldapEnabled?: boolean): MultiuserUiFlags;
