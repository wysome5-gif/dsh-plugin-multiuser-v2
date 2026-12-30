import type { MultiuserPluginConfig } from '../shared/types.js';
import type { DshContext } from './types/dsh-ambient.js';
/** Stable DSH plugin name. */
export declare const name = "dsh-plugin-multiuser";
/**
 * Services required before mounting.
 * Cordis enforces explicit injection for associated sub-services (`connection.authentication`
 * is normalized to `'connection:authentication'` via `normalizeServiceName`), so both
 * `'connection'` and `'connection:authentication'` must be declared — matching
 * `@deepseek-ai/dsh-host-authentication-token` on both `0.3.x` and `0.4.0-rc.1`.
 */
export declare const inject: string[];
/** Re-export core building blocks for programmatic testing and integration. */
export { resolveConfig, resolveLdapDefaults, DEFAULT_MAX_UPLOAD_BYTES } from './config.js';
export { MultiuserRepository, BUILTIN_ROLE_GROUPS, computeEffectiveSandboxPolicy, isUserCurrentlyActive, formatUtcDate, } from './db/repository.js';
export { hashPassword, verifyPassword, validatePasswordStrength, hashSessionToken, } from './auth/password.js';
export { encryptSecret, decryptSecret, isEncryptedSecret } from './auth/secret-box.js';
export { berBoolean, berEnumerated, berInteger, berNull, berOctetString, berSequence, berSet, compileLdapFilter, encodeBerLength, encodeBerTag, escapeLdapDnValue, escapeLdapFilterValue, readBerInteger, readBerString, tryReadBerElement, type BerElement, } from './auth/ldap-ber.js';
export { LdapClient, LdapProtocolError, LDAP_RESULT_SUCCESS, LDAP_RESULT_INVALID_CREDENTIALS, STARTTLS_OID, getEntryAttributeValues, getEntryFirstAttribute, type LdapClientOptions, type LdapEntry, } from './auth/ldap-client.js';
export { LdapAuthService, LdapAuthError, evaluateLdapGroupMapping, extractGroupCn, matchesLdapGroupPattern, normalizeLdapUsername, } from './auth/ldap-service.js';
export { FirstRunSetupManager } from './auth/setup.js';
export { USER_ID_REGEX, validateUserId, ensureSessionKey, ensureUserDirectories, resolveSafeUserPath, } from './storage/paths.js';
export { LoginRateLimiter } from './auth/rate-limit.js';
export { ActiveSessionRegistry } from './auth/session-registry.js';
export { createMultiuserAuthProvider, parseCookie, buildSessionCookie } from './auth/provider.js';
export { createHttpMiddleware, sanitizeUploadFilename, SESSION_FILE_UPLOAD_PATH, formatUploadLimitMb, type DshFileUploadsLike, type DshAttachmentsLike, } from './auth/routes.js';
export { createMultiuserRemoteAccessPolicy, validateWorkspaceFileRpcArgs, validateAgentPresetForUser, validateUploadSizeRpcArgs, estimateBase64DecodedBytes, ALLOWED_USER_AGENT_PRESETS, } from './guard/rbac-policy.js';
export { evaluateRpcAccess, redactSecrets, filterModelCatalogForUser, filterSessionsForUser, shouldInterceptRpcEndpoint, } from './guard/rpc-guard.js';
export { applyAgentGuard, evaluateToolPermission, clampSandboxModeForUser, DEFAULT_BASE_PLUGIN_GRANTS, ensureDefaultPluginGrants, } from './guard/agent-guard.js';
export { QuotaGuard } from './guard/quota-guard.js';
export { UserSandboxManager, buildHardenedContainerArgs, containerNameForUser } from './sandbox/manager.js';
export { ContainerExecHostProvider } from './sandbox/exec-host.js';
export { BwrapSandboxProvider, buildBwrapArgs, resolveBwrapCwd, BWRAP_WORKSPACE_MOUNT, BWRAP_VENV_MOUNT, } from './sandbox/bwrap-provider.js';
export { LandlockSandboxProvider, buildLandlockArgs, buildLandlockEnv, resolveLandlockLauncher, } from './sandbox/landlock-provider.js';
export { DockerSandboxProvider } from './sandbox/docker-provider.js';
export { UnsafeLocalSandboxProvider } from './sandbox/unsafe-local-provider.js';
export { SandboxProviderResolver, resolveSandboxProvider } from './sandbox/resolver.js';
export { SandboxOrchestrator, SandboxConcurrencyError, } from './sandbox/orchestrator.js';
export { SandboxDiskQuotaError, scanUserStorageStats, assertWithinDiskQuota, resolveSafeWorkspaceTarget, readSafeWorkspaceFile, writeSafeWorkspaceFile, listSafeWorkspaceFiles, deleteSafeWorkspaceFile, } from './sandbox/storage-quota.js';
export { UserAttachmentMirror, type MirrorAttachmentFileOptions, } from './sandbox/attachment-mirror.js';
export { SandboxUnavailableError, buildFailClosedMessage, buildProxyEnv, filterExtraEnv, resolveUserSandboxDirs, SENSITIVE_ENV_KEY_RE, type SandboxProvider, type SandboxExecuteOptions, type SandboxExecuteResult, } from './sandbox/provider.js';
export { detectPrlimit, buildPrlimitArgs, wrapWithPrlimit, spawnWithLimits, DEFAULT_RESOURCE_LIMITS, } from './sandbox/process-runner.js';
export { ensureUserPythonVenv, commandNeedsPythonVenv, normalizeVenvShebangs, } from './sandbox/venv.js';
export { createSandboxToolGuards, executeToolInSandbox, translatePathToContainer, translatePathForSandbox, SANDBOX_ROUTED_TOOLS, } from './sandbox/tool-interceptor.js';
export { classifyPluginRisk, isHardBlockedPlugin, normalizePluginId, resolvePresetPluginIds, HARD_BLOCKED_PLUGINS, PLUGIN_GRANT_PRESETS, } from './guard/plugin-risk.js';
export { BUILTIN_PLUGIN_CATALOG, DEFAULT_BUILTIN_BASIC_CHAT_PLUGIN_IDS, DEFAULT_BUILTIN_SANDBOX_PLUGIN_IDS, DEFAULT_BUILTIN_BASIC_AND_SANDBOX_PLUGIN_IDS, DEFAULT_BUILTIN_NETWORK_WEB_PLUGIN_IDS, lookupBuiltinPluginMeta, } from './guard/builtin-plugin-catalog.js';
export { resolveLocalizedText, humanizePluginId, stripIncludePrefix, } from '../shared/localize.js';
export { UserWorkspaceService, defaultCloudWorkspaceTitle } from './guard/workspace-service.js';
export declare const TASK_MODE_DISPLAY_NAME = "\u4EFB\u52A1\u6A21\u5F0F";
export declare const TASK_MODE_DISPLAY_DESCRIPTION = "\u5904\u7406\u4EE3\u7801\u3001\u6587\u4EF6\u548C\u8D44\u6599\uFF0C\u9002\u5408\u5927\u591A\u6570\u4EFB\u52A1\u3002Agent \u4F1A\u6309\u9700\u4F7F\u7528\u9694\u79BB\u6C99\u7BB1\u5185\u7684\u68C0\u7D22\u3001\u7F16\u8F91\u548C\u7EC8\u7AEF\u7B49\u5DE5\u5177\u3002";
export declare const CHAT_MODE_DISPLAY_NAME = "\u804A\u5929\u6A21\u5F0F";
export declare const CHAT_MODE_DISPLAY_DESCRIPTION = "\u63A5\u8FD1 DeepSeek \u7F51\u9875\u7AEF\u7684\u8F7B\u91CF\u5BF9\u8BDD\u4F53\u9A8C\uFF1A\u4E0D\u8BFB\u5199\u5DE5\u4F5C\u533A\u6587\u4EF6\uFF0C\u4E5F\u4E0D\u6267\u884C\u547D\u4EE4\u3002";
export interface AgentPresetRosterEntryLike {
    readonly id: string;
    readonly isDefault?: boolean;
    readonly name?: string;
    readonly description?: string;
    readonly order?: number;
    readonly broken?: string;
}
export interface AgentPresetRosterLike {
    readonly presets: readonly AgentPresetRosterEntryLike[];
}
export interface AgentPresetLabelLike {
    readonly id: string;
    readonly name?: string;
    readonly description?: string;
}
/**
 * Rename `standard` -> `任务模式` across all roles, and for regular users
 * restrict the visible preset roster strictly to `['chat', 'standard']`
 * (left = 聊天模式, right = 任务模式).
 */
export declare function projectAgentPresetRoster<T extends AgentPresetRosterLike>(roster: T, isRegularUser: boolean): T;
/** Rename `standard` preset label to `任务模式` for Session Header display. */
export declare function projectAgentPresetLabel<T extends AgentPresetLabelLike | null>(label: T): T;
export declare function extractUsageTokens(payload: unknown): {
    promptTokens: number;
    completionTokens: number;
} | null;
/**
 * Main DSH Host Plugin entry point (`v0.2`).
 */
export declare function apply(ctx: DshContext, rawConfig?: MultiuserPluginConfig): Promise<void>;
declare const _default: {
    name: string;
    inject: string[];
    apply: typeof apply;
};
export default _default;
