import path from 'node:path';
import { resolveLocalizedText } from '../shared/localize.js';
import { buildUiFlags } from '../shared/types.js';
import { LdapAuthService } from './auth/ldap-service.js';
import { hashPassword } from './auth/password.js';
import { authenticateRequestUser, createMultiuserAuthProvider } from './auth/provider.js';
import { LoginRateLimiter } from './auth/rate-limit.js';
import { createHttpMiddleware } from './auth/routes.js';
import { ActiveSessionRegistry } from './auth/session-registry.js';
import { FirstRunSetupManager } from './auth/setup.js';
import { resolveConfig } from './config.js';
import { MultiuserRepository, isUserCurrentlyActive } from './db/repository.js';
import { applyAgentGuard } from './guard/agent-guard.js';
import { classifyPluginRisk, normalizePluginId } from './guard/plugin-risk.js';
import { QuotaGuard } from './guard/quota-guard.js';
import { ALLOWED_USER_AGENT_PRESETS, createMultiuserRemoteAccessPolicy, } from './guard/rbac-policy.js';
import { normalizeEndpoint } from './guard/rpc-guard.js';
import { UserWorkspaceService, } from './guard/workspace-service.js';
import { UserAttachmentMirror } from './sandbox/attachment-mirror.js';
import { DockerSandboxProvider } from './sandbox/docker-provider.js';
import { ContainerExecHostProvider } from './sandbox/exec-host.js';
import { UserSandboxManager } from './sandbox/manager.js';
import { SandboxOrchestrator } from './sandbox/orchestrator.js';
import { SandboxProviderResolver } from './sandbox/resolver.js';
import { createSandboxToolGuards } from './sandbox/tool-interceptor.js';
import { ensureSessionKey, ensureUserDirectories } from './storage/paths.js';
/** Stable DSH plugin name. */
export const name = 'dsh-plugin-multiuser';
/**
 * Services required before mounting.
 * Cordis enforces explicit injection for associated sub-services (`connection.authentication`
 * is normalized to `'connection:authentication'` via `normalizeServiceName`), so both
 * `'connection'` and `'connection:authentication'` must be declared — matching
 * `@deepseek-ai/dsh-host-authentication-token` on both `0.3.x` and `0.4.0-rc.1`.
 */
export const inject = ['connection', 'connection:authentication'];
/** Re-export core building blocks for programmatic testing and integration. */
export { resolveConfig, resolveLdapDefaults, DEFAULT_MAX_UPLOAD_BYTES } from './config.js';
export { MultiuserRepository, BUILTIN_ROLE_GROUPS, computeEffectiveSandboxPolicy, isUserCurrentlyActive, formatUtcDate, } from './db/repository.js';
export { hashPassword, verifyPassword, validatePasswordStrength, hashSessionToken, } from './auth/password.js';
export { encryptSecret, decryptSecret, isEncryptedSecret } from './auth/secret-box.js';
export { berBoolean, berEnumerated, berInteger, berNull, berOctetString, berSequence, berSet, compileLdapFilter, encodeBerLength, encodeBerTag, escapeLdapDnValue, escapeLdapFilterValue, readBerInteger, readBerString, tryReadBerElement, } from './auth/ldap-ber.js';
export { LdapClient, LdapProtocolError, LDAP_RESULT_SUCCESS, LDAP_RESULT_INVALID_CREDENTIALS, STARTTLS_OID, getEntryAttributeValues, getEntryFirstAttribute, } from './auth/ldap-client.js';
export { LdapAuthService, LdapAuthError, evaluateLdapGroupMapping, extractGroupCn, matchesLdapGroupPattern, normalizeLdapUsername, } from './auth/ldap-service.js';
export { FirstRunSetupManager } from './auth/setup.js';
export { USER_ID_REGEX, validateUserId, ensureSessionKey, ensureUserDirectories, resolveSafeUserPath, } from './storage/paths.js';
export { LoginRateLimiter } from './auth/rate-limit.js';
export { ActiveSessionRegistry } from './auth/session-registry.js';
export { createMultiuserAuthProvider, parseCookie, buildSessionCookie } from './auth/provider.js';
export { createHttpMiddleware, sanitizeUploadFilename, SESSION_FILE_UPLOAD_PATH, formatUploadLimitMb, } from './auth/routes.js';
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
export { UserAttachmentMirror, } from './sandbox/attachment-mirror.js';
export { SandboxUnavailableError, buildFailClosedMessage, buildProxyEnv, filterExtraEnv, resolveUserSandboxDirs, SENSITIVE_ENV_KEY_RE, } from './sandbox/provider.js';
export { detectPrlimit, buildPrlimitArgs, wrapWithPrlimit, spawnWithLimits, DEFAULT_RESOURCE_LIMITS, } from './sandbox/process-runner.js';
export { ensureUserPythonVenv, commandNeedsPythonVenv, normalizeVenvShebangs, } from './sandbox/venv.js';
export { createSandboxToolGuards, executeToolInSandbox, translatePathToContainer, translatePathForSandbox, SANDBOX_ROUTED_TOOLS, } from './sandbox/tool-interceptor.js';
export { classifyPluginRisk, isHardBlockedPlugin, normalizePluginId, resolvePresetPluginIds, HARD_BLOCKED_PLUGINS, PLUGIN_GRANT_PRESETS, } from './guard/plugin-risk.js';
export { BUILTIN_PLUGIN_CATALOG, DEFAULT_BUILTIN_BASIC_CHAT_PLUGIN_IDS, DEFAULT_BUILTIN_SANDBOX_PLUGIN_IDS, DEFAULT_BUILTIN_BASIC_AND_SANDBOX_PLUGIN_IDS, DEFAULT_BUILTIN_NETWORK_WEB_PLUGIN_IDS, lookupBuiltinPluginMeta, } from './guard/builtin-plugin-catalog.js';
export { resolveLocalizedText, humanizePluginId, stripIncludePrefix, } from '../shared/localize.js';
export { UserWorkspaceService, defaultCloudWorkspaceTitle } from './guard/workspace-service.js';
async function ensureBootstrapAdmin(repo, config, logger) {
    if (repo.countAdmins() > 0)
        return;
    const initUser = config.initAdminUser?.trim();
    const initPass = config.initAdminPass;
    if (!initUser || !initPass) {
        return;
    }
    const adminId = 'u_admin';
    const workspacePath = config.explicitWorkspacesDir
        ? path.join(config.workspacesDir, adminId)
        : ensureUserDirectories(config.usersDir, adminId).workspaceDir;
    const passwordHash = await hashPassword(initPass);
    repo.createUser({
        id: adminId,
        username: initUser,
        displayName: initUser,
        passwordHash,
        role: 'admin',
        workspacePath,
        dailyTokenLimit: 0,
        mustChangePassword: true,
    });
    repo.writeAuditLog({
        userId: adminId,
        action: 'auth.bootstrap_admin',
        target: initUser,
        result: 'allow',
    });
    logger.info(`[multiuser] Bootstrapped initial admin account "${initUser}" (must_change_password=1).`);
}
export const TASK_MODE_DISPLAY_NAME = '任务模式';
export const TASK_MODE_DISPLAY_DESCRIPTION = '处理代码、文件和资料，适合大多数任务。Agent 会按需使用隔离沙箱内的检索、编辑和终端等工具。';
export const CHAT_MODE_DISPLAY_NAME = '聊天模式';
export const CHAT_MODE_DISPLAY_DESCRIPTION = '接近 DeepSeek 网页端的轻量对话体验：不读写工作区文件，也不执行命令。';
/**
 * Rename `standard` -> `任务模式` across all roles, and for regular users
 * restrict the visible preset roster strictly to `['chat', 'standard']`
 * (left = 聊天模式, right = 任务模式).
 */
export function projectAgentPresetRoster(roster, isRegularUser) {
    const renamed = roster.presets.map((entry) => {
        if (entry.id === 'standard') {
            return {
                ...entry,
                name: TASK_MODE_DISPLAY_NAME,
                description: entry.description ?? TASK_MODE_DISPLAY_DESCRIPTION,
            };
        }
        if (isRegularUser && entry.id === 'chat') {
            return {
                ...entry,
                name: entry.name ?? CHAT_MODE_DISPLAY_NAME,
                description: entry.description ?? CHAT_MODE_DISPLAY_DESCRIPTION,
            };
        }
        return entry;
    });
    if (!isRegularUser) {
        return { ...roster, presets: renamed };
    }
    const filtered = renamed
        .filter((entry) => ALLOWED_USER_AGENT_PRESETS.has(entry.id))
        .sort((a, b) => (a.id === 'chat' ? -1 : 1) - (b.id === 'chat' ? -1 : 1));
    const hasDefault = filtered.some((entry) => entry.isDefault);
    const normalized = hasDefault
        ? filtered
        : filtered.map((entry) => ({
            ...entry,
            isDefault: entry.id === 'standard' || (filtered.length === 1 && entry.id === 'chat'),
        }));
    return { ...roster, presets: normalized };
}
/** Rename `standard` preset label to `任务模式` for Session Header display. */
export function projectAgentPresetLabel(label) {
    if (!label || label.id !== 'standard')
        return label;
    return {
        ...label,
        name: TASK_MODE_DISPLAY_NAME,
        description: label.description ?? TASK_MODE_DISPLAY_DESCRIPTION,
    };
}
function buildSnapshotForPeer(peer, repo, config, ldapEnabled) {
    if (peer.principal.kind === 'dsh-user' && typeof peer.principal.userId === 'string') {
        const user = repo.getUserById(peer.principal.userId);
        if (user) {
            const effective = repo.resolveEffectivePermissions(user.id, config);
            return {
                userId: user.id,
                username: user.username,
                displayName: user.displayName,
                authSource: user.authSource,
                groupName: effective.groups[0]?.name,
                role: user.role,
                mustChangePassword: user.mustChangePassword,
                dailyTokenLimit: effective.dailyTokenLimit,
                expiresAt: user.expiresAt,
                maxUploadBytes: config.maxUploadBytes,
                uiFlags: buildUiFlags(user.role, config.sandboxEnabled && effective.sandboxPolicy.executionMode !== 'disabled', ldapEnabled),
            };
        }
    }
    return {
        userId: 'admin',
        username: 'admin',
        displayName: '管理员',
        authSource: 'local',
        role: 'admin',
        mustChangePassword: false,
        dailyTokenLimit: 0,
        maxUploadBytes: config.maxUploadBytes,
        uiFlags: buildUiFlags('admin', config.sandboxEnabled, ldapEnabled),
    };
}
export function extractUsageTokens(payload) {
    if (!payload || typeof payload !== 'object')
        return null;
    const rec = payload;
    let usageObj = (rec.usage && typeof rec.usage === 'object' ? rec.usage : null) ??
        (rec.tokenUsage && typeof rec.tokenUsage === 'object'
            ? rec.tokenUsage
            : null);
    if (!usageObj && Array.isArray(rec.stream)) {
        for (let i = rec.stream.length - 1; i >= 0; i--) {
            const chunk = rec.stream[i];
            if (chunk &&
                typeof chunk === 'object' &&
                chunk.type === 'usage' &&
                chunk.usage &&
                typeof chunk.usage === 'object') {
                usageObj = chunk.usage;
                break;
            }
        }
    }
    if (!usageObj)
        return null;
    const hasModernInput = usageObj.inputTokens !== undefined ||
        usageObj.cacheReadTokens !== undefined ||
        usageObj.cacheWriteTokens !== undefined;
    const rawPrompt = hasModernInput
        ? Number(usageObj.inputTokens ?? 0) +
            Number(usageObj.cacheReadTokens ?? 0) +
            Number(usageObj.cacheWriteTokens ?? 0)
        : Number(usageObj.promptTokens ?? usageObj.prompt_tokens ?? usageObj.input_tokens ?? 0);
    const rawCompletion = Number(usageObj.outputTokens ?? usageObj.completionTokens ?? usageObj.output_tokens ?? usageObj.completion_tokens ?? 0);
    if (!Number.isFinite(rawPrompt) && !Number.isFinite(rawCompletion))
        return null;
    const p = Math.max(0, Math.floor(Number.isFinite(rawPrompt) ? rawPrompt : 0));
    const c = Math.max(0, Math.floor(Number.isFinite(rawCompletion) ? rawCompletion : 0));
    if (p === 0 && c === 0)
        return null;
    return { promptTokens: p, completionTokens: c };
}
/**
 * Main DSH Host Plugin entry point (`v0.2`).
 */
export async function apply(ctx, rawConfig = {}) {
    const config = resolveConfig(rawConfig);
    const sessionKeyInfo = ensureSessionKey(config.dataDir, config.sessionKey);
    ctx.logger.info(`[multiuser] Session key loaded (source=${sessionKeyInfo.source}, path=${sessionKeyInfo.path}).`);
    const repo = new MultiuserRepository(config.dbPath);
    const rateLimiter = new LoginRateLimiter({
        windowMs: config.rateLimitWindowMs,
        maxAttempts: config.rateLimitMaxAttempts,
        lockMs: config.rateLimitLockMs,
    });
    const registry = new ActiveSessionRegistry();
    const quotaGuard = new QuotaGuard(repo);
    const workspaceService = new UserWorkspaceService(repo);
    const attachmentMirror = new UserAttachmentMirror();
    const ldapService = new LdapAuthService({
        config,
        repo,
        sessionKey: sessionKeyInfo.key,
        workspaceService,
    });
    const invalidateUserAccess = (userId) => {
        const ra = ctx.get('remoteAccess');
        if (!ra)
            return;
        if (userId) {
            const user = repo.getUserById(userId);
            if (user && user.role === 'user') {
                ra.invalidate({ kind: 'dsh-user', userId: user.id, username: user.username, role: 'user' });
                return;
            }
        }
        ra.invalidate();
    };
    const useLegacyContainer = config.sandboxEnabled &&
        (config.sandboxProvider === 'docker' || config.sandboxProvider === 'podman');
    const sandboxManager = useLegacyContainer
        ? new UserSandboxManager({
            config,
            onAudit: (entry) => repo.writeAuditLog(entry),
        })
        : undefined;
    const execHostProvider = sandboxManager
        ? new ContainerExecHostProvider(config, sandboxManager)
        : undefined;
    const dockerProvider = sandboxManager
        ? new DockerSandboxProvider(config, sandboxManager)
        : undefined;
    const sandboxResolver = config.sandboxEnabled
        ? SandboxProviderResolver.fromConfig(config, {
            dockerProvider,
            logger: ctx.logger,
        })
        : undefined;
    const orchestrator = new SandboxOrchestrator({
        config,
        repo,
        resolver: sandboxResolver,
        legacyContainerManager: sandboxManager,
    });
    sandboxManager?.startIdleReaper();
    if (sandboxResolver) {
        const probed = await sandboxResolver.tryResolve();
        if (probed.provider) {
            ctx.logger.info(`[multiuser] Sandbox provider resolved: ${probed.provider.name}`);
        }
        else {
            ctx.logger.warn(`[multiuser] ${probed.error?.message ?? 'No sandbox provider available (Fail-Closed).'}`);
        }
    }
    await ensureBootstrapAdmin(repo, config, ctx.logger);
    const setupManager = new FirstRunSetupManager(repo);
    if (setupManager.needsSetup()) {
        setupManager.printStartupBanner(ctx.logger);
    }
    // Periodic housekeeping: prune expired DB sessions, evict newly-expired accounts, clean rate limiter
    const cleanupTimer = setInterval(() => {
        repo.pruneExpiredSessions();
        rateLimiter.prune();
        const now = Date.now();
        for (const u of repo.listUsers()) {
            if (u.expiresAt !== null && u.expiresAt > 0 && u.expiresAt <= now) {
                const removed = repo.deleteSessionsForUser(u.id);
                if (removed > 0) {
                    void registry.revokeUser(u.id);
                    orchestrator.killUserProcesses(u.id);
                    invalidateUserAccess(u.id);
                }
            }
        }
    }, 5 * 60_000);
    cleanupTimer.unref?.();
    ctx.effect(() => async () => {
        clearInterval(cleanupTimer);
        orchestrator.killAllProcesses();
        sandboxManager?.stopIdleReaper();
        await registry.revokeAll();
        repo.close();
    }, 'dsh-plugin-multiuser: shutdown');
    const hookChecks = {
        authProvider: false,
        webRequestGate: false,
        rpcGuard: false,
        agentGuard: false,
    };
    // ---- 1. Register Authentication Provider (`connection:authentication` / `connection.authentication`) ----
    const connection = ctx.connection ?? ctx.get('connection');
    const authService = connection?.authentication ??
        ctx.get('connection:authentication') ??
        ctx.get('connection.authentication');
    if (!connection || !authService) {
        if (config.failClosed) {
            throw new Error('[multiuser] FAIL-CLOSED: connection / connection:authentication service missing');
        }
        ctx.logger.error('[multiuser] connection service unavailable; authentication disabled!');
        return;
    }
    const provider = createMultiuserAuthProvider({
        repo,
        connection,
        registry,
        cookieName: config.cookieName,
        sessionKey: sessionKeyInfo.key,
    });
    const disposeAuth = authService.register(provider);
    ctx.effect(() => () => { void disposeAuth(); }, 'dsh-plugin-multiuser: auth provider');
    hookChecks.authProvider = true;
    // ---- 2. Native DSH RBAC Policy (`remoteAccess.registerPolicy`) ----
    ctx.inject(['remoteAccess'], (raCtx) => {
        const remoteAccess = raCtx.remoteAccess;
        if (!remoteAccess)
            return;
        const disposePolicy = remoteAccess.registerPolicy('dsh-user', createMultiuserRemoteAccessPolicy(repo, quotaGuard, workspaceService, config.maxUploadBytes));
        raCtx.effect(() => disposePolicy, 'dsh-plugin-multiuser: remoteAccess policy');
        const originalDecide = remoteAccess.decide.bind(remoteAccess);
        remoteAccess.decide = (request) => {
            if (request.action === 'session/create' &&
                request.principal.kind === 'dsh-user' &&
                typeof request.principal.userId === 'string') {
                const userId = request.principal.userId;
                const user = repo.getUserById(userId);
                const ownedWsId = workspaceService.getWorkspaceId(userId);
                if (user && isUserCurrentlyActive(user).active) {
                    const wsRes = request.resources.find((r) => r.kind === 'workspace');
                    const wsAllowed = wsRes === undefined || (wsRes.id !== undefined && wsRes.id === ownedWsId);
                    if (wsAllowed) {
                        const sessionsSvc = ctx.get('sessions');
                        const wsReg = ctx.get('workspaceRegistry');
                        const ownedWsSessions = new Set(ownedWsId && wsReg?.get ? wsReg.get(ownedWsId)?.sessionIds ?? [] : []);
                        let claimedAny = false;
                        for (const res of request.resources) {
                            if (res.kind !== 'session' || !res.id)
                                continue;
                            const sid = res.id;
                            const existingOwner = repo.getSessionOwner(sid);
                            if (existingOwner !== undefined)
                                continue;
                            const live = sessionsSvc?.get?.(sid);
                            if (live?.header?.cwd) {
                                const cwdOwner = workspaceService.findUserIdByCwd(live.header.cwd);
                                if (cwdOwner !== userId)
                                    continue;
                            }
                            if (wsRes?.id && ownedWsSessions.size > 0 && !ownedWsSessions.has(sid) && live !== undefined) {
                                const liveOwner = workspaceService.findUserIdByCwd(live.header?.cwd);
                                if (liveOwner !== userId)
                                    continue;
                            }
                            try {
                                repo.assignSessionOwner(sid, userId);
                                claimedAny = true;
                            }
                            catch {
                                // Race condition: owned by someone else, let originalDecide reject
                            }
                        }
                        if (claimedAny) {
                            remoteAccess.invalidate(request.principal);
                        }
                    }
                }
            }
            return originalDecide(request);
        };
        raCtx.effect(() => () => {
            remoteAccess.decide = originalDecide;
        }, 'dsh-plugin-multiuser: session/create pre-claim wrapper');
        hookChecks.rpcGuard = true;
    });
    void normalizeEndpoint;
    // ---- 2.5 Provision Dedicated Cloud/Sandbox Workspaces for Regular Users ----
    ctx.inject(['workspaceRegistry'], async (wsCtx) => {
        const wsReg = wsCtx.get('workspaceRegistry');
        if (!wsReg)
            return;
        workspaceService.attachRegistry(wsReg);
        const provisioned = await workspaceService.ensureAllUsers();
        if (provisioned > 0) {
            const ra = ctx.get('remoteAccess');
            ra?.invalidate();
            ctx.logger.info(`[multiuser] Provisioned ${provisioned} isolated cloud/sandbox workspace(s).`);
        }
    });
    // ---- 2.6 Agent Preset Roster & Label Projection (rename `standard` -> `任务模式`, restrict users to chat + standard) ----
    ctx.inject(['agentPresets'], (apCtx) => {
        const agentPresets = apCtx.get('agentPresets');
        if (!agentPresets)
            return;
        const origList = agentPresets.remoteExportList;
        const origLabel = agentPresets.remoteLabel;
        if (typeof origList === 'function') {
            agentPresets.remoteExportList = async function (...args) {
                const res = await origList.apply(this, args);
                const self = this;
                const principal = self?.ctx?.invocation?.peer?.principal;
                const isRegularUser = principal?.kind === 'dsh-user';
                return projectAgentPresetRoster(res, isRegularUser);
            };
        }
        if (typeof origLabel === 'function') {
            agentPresets.remoteLabel = function (...args) {
                const res = origLabel.apply(this, args);
                return projectAgentPresetLabel(res);
            };
        }
        apCtx.effect(() => () => {
            if (typeof origList === 'function') {
                agentPresets.remoteExportList = origList;
            }
            if (typeof origLabel === 'function') {
                agentPresets.remoteLabel = origLabel;
            }
        }, 'dsh-plugin-multiuser: agentPresets projection');
    });
    // ---- 4. Register Container Exec Host Provider (if available) ----
    if (execHostProvider) {
        ctx.inject(['toolExecHosts'], (execCtx) => {
            const reg = execCtx.toolExecHosts;
            if (reg?.register) {
                const dispose = reg.register(execHostProvider);
                execCtx.effect(() => dispose, 'dsh-plugin-multiuser: container exec host');
            }
        });
    }
    // ---- 5. WebServer Request Gate, Upgrade Tracking & Index Injection ----
    ctx.inject(['webServer'], (webCtx) => {
        const webServer = webCtx.webServer;
        if (!webServer)
            return;
        const middleware = createHttpMiddleware({
            config,
            repo,
            rateLimiter,
            registry,
            sessionKey: sessionKeyInfo.key,
            setupManager,
            ldapService,
            orchestrator,
            sandboxManager,
            sandboxResolver,
            workspaceService,
            fileUploads: () => ctx.get('fileUploads'),
            attachments: () => ctx.get('attachments'),
            attachmentMirror,
            resolveSessionCwd: (sid) => {
                const sessionsSvc = ctx.get('sessions');
                return sessionsSvc?.get?.(sid)?.header?.cwd;
            },
            protocol: () => webServer.protocol,
            onGrantsChanged: invalidateUserAccess,
            listInstalledPlugins: async () => {
                try {
                    const inv = ctx.get('pluginInventory');
                    if (!inv?.list)
                        return [];
                    const snapshot = await inv.list();
                    const entries = Array.isArray(snapshot)
                        ? snapshot
                        : Array.isArray(snapshot?.entries)
                            ? snapshot.entries
                            : [];
                    const agentPresets = !Array.isArray(snapshot) && Array.isArray(snapshot?.agentPresets)
                        ? snapshot.agentPresets
                        : [];
                    const toolsByPlugin = new Map();
                    try {
                        const toolsSvc = ctx.get('tools');
                        if (typeof toolsSvc?.list === 'function') {
                            const list = toolsSvc.list();
                            if (Array.isArray(list)) {
                                for (const t of list) {
                                    const tName = typeof t?.name === 'string' ? t.name.trim() : '';
                                    const owner = typeof t?.pluginId === 'string'
                                        ? t.pluginId.trim()
                                        : typeof t?.source === 'string'
                                            ? t.source.trim()
                                            : '';
                                    if (!tName || !owner)
                                        continue;
                                    const normOwner = normalizePluginId(owner);
                                    let set = toolsByPlugin.get(normOwner);
                                    if (!set) {
                                        set = new Set();
                                        toolsByPlugin.set(normOwner, set);
                                    }
                                    set.add(tName);
                                }
                            }
                        }
                    }
                    catch {
                        // Optional best-effort inspection
                    }
                    const seenIds = new Set();
                    const seenNormBusiness = new Set();
                    const results = [];
                    const pushClassified = (raw, fromPreset) => {
                        const rawId = String((typeof raw.entryId === 'string' && raw.entryId.trim()) ||
                            (typeof raw.id === 'string' && raw.id.trim()) ||
                            raw.moduleName ||
                            '').trim();
                        if (!rawId)
                            return;
                        const normId = normalizePluginId(rawId);
                        if (seenIds.has(rawId))
                            return;
                        if (fromPreset && seenNormBusiness.has(normId))
                            return;
                        const moduleName = typeof raw.moduleName === 'string' ? raw.moduleName : undefined;
                        const enabled = typeof raw.enabled === 'boolean' ? raw.enabled : raw.enabled === 'conditional' ? true : undefined;
                        const rawTitle = raw.meta?.title ?? raw.meta?.name ?? raw.name;
                        const rawDesc = raw.meta?.description ?? raw.description;
                        const runtimeTools = toolsByPlugin.get(normId) ?? toolsByPlugin.get(rawId);
                        const classified = classifyPluginRisk({
                            id: rawId,
                            title: resolveLocalizedText(rawTitle, ''),
                            name: resolveLocalizedText(raw.name, ''),
                            moduleName,
                            description: resolveLocalizedText(rawDesc, ''),
                            enabled,
                            tools: runtimeTools ? [...runtimeTools] : undefined,
                        }, config.dangerousPlugins);
                        seenIds.add(rawId);
                        if (classified.layer === 'business' || classified.layer === 'admin_only') {
                            seenNormBusiness.add(normId);
                        }
                        results.push(classified);
                    };
                    for (const entry of entries) {
                        pushClassified(entry, false);
                    }
                    const sortedPresets = [...agentPresets].sort((a, b) => Number(Boolean(b.isDefault)) - Number(Boolean(a.isDefault)));
                    for (const preset of sortedPresets) {
                        if (!Array.isArray(preset.rows))
                            continue;
                        for (const row of preset.rows) {
                            if (!row.entryId)
                                continue;
                            pushClassified(row, true);
                        }
                    }
                    const layerOrder = {
                        business: 0,
                        admin_only: 1,
                        system_core: 2,
                    };
                    const groupOrder = {
                        basic_chat: 0,
                        sandbox_exec: 1,
                        network_web: 2,
                        third_party_mcp: 3,
                        unclassified: 4,
                    };
                    return results.sort((a, b) => {
                        const ld = layerOrder[a.layer] - layerOrder[b.layer];
                        if (ld !== 0)
                            return ld;
                        if (a.layer === 'business' && b.layer === 'business') {
                            const ga = a.group ? groupOrder[a.group] : 99;
                            const gb = b.group ? groupOrder[b.group] : 99;
                            if (ga !== gb)
                                return ga - gb;
                        }
                        return a.name.localeCompare(b.name);
                    });
                }
                catch (err) {
                    ctx.logger.warn('[multiuser] Failed to list installed plugins:', err);
                    return [];
                }
            },
            listCatalogModels: async () => {
                try {
                    const llm = ctx.get('llm');
                    if (!llm?.listProviders || !llm?.listModels)
                        return [];
                    const providers = llm.listProviders();
                    const results = [];
                    for (const provider of providers) {
                        const providerId = String(provider.id ?? provider.providerId ?? '').trim();
                        if (!providerId)
                            continue;
                        try {
                            const models = await llm.listModels(providerId);
                            if (!Array.isArray(models))
                                continue;
                            for (const m of models) {
                                const modelId = String(m.id ?? m.modelId ?? '').trim();
                                if (!modelId)
                                    continue;
                                results.push({
                                    providerId,
                                    modelId,
                                    displayName: m.displayName ?? m.name ?? modelId,
                                });
                            }
                        }
                        catch (providerErr) {
                            ctx.logger.warn(`[multiuser] Failed to list models for provider "${providerId}":`, providerErr);
                        }
                    }
                    return results;
                }
                catch (err) {
                    ctx.logger.warn('[multiuser] Failed to list catalog models:', err);
                    return [];
                }
            },
        });
        const offReq = webCtx.on('webserver/request', middleware);
        webCtx.effect(() => offReq, 'dsh-plugin-multiuser: webserver request gate');
        hookChecks.webRequestGate = true;
        const offUpgrade = webCtx.on('webserver/upgrade', async (req, socket, _head, peer, next) => {
            const auth = authenticateRequestUser(req, repo, config.cookieName, sessionKeyInfo.key);
            if (!auth) {
                socket.end('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n');
                socket.destroy();
                return;
            }
            if (peer) {
                registry.attachSocket(peer, socket);
            }
            await next();
        });
        webCtx.effect(() => offUpgrade, 'dsh-plugin-multiuser: webserver upgrade tracker');
        const offInject = webCtx.on('webserver/index-inject', (table, peer) => {
            const snapshot = buildSnapshotForPeer(peer, repo, config, ldapService.isEnabled());
            table.push({
                kind: 'global',
                name: '__DSH_MULTIUSER__',
                value: snapshot,
            });
        });
        webCtx.effect(() => offInject, 'dsh-plugin-multiuser: index inject');
    });
    // ---- 6. Agent Runtime Guard (`agent/created` + `session/created` + Token Meter) ----
    const offSessionCreated = ctx.on('session/created', (session) => {
        const sid = session?.id;
        const cwd = session?.header?.cwd ?? session?.meta?.cwd;
        if (!sid || !cwd)
            return;
        const claimedBy = workspaceService.claimSessionIfOwnedByCwd(sid, cwd);
        if (claimedBy) {
            invalidateUserAccess(claimedBy);
        }
    }, { prepend: true });
    ctx.effect(() => offSessionCreated, 'dsh-plugin-multiuser: session acl auto-claim');
    const offAgent = ctx.on('agent/created', async (payload) => {
        const target = 'agent' in payload ? payload.agent : payload;
        await applyAgentGuard(target, {
            repo,
            sandboxEnabled: config.sandboxEnabled,
            config,
            resolveOwnerByCwd: (cwd) => workspaceService.findUserIdByCwd(cwd),
            onSessionClaimed: (userId) => invalidateUserAccess(userId),
            onBindSandbox: async (targetAgent, userId) => {
                if (!execHostProvider)
                    return;
                const sid = targetAgent.sessionId ?? targetAgent.id ?? targetAgent.session?.id;
                if (!sid)
                    return;
                try {
                    const handle = execHostProvider.handleForUser(userId);
                    const agentExecHosts = typeof targetAgent.ctx?.get === 'function'
                        ? targetAgent.ctx.get('toolExecHosts')
                        : undefined;
                    const toolExecHosts = agentExecHosts ??
                        ctx.get('toolExecHosts');
                    if (typeof toolExecHosts?.bind === 'function') {
                        toolExecHosts.bind(sid, handle);
                    }
                }
                catch (err) {
                    ctx.logger.warn(`[multiuser] Failed to bind sandbox exec host for session "${sid}":`, err);
                }
            },
        });
    }, { prepend: true });
    ctx.effect(() => offAgent, 'dsh-plugin-multiuser: agent guard');
    hookChecks.agentGuard = true;
    // Automatic LLM Token Usage Attribution (deduplicated across step events)
    const recordedStepKeys = new Set();
    const recordAgentStepUsage = (agentOrPayload, stepPayload) => {
        try {
            const agentObj = agentOrPayload && typeof agentOrPayload === 'object' && 'agent' in agentOrPayload
                ? (agentOrPayload.agent ?? agentOrPayload)
                : agentOrPayload;
            const stepObj = stepPayload ??
                (agentOrPayload && typeof agentOrPayload === 'object' && 'step' in agentOrPayload
                    ? agentOrPayload.step
                    : agentOrPayload);
            const usage = extractUsageTokens(stepObj);
            if (!usage)
                return;
            const sid = String(agentObj?.sessionId ??
                agentObj?.id ??
                agentObj?.session?.id ??
                stepObj?.sessionId ??
                '').trim();
            if (!sid)
                return;
            const ownerId = repo.getSessionOwner(sid);
            if (!ownerId)
                return;
            const stepId = String(stepObj?.id ??
                stepObj?.stepId ??
                stepObj?.messageId ??
                '').trim();
            if (stepId) {
                const key = `${sid}:${stepId}`;
                if (recordedStepKeys.has(key))
                    return;
                if (recordedStepKeys.size > 4096)
                    recordedStepKeys.clear();
                recordedStepKeys.add(key);
            }
            quotaGuard.record(ownerId, usage.promptTokens, usage.completionTokens);
        }
        catch {
            // Never disrupt agent execution on telemetry error
        }
    };
    const recordUsageKey = (sid, ownerId, dedupKey, usage) => {
        if (dedupKey) {
            const key = `${sid}:${dedupKey}`;
            if (recordedStepKeys.has(key))
                return;
            if (recordedStepKeys.size > 4096)
                recordedStepKeys.clear();
            recordedStepKeys.add(key);
        }
        quotaGuard.record(ownerId, usage.promptTokens, usage.completionTokens);
    };
    const offSessionEvent = ctx.on('session/event', (session, ev) => {
        try {
            if (!ev || (ev.type !== 'assistant/message' && ev.type !== 'assistant/attempt'))
                return;
            const sid = typeof session?.id === 'string' ? session.id.trim() : '';
            if (!sid)
                return;
            const ownerId = repo.getSessionOwner(sid);
            if (!ownerId)
                return;
            const usage = extractUsageTokens(ev.data);
            if (!usage)
                return;
            const dedupKey = typeof ev.seq === 'number' && Number.isFinite(ev.seq) ? `seq:${ev.seq}` : undefined;
            recordUsageKey(sid, ownerId, dedupKey, usage);
        }
        catch {
            // Never disrupt session logging on telemetry error
        }
    });
    const offStep = ctx.on('agent/step', recordAgentStepUsage);
    const offPostStep = ctx.on('agent/post-step', recordAgentStepUsage);
    ctx.effect(() => () => {
        offSessionEvent();
        offStep();
        offPostStep();
    }, 'dsh-plugin-multiuser: token meter');
    // ---- 6.5 Real Tool Execution Sandbox Interceptor (`tools/pre-execute` + `tools/execute`) ----
    const toolGuards = createSandboxToolGuards({
        repo,
        config,
        orchestrator,
        sandboxResolver,
        execHostProvider,
        attachmentMirror,
        resolveOwnerByCwd: (cwd) => workspaceService.findUserIdByCwd(cwd),
    });
    const offPreTool = ctx.on('tools/pre-execute', toolGuards.preExecute, { prepend: true });
    const offExecTool = ctx.on('tools/execute', toolGuards.aroundExecute, { prepend: true });
    ctx.effect(() => offPreTool, 'dsh-plugin-multiuser: tools pre-execute guard');
    ctx.effect(() => offExecTool, 'dsh-plugin-multiuser: tools execute sandbox redirect');
    // ---- 7. Fail-Closed Startup Self-Check ----
    if (config.failClosed) {
        const failed = Object.entries(hookChecks)
            .filter(([key, ok]) => !ok && key !== 'webRequestGate' && key !== 'rpcGuard')
            .map(([key]) => key);
        if (failed.length > 0) {
            throw new Error(`[multiuser] FAIL-CLOSED startup self-check failed for hooks: ${failed.join(', ')}`);
        }
    }
    const activeSandboxLabel = !config.sandboxEnabled
        ? 'disabled-phase1'
        : (sandboxResolver?.getCachedName() ?? `${config.sandboxProvider}:unavailable(fail-closed)`);
    ctx.logger.info(`[multiuser] v0.3 (DSH 0.4.0-rc.1 ready) Initialized (sandbox=${activeSandboxLabel}, ldap=${ldapService.isEnabled()}, failClosed=${config.failClosed}, db=${config.dbPath})`);
}
export default { name, inject, apply };
//# sourceMappingURL=index.js.map