import fs from 'node:fs';
import path from 'node:path';
import { DEFAULT_MAX_UPLOAD_BYTES } from '../config.js';
import { isUserCurrentlyActive } from '../db/repository.js';
/** Safe read-only metadata actions allowed even inside otherwise restricted namespaces. */
export const ALLOWED_METADATA_ACTIONS = new Set([
    // Only returns { configured, source, writable, masked }; never returns secret values.
    'credentials/describe',
]);
/**
 * Namespaces completely forbidden for regular (`dsh-user`) peers (except ALLOWED_METADATA_ACTIONS).
 *
 * Security boundary: regular members are strictly prohibited from installing third-party
 * plugins or modifying shared host MCP configurations, because host-loaded plugins and
 * shared MCP servers execute outside the per-user subprocess sandbox (`bwrap` / `landlock`).
 */
export const BLOCKED_NAMESPACES_FOR_USER = Object.freeze([
    'pluginManager',
    'pluginMarket',
    'mcpManager',
    'mcpServers',
    'mcpConfig',
    'credentials',
    'desktopFiles',
    'directoryPicker',
    // DSH 0.4.0-rc.1 host-bypass / admin-only namespaces
    'terminal',
    'connectors',
    'connectorAccounts',
    'remoteConnection',
    'execHostOption',
    'deviceHub',
    'schedule',
    'cuaAccess',
    'dynamicCordisRunner',
    'liveshareShares',
    'forgePanel',
    'worktreeUi',
    'imConnector',
    'deepseekChatImport',
    'pluginRegistryProbe',
]);
/** Agent presets accessible to regular users: Chat mode and Task mode (`standard`). */
export const ALLOWED_USER_AGENT_PRESETS = new Set(['chat', 'standard']);
/**
 * Validate requested agent preset for regular users on `agentPresets/select`
 * and `session/create`. Allows ONLY `'chat'` and `'standard'`.
 */
export function validateAgentPresetForUser(action, args) {
    if (args === undefined)
        return { kind: 'allow' };
    if (action === 'agentPresets/select') {
        const requested = typeof args.agentPreset === 'string' ? args.agentPreset.trim() : '';
        return ALLOWED_USER_AGENT_PRESETS.has(requested)
            ? { kind: 'allow' }
            : { kind: 'deny', reason: 'agent-preset-not-allowed' };
    }
    if (action === 'session/create') {
        const reqObj = args.request && typeof args.request === 'object' && !Array.isArray(args.request)
            ? args.request
            : args;
        if (reqObj.agentPreset === undefined || reqObj.agentPreset === null || reqObj.agentPreset === '') {
            return { kind: 'allow' };
        }
        const requested = typeof reqObj.agentPreset === 'string' ? reqObj.agentPreset.trim() : '';
        return ALLOWED_USER_AGENT_PRESETS.has(requested)
            ? { kind: 'allow' }
            : { kind: 'deny', reason: 'agent-preset-not-allowed' };
    }
    return { kind: 'allow' };
}
/** Fast canonical base64 decoded byte estimate (without allocating the full buffer). */
export function estimateBase64DecodedBytes(b64) {
    const len = b64.length;
    if (len === 0)
        return 0;
    let padding = 0;
    if (b64.endsWith('=='))
        padding = 2;
    else if (b64.endsWith('='))
        padding = 1;
    return Math.max(0, Math.floor((len * 3) / 4) - padding);
}
/**
 * Enforce strict `< maxUploadBytes` (default `< 45 MiB`) on base64 RPC uploads
 * (`fileUploads/upload`) and inline base64 images inside `session/prompt`.
 */
export function validateUploadSizeRpcArgs(action, args, maxUploadBytes = DEFAULT_MAX_UPLOAD_BYTES) {
    if (args === undefined || maxUploadBytes <= 0)
        return { kind: 'allow' };
    if (action === 'fileUploads/upload') {
        const reqObj = args.request && typeof args.request === 'object' && !Array.isArray(args.request)
            ? args.request
            : args;
        if (typeof reqObj.data === 'string' && estimateBase64DecodedBytes(reqObj.data) >= maxUploadBytes) {
            return { kind: 'deny', reason: 'file-too-large' };
        }
        return { kind: 'allow' };
    }
    if (action === 'session/prompt') {
        const reqObj = args.request && typeof args.request === 'object' && !Array.isArray(args.request)
            ? args.request
            : args;
        const content = reqObj.content;
        if (Array.isArray(content)) {
            for (const part of content) {
                if (!part || typeof part !== 'object' || Array.isArray(part))
                    continue;
                const p = part;
                if (p.type === 'image' && typeof p.data === 'string') {
                    if (estimateBase64DecodedBytes(p.data) >= maxUploadBytes) {
                        return { kind: 'deny', reason: 'image-too-large' };
                    }
                }
            }
        }
        return { kind: 'allow' };
    }
    return { kind: 'allow' };
}
/** Specific RPC actions forbidden for regular users even inside otherwise allowed namespaces. */
export const BLOCKED_ACTIONS_FOR_USER = new Set([
    'settings/mutate',
    'settings/set',
    'settings/update',
    'settings/replace',
    'settings/patch',
    'settings/reset',
    'settings/write',
    'settings/openSettingsDocument',
    'models/initializeDefaultModel',
    'models/create',
    'models/update',
    'models/delete',
    'models/mutate',
    'models/setKey',
    'models/addProvider',
    'models/removeProvider',
    'permissionPresets/set',
    'permissionPresets/setPreset',
    'execHosts/selectLocal',
    'execHosts/switch',
    'execHosts/create',
    'execHosts/delete',
    'execHostOption/setSelection',
    'execHostOption/clearSelection',
    // DSH 0.4.0-rc.1 workspace & host preference protections
    'workspace/create',
    'workspace/delete',
    'workspace/rename',
    'workspace/initializeDefault',
    'workspace/updateEnvironment',
    'workspace/checkResources',
    'workspace/insertBefore',
    'account/startSignIn',
    'account/cancelSignIn',
    'account/signOut',
    'account/getBalance',
    'account/getNotifications',
    'account/getNotificationContent',
    'account/reportNotificationEvent',
    'agentTeams/setEnabled',
    'speech/configure',
    'readAloud/configure',
]);
/**
 * Verified baseline global actions required for DSH 0.3.x – 0.4.0-rc.1 Web UI
 * to boot cleanly for regular (`dsh-user`) peers.
 */
export const GLOBAL_USER_ACTIONS = Object.freeze([
    'remoteAccess/follow',
    'commands/list',
    'credentials/describe',
    'settings/describe',
    'models/catalog',
    'models/list',
    'llm/listProviders',
    'llm/listConfigurableProviders',
    'llm/listModels',
    'llm/discoverModels',
    'agentPresets/list',
    'agentPresets/read',
    'agentPresets/composed',
    'agentPresets/label',
    'permissionPresets/catalog',
    'session/modelCatalog',
    'session/control',
    'session/list',
    'session/search',
    'session/searchStream',
    'session/create',
    'sessionStatus/follow',
    'sessionStatus/mark',
    'sessionAutoResume/watch',
    'sessionFeedback/record',
    'skills/list',
    'workspace/follow',
    'pluginEvents/follow',
    'event:llm/models-updated',
    'event:llm/adapters-updated',
    'event:commands/change',
    'event:permission-presets/catalog-changed',
    'event:web/providers-changed',
    'event:goal/activation-changed',
    'event:agent-preset/selected',
    'pluginRecommendations/describe',
    'productAnalytics/enabled',
    'productAnalytics/watchPolicy',
    'productAnalytics/report',
    'account/getState',
    'account/getProfile',
    'account/watch',
    'account/watchState',
    'account/watchExpiry',
    'web/listProviders',
    'officeKit/generation',
    'cotTranslation/limits',
    'cotTranslation/translate',
    'readAloud/follow',
    'readAloud/sample',
    'speech/catalog',
    'speech/follow',
    'speech/prepare',
    'speech/cancelPreparation',
    'speech/transcribe',
]);
/**
 * Baseline actions & forwarded events allowed on a session owned by the user
 * (verified against `sessions_acl`). Covers full chat streaming, attachments,
 * interactive questions, goals, background jobs, confined workspace file
 * previews, and live status events.
 */
export const OWNED_SESSION_ACTIONS = Object.freeze([
    // Read & live streaming
    'session/get',
    'session/list',
    'session/searchStream',
    'session/control',
    'session/events',
    'session/follow',
    'session/observeEvent',
    'session/observeProjections',
    'session/observeState',
    'session/page',
    'session/projections',
    'session/state',
    'session/wait',
    'session/attachment',
    'session/export',
    // Write & lifecycle on own session
    'session/create',
    'session/prompt',
    'session/send',
    'session/sendMessage',
    'session/updateQueue',
    'session/resumeQueue',
    'session/append',
    'session/cancel',
    'session/stop',
    'session/abort',
    'session/fork',
    'session/rename',
    'session/archive',
    'session/delete',
    'session/setModel',
    'session/selectModel',
    'session/switchModel',
    // Safe interactive helpers & references
    'commands/list',
    'commands/execute',
    'skills/list',
    'agentPresets/list',
    'agentPresets/read',
    'agentPresets/composed',
    'agentPresets/label',
    'agentPresets/select',
    'permissionPresets/catalog',
    'sessionStatus/follow',
    'sessionStatus/mark',
    'sessionAutoResume/watch',
    'sessionAutoResume/decide',
    'sessionFeedback/record',
    'messageFeedback/list',
    'messageFeedback/put',
    'messageFeedback/delete',
    'actionCards/act',
    'readAloud/plan',
    'readAloud/synthesize',
    'sidechat/fork',
    'sidechat/archiveUnused',
    'subagents/prompt',
    'subagents/interruptByUser',
    'subagents/selectModelByUser',
    'fileReferences/list',
    'fileUploads/upload',
    'sessionReferenceResolver/candidates',
    'userQuestions/answer',
    'userQuestions/attachWait',
    'userQuestions/watchTimeout',
    'userQuestions/holdTimeout',
    'toolResults/watch',
    'workspace/follow',
    // Workspace file previews (strictly confined by validateWorkspaceFileRpcArgs)
    'workspaceFiles/list',
    'workspaceFiles/search',
    'workspaceFiles/read',
    'workspaceFiles/readBytes',
    'workspaceFiles/stat',
    'workspaceFiles/changes',
    'officeKit/render',
    // Goals & background jobs scoped to own session
    'goals/get',
    'goals/create',
    'goals/edit',
    'goals/pause',
    'goals/resume',
    'goals/complete',
    'goals/clear',
    'job/list',
    'job/follow',
    'job/get',
    'job/cancel',
    'job/kill',
    // Forwarded live session events required by the Web UI
    'event:api-session/activity',
    'event:api-session/added',
    'event:api-session/error',
    'event:api-session/removed',
    'event:api-session/status',
]);
/**
 * Actions allowed on a regular user's own default cloud/sandbox workspace.
 * Explicitly EXCLUDES `workspace/create`, `workspace/delete`, `workspace/rename`,
 * `workspace/initializeDefault`, and `directoryPicker/*` so users cannot mount
 * arbitrary host directories.
 */
export const OWNED_WORKSPACE_ACTIONS = Object.freeze([
    'workspace/follow',
    'workspace/archiveSession',
    'workspace/unarchiveSession',
    'workspace/archiveAllSessions',
    'workspace/pinSession',
    'workspace/unpinSession',
    'workspace/insertSessionBefore',
    'session/create',
    'session/list',
]);
const GLOBAL_USER_ROLE = {
    name: 'dsh-user-global',
    resource: 'global',
    actions: GLOBAL_USER_ACTIONS,
};
const OWNED_WORKSPACE_ROLE = {
    name: 'dsh-user-workspace-owner',
    resource: 'workspace',
    actions: OWNED_WORKSPACE_ACTIONS,
};
const OWNED_SESSION_ROLE = {
    name: 'dsh-user-session-owner',
    resource: 'session',
    actions: OWNED_SESSION_ACTIONS,
};
function extractRequestedModel(args) {
    if (!args)
        return {};
    const directProvider = typeof args.providerId === 'string'
        ? args.providerId
        : typeof args.provider === 'string'
            ? args.provider
            : undefined;
    const directModel = typeof args.modelId === 'string'
        ? args.modelId
        : typeof args.model === 'string'
            ? args.model
            : undefined;
    if (directProvider || directModel)
        return { providerId: directProvider, modelId: directModel };
    const nested = args.request ?? args.modelSelection ?? args.selection;
    if (nested && typeof nested === 'object') {
        const rec = nested;
        return {
            providerId: typeof rec.providerId === 'string'
                ? rec.providerId
                : typeof rec.provider === 'string'
                    ? rec.provider
                    : undefined,
            modelId: typeof rec.modelId === 'string'
                ? rec.modelId
                : typeof rec.model === 'string'
                    ? rec.model
                    : undefined,
        };
    }
    return {};
}
const MODEL_SENSITIVE_ACTIONS = new Set([
    'session/create',
    'session/prompt',
    'session/send',
    'session/sendMessage',
    'session/setModel',
    'session/selectModel',
    'session/switchModel',
]);
const QUOTA_SENSITIVE_ACTIONS = new Set([
    'session/create',
    'session/prompt',
    'session/send',
    'session/sendMessage',
]);
function safeRealpathDeep(targetPath) {
    let current = path.resolve(targetPath);
    const suffix = [];
    while (true) {
        try {
            const real = fs.realpathSync(current);
            return suffix.length > 0 ? path.join(real, ...suffix.reverse()) : real;
        }
        catch {
            const parent = path.dirname(current);
            if (parent === current) {
                return path.resolve(targetPath);
            }
            suffix.push(path.basename(current));
            current = parent;
        }
    }
}
/**
 * Strictly confine DSH 0.4.0-rc.1 `workspaceFiles/*` and `officeKit/render` RPC
 * calls to the user's own sandbox workspace. Upstream `dsh-api-workspace-files`
 * only checks that single-file paths are absolute, NOT that they stay inside
 * the session's workspace root.
 */
export function validateWorkspaceFileRpcArgs(action, args, userWorkspacePath) {
    if (!action.startsWith('workspaceFiles/') && action !== 'officeKit/render') {
        return { kind: 'allow' };
    }
    // Snapshot generation (`grantsFor`) calls conditions without concrete args
    if (args === undefined) {
        return { kind: 'allow' };
    }
    const wsReal = safeRealpathDeep(userWorkspacePath);
    const isInsideWorkspace = (candidate) => {
        if (typeof candidate !== 'string' || candidate.length === 0 || candidate.includes('\0')) {
            return false;
        }
        if (!path.isAbsolute(candidate)) {
            return false;
        }
        const resolved = safeRealpathDeep(candidate);
        return resolved === wsReal || resolved.startsWith(wsReal + path.sep);
    };
    if (action === 'officeKit/render') {
        return isInsideWorkspace(args.path)
            ? { kind: 'allow' }
            : { kind: 'deny', reason: 'workspace-path-outside-sandbox' };
    }
    const location = args.location;
    if (!location || typeof location !== 'object' || Array.isArray(location)) {
        return { kind: 'deny', reason: 'workspace-path-outside-sandbox' };
    }
    const loc = location;
    if (loc.hostId !== undefined) {
        return { kind: 'deny', reason: 'remote-exec-host-forbidden' };
    }
    const rawPath = loc.path;
    if (typeof rawPath !== 'string' || rawPath.length === 0 || rawPath.includes('\0')) {
        return { kind: 'deny', reason: 'workspace-path-outside-sandbox' };
    }
    if (action === 'workspaceFiles/readBytes' && args.options && typeof args.options === 'object' && !Array.isArray(args.options)) {
        const baseFile = args.options.baseFile;
        if (baseFile !== undefined) {
            if (!isInsideWorkspace(baseFile)) {
                return { kind: 'deny', reason: 'workspace-path-outside-sandbox' };
            }
            const target = path.isAbsolute(rawPath) ? rawPath : path.resolve(path.dirname(baseFile), rawPath);
            return isInsideWorkspace(target)
                ? { kind: 'allow' }
                : { kind: 'deny', reason: 'workspace-path-outside-sandbox' };
        }
    }
    return isInsideWorkspace(rawPath)
        ? { kind: 'allow' }
        : { kind: 'deny', reason: 'workspace-path-outside-sandbox' };
}
/**
 * Native DSH 0.3.x – 0.4.0-rc.1 `remoteAccess.registerPolicy('dsh-user', ...)` implementation.
 * Fail-closed: any action not explicitly granted by a binding is denied.
 */
export function createMultiuserRemoteAccessPolicy(repo, quotaGuard, workspaceService, maxUploadBytes = DEFAULT_MAX_UPLOAD_BYTES) {
    return {
        bindings(principal) {
            if (principal.kind !== 'dsh-user' || typeof principal.userId !== 'string') {
                return [];
            }
            const userId = principal.userId;
            const user = repo.getUserById(userId);
            if (!user || !isUserCurrentlyActive(user).active) {
                return [];
            }
            const bindings = [
                {
                    role: GLOBAL_USER_ROLE,
                    resource: { kind: 'global' },
                    condition({ action, args }) {
                        if (BLOCKED_ACTIONS_FOR_USER.has(action)) {
                            return { kind: 'deny', reason: 'forbidden-for-user' };
                        }
                        const presetCheck = validateAgentPresetForUser(action, args);
                        if (presetCheck.kind === 'deny')
                            return presetCheck;
                        const uploadCheck = validateUploadSizeRpcArgs(action, args, maxUploadBytes);
                        if (uploadCheck.kind === 'deny')
                            return uploadCheck;
                        if (QUOTA_SENSITIVE_ACTIONS.has(action)) {
                            const quota = quotaGuard.check(userId);
                            if (!quota.allowed) {
                                return { kind: 'deny', reason: 'daily-token-quota-exceeded' };
                            }
                        }
                        if (MODEL_SENSITIVE_ACTIONS.has(action)) {
                            const { providerId, modelId } = extractRequestedModel(args);
                            if (providerId && modelId && !repo.hasModelGrant(userId, providerId, modelId)) {
                                return { kind: 'deny', reason: 'model-not-granted' };
                            }
                        }
                        return { kind: 'allow' };
                    },
                },
            ];
            // Dedicated cloud/sandbox workspace binding (allows selecting & creating sessions inside it)
            const ownedWorkspaceId = workspaceService?.getWorkspaceId(userId);
            if (ownedWorkspaceId) {
                bindings.push({
                    role: OWNED_WORKSPACE_ROLE,
                    resource: { kind: 'workspace', id: ownedWorkspaceId },
                    condition({ action, args }) {
                        const presetCheck = validateAgentPresetForUser(action, args);
                        if (presetCheck.kind === 'deny')
                            return presetCheck;
                        const uploadCheck = validateUploadSizeRpcArgs(action, args, maxUploadBytes);
                        if (uploadCheck.kind === 'deny')
                            return uploadCheck;
                        if (QUOTA_SENSITIVE_ACTIONS.has(action)) {
                            const quota = quotaGuard.check(userId);
                            if (!quota.allowed) {
                                return { kind: 'deny', reason: 'daily-token-quota-exceeded' };
                            }
                        }
                        if (MODEL_SENSITIVE_ACTIONS.has(action)) {
                            const { providerId, modelId } = extractRequestedModel(args);
                            if (providerId && modelId && !repo.hasModelGrant(userId, providerId, modelId)) {
                                return { kind: 'deny', reason: 'model-not-granted' };
                            }
                        }
                        return { kind: 'allow' };
                    },
                });
            }
            // Per-session ACL bindings: user can only access sessions they own
            const ownedSessions = repo.listSessionIdsForUser(userId);
            for (const sessionId of ownedSessions) {
                bindings.push({
                    role: OWNED_SESSION_ROLE,
                    resource: { kind: 'session', id: sessionId },
                    condition({ action, args }) {
                        const presetCheck = validateAgentPresetForUser(action, args);
                        if (presetCheck.kind === 'deny')
                            return presetCheck;
                        const uploadCheck = validateUploadSizeRpcArgs(action, args, maxUploadBytes);
                        if (uploadCheck.kind === 'deny')
                            return uploadCheck;
                        if (QUOTA_SENSITIVE_ACTIONS.has(action)) {
                            const quota = quotaGuard.check(userId);
                            if (!quota.allowed) {
                                return { kind: 'deny', reason: 'daily-token-quota-exceeded' };
                            }
                        }
                        if (MODEL_SENSITIVE_ACTIONS.has(action)) {
                            const { providerId, modelId } = extractRequestedModel(args);
                            if (providerId && modelId && !repo.hasModelGrant(userId, providerId, modelId)) {
                                return { kind: 'deny', reason: 'model-not-granted' };
                            }
                        }
                        const wsFileCheck = validateWorkspaceFileRpcArgs(action, args, user.workspacePath);
                        if (wsFileCheck.kind === 'deny') {
                            return wsFileCheck;
                        }
                        return { kind: 'allow' };
                    },
                });
            }
            return bindings;
        },
        explain(request) {
            const namespace = request.action.split('/')[0] ?? '';
            let reason = 'no-allow';
            if (BLOCKED_NAMESPACES_FOR_USER.includes(namespace) || BLOCKED_ACTIONS_FOR_USER.has(request.action)) {
                reason = 'admin-only';
            }
            else if (namespace === 'session') {
                reason = 'session-access-denied';
            }
            // Write throttled audit entry so admins & developers can immediately see exact denied actions
            try {
                const userId = request.principal.kind === 'dsh-user' && typeof request.principal.userId === 'string'
                    ? request.principal.userId
                    : null;
                repo.writeAuditLog({
                    userId,
                    action: 'rbac.deny',
                    target: request.action,
                    result: 'deny',
                    meta: { reason, resources: request.resources },
                });
            }
            catch {
                // Never break policy evaluation if audit logging fails
            }
            return reason;
        },
    };
}
//# sourceMappingURL=rbac-policy.js.map