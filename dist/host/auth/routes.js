import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { buildUiFlags } from '../../shared/types.js';
import { formatUtcDate, isUserCurrentlyActive } from '../db/repository.js';
import { DEFAULT_BASE_PLUGIN_GRANTS, ensureDefaultPluginGrants } from '../guard/agent-guard.js';
import { isHardBlockedPlugin, resolvePresetPluginIds, } from '../guard/plugin-risk.js';
import { QuotaGuard } from '../guard/quota-guard.js';
import { ALLOWED_METADATA_ACTIONS, BLOCKED_ACTIONS_FOR_USER, BLOCKED_NAMESPACES_FOR_USER, } from '../guard/rbac-policy.js';
import { normalizeEndpoint } from '../guard/rpc-guard.js';
import { resolveUserSandboxDirs } from '../sandbox/provider.js';
import { SandboxDiskQuotaError, assertWithinDiskQuota, deleteSafeWorkspaceFile, listSafeWorkspaceFiles, resolveSafeWorkspaceTarget, scanUserStorageStats, } from '../sandbox/storage-quota.js';
import { ensureUserDirectories, resolveSafeUserPath } from '../storage/paths.js';
import { LdapAuthError } from './ldap-service.js';
import { renderLoginPageHtml } from './login-page.js';
import { generateSessionToken, hashPassword, hashSessionToken, validatePasswordStrength, verifyPassword, } from './password.js';
import { authenticateRequestUser, buildSessionCookie, readHeader, shouldSetSecureCookie, } from './provider.js';
import { renderSetupPageHtml } from './setup-page.js';
export const SESSION_FILE_UPLOAD_PATH = '/api/session/uploadFileBinary';
export function formatUploadLimitMb(maxBytes) {
    const mb = maxBytes / (1024 * 1024);
    return Number.isInteger(mb) ? `${mb} MB` : `${mb.toFixed(1)} MB`;
}
async function* boundedRequestChunks(req, maxBytes, onLimitExceeded) {
    let received = 0;
    for await (const chunk of req) {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        received += buf.byteLength;
        if (received >= maxBytes) {
            onLimitExceeded();
            const err = new Error('upload-too-large');
            err.code = 'UPLOAD_TOO_LARGE';
            throw err;
        }
        yield buf;
    }
}
const MAX_JSON_BODY_BYTES = 1024 * 1024; // 1 MB
function sendJson(res, status, body, extraHeaders = {}) {
    const payload = JSON.stringify(body);
    res.writeHead(status, {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'Content-Length': Buffer.byteLength(payload),
        ...extraHeaders,
    });
    res.end(payload);
}
function sendHtml(res, status, html) {
    res.writeHead(status, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        'Content-Length': Buffer.byteLength(html),
    });
    res.end(html);
}
async function readBodyBuffer(req, maxBytes, strictLessThan = false, tooLargeMessage = '请求体超过允许的大小限制') {
    const chunks = [];
    let total = 0;
    for await (const chunk of req) {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        total += buf.length;
        if (strictLessThan ? total >= maxBytes : total > maxBytes) {
            throw new HttpError(413, tooLargeMessage);
        }
        chunks.push(buf);
    }
    return Buffer.concat(chunks);
}
async function readJsonBody(req) {
    const raw = await readBodyBuffer(req, MAX_JSON_BODY_BYTES);
    if (raw.length === 0)
        return {};
    try {
        return JSON.parse(raw.toString('utf8'));
    }
    catch {
        throw new HttpError(400, '无效的 JSON 请求体');
    }
}
export class HttpError extends Error {
    status;
    constructor(status, message) {
        super(message);
        this.status = status;
    }
}
export function getClientIp(req) {
    const xff = readHeader(req.headers, 'x-forwarded-for');
    if (xff) {
        const first = xff.split(',')[0]?.trim();
        if (first)
            return first;
    }
    const realIp = readHeader(req.headers, 'x-real-ip')?.trim();
    if (realIp)
        return realIp;
    return req.socket.remoteAddress ?? 'unknown';
}
export function isPublicPath(pathname, publicPaths) {
    for (const p of publicPaths) {
        if (p.endsWith('/')) {
            if (pathname.startsWith(p))
                return true;
        }
        else if (pathname === p) {
            return true;
        }
    }
    return false;
}
export function isApiOrWsPath(pathname) {
    return (pathname.startsWith('/api/') ||
        pathname === '/api' ||
        pathname.startsWith('/admin/api/') ||
        pathname.startsWith('/files/') ||
        pathname.startsWith('/auth/sessions') ||
        pathname.startsWith('/auth/workspace'));
}
/** Validate safe upload filename (no directory traversal, no NUL bytes, no leading dot). */
export function sanitizeUploadFilename(raw) {
    const base = path.basename(raw.trim());
    if (!base || base === '.' || base === '..' || base.includes('\0') || base.startsWith('.')) {
        throw new HttpError(400, '非法的文件名');
    }
    if (!/^[a-zA-Z0-9._\-\u4e00-\u9fa5 ()]{1,180}$/.test(base)) {
        throw new HttpError(400, '文件名包含不允许的字符');
    }
    return base;
}
/** Resolve upload path strictly inside `<workspace>/uploads` without following symlinks outside. */
function resolveSafeUploadPath(config, userId, workspacePath, filename) {
    const safeName = sanitizeUploadFilename(filename);
    if (!config.explicitWorkspacesDir) {
        try {
            return resolveSafeUserPath(config.usersDir, userId, `uploads/${safeName}`, 'workspace');
        }
        catch (err) {
            throw new HttpError(403, err instanceof Error ? err.message : '文件路径越界');
        }
    }
    const wsResolved = path.resolve(workspacePath);
    const uploadsDir = path.join(wsResolved, 'uploads');
    fs.mkdirSync(uploadsDir, { recursive: true, mode: 0o700 });
    const realUploads = fs.realpathSync(uploadsDir);
    const candidate = path.join(realUploads, safeName);
    if (fs.existsSync(candidate)) {
        const stat = fs.lstatSync(candidate);
        if (stat.isSymbolicLink()) {
            throw new HttpError(403, '禁止访问符号链接文件');
        }
        const realCandidate = fs.realpathSync(candidate);
        if (!realCandidate.startsWith(realUploads + path.sep)) {
            throw new HttpError(403, '文件路径越界');
        }
        return realCandidate;
    }
    if (!candidate.startsWith(realUploads + path.sep)) {
        throw new HttpError(403, '文件路径越界');
    }
    return candidate;
}
function generateNewUserId() {
    return `u_${crypto.randomBytes(8).toString('hex')}`;
}
function resolveNewUserWorkspacePath(config, userId) {
    if (config.explicitWorkspacesDir) {
        const ws = path.join(config.workspacesDir, userId);
        fs.mkdirSync(ws, { recursive: true, mode: 0o700 });
        fs.mkdirSync(path.join(ws, 'uploads'), { recursive: true, mode: 0o700 });
        return ws;
    }
    const dirs = ensureUserDirectories(config.usersDir, userId);
    return dirs.workspaceDir;
}
async function issueSessionCookieForUser(deps, req, userId, ip, authSource = 'local') {
    const rawToken = generateSessionToken();
    const tokenHash = hashSessionToken(rawToken, deps.sessionKey);
    const ttlSec = deps.config.sessionTtlHours * 3600;
    deps.repo.createAuthSession({
        tokenHash,
        userId,
        ipAddress: ip,
        userAgent: readHeader(req.headers, 'user-agent') ?? null,
        authSource,
        expiresAt: Date.now() + ttlSec * 1000,
    });
    // Enforce concurrent session limit (evicting oldest tokens & tearing down live peers)
    const effective = deps.repo.resolveEffectivePermissions(userId, deps.config);
    if (effective.maxSessions > 0) {
        const evicted = deps.repo.enforceMaxSessionsForUser(userId, effective.maxSessions);
        for (const oldHash of evicted) {
            await deps.registry.revokeToken(oldHash);
        }
    }
    const secure = shouldSetSecureCookie(deps.config.cookieSecure, deps.protocol?.(), req.headers);
    return buildSessionCookie(deps.config.cookieName, rawToken, ttlSec, secure);
}
function isLdapCurrentlyEnabled(deps) {
    if (deps.ldapService) {
        const cfg = deps.ldapService.getActiveConfig();
        return { enabled: cfg.enabled, allowLocalFallback: cfg.allowLocalFallback };
    }
    const cfg = deps.repo.getLdapConfig(deps.config.ldapDefaults, deps.sessionKey);
    return { enabled: cfg.enabled, allowLocalFallback: cfg.allowLocalFallback };
}
/**
 * Request waterfall interceptor handling first-run setup, local + LDAP hybrid auth,
 * user self-service workspace/sessions, and `/admin/api/*` endpoints.
 */
export function createHttpMiddleware(deps) {
    const { config, repo, rateLimiter, registry, setupManager, sessionKey } = deps;
    return async function handleRequest(req, res, next) {
        const url = new URL(req.url ?? '/', 'http://dsh.local');
        const pathname = url.pathname;
        const method = (req.method ?? 'GET').toUpperCase();
        try {
            // ---- 0. First-Run Setup Endpoints ----
            if (pathname === '/api/setup/status' && method === 'GET') {
                const initialized = setupManager ? setupManager.isInitialized() : repo.countAdmins() > 0;
                sendJson(res, 200, { initialized });
                return;
            }
            if (pathname === '/api/setup/init' && method === 'POST') {
                if (!setupManager || !setupManager.needsSetup()) {
                    repo.writeAuditLog({
                        action: 'setup.init',
                        target: 'already_initialized',
                        result: 'deny',
                        meta: { ip: getClientIp(req) },
                    });
                    sendJson(res, 403, { error: '系统已完成初始化，初始化接口已永久关闭' });
                    return;
                }
                const ip = getClientIp(req);
                const gate = rateLimiter.check(ip, '__setup__');
                if (!gate.allowed) {
                    sendJson(res, 429, { error: `尝试次数过多，请 ${Math.ceil(gate.retryAfterSec / 60)} 分钟后再试` }, { 'Retry-After': String(gate.retryAfterSec) });
                    return;
                }
                const body = await readJsonBody(req);
                const setupCode = typeof body.setupCode === 'string' ? body.setupCode.trim() : '';
                const username = typeof body.username === 'string' ? body.username.trim() : '';
                const password = typeof body.password === 'string' ? body.password : '';
                if (!setupManager.verifyCode(setupCode)) {
                    rateLimiter.recordFailure(ip, '__setup__');
                    repo.writeAuditLog({
                        action: 'setup.init',
                        target: username || 'unknown',
                        result: 'deny',
                        meta: { ip, reason: 'invalid_setup_code' },
                    });
                    sendJson(res, 403, { error: '初始化口令错误' });
                    return;
                }
                if (!username || !/^[a-zA-Z0-9._@-]{2,64}$/.test(username)) {
                    sendJson(res, 400, { error: '用户名格式无效（2-64 位字母、数字、._@-）' });
                    return;
                }
                const weak = validatePasswordStrength(password);
                if (weak) {
                    sendJson(res, 400, { error: weak });
                    return;
                }
                if (repo.getUserRowByUsername(username)) {
                    sendJson(res, 409, { error: `用户名 "${username}" 已存在` });
                    return;
                }
                const adminId = 'u_admin';
                const workspacePath = resolveNewUserWorkspacePath(config, adminId);
                const passwordHash = await hashPassword(password);
                const user = repo.createUser({
                    id: adminId,
                    username,
                    displayName: typeof body.displayName === 'string' ? body.displayName.trim() : username,
                    passwordHash,
                    role: 'admin',
                    workspacePath,
                    dailyTokenLimit: 0,
                    mustChangePassword: false,
                });
                repo.recordUserLogin(user.id);
                setupManager.complete();
                rateLimiter.recordSuccess(ip, '__setup__');
                const cookie = await issueSessionCookieForUser(deps, req, user.id, ip, 'local');
                repo.writeAuditLog({
                    userId: user.id,
                    action: 'setup.init',
                    target: user.username,
                    result: 'allow',
                    meta: { ip },
                });
                const ldapState = isLdapCurrentlyEnabled(deps);
                sendJson(res, 201, {
                    ok: true,
                    user,
                    uiFlags: buildUiFlags(user.role, config.sandboxEnabled, ldapState.enabled),
                }, { 'Set-Cookie': cookie });
                return;
            }
            if (pathname === '/setup' && method === 'GET') {
                const needsSetup = setupManager ? setupManager.needsSetup() : repo.countAdmins() === 0;
                if (!needsSetup) {
                    res.writeHead(302, { Location: '/auth/login', 'Cache-Control': 'no-store' });
                    res.end();
                    return;
                }
                sendHtml(res, 200, renderSetupPageHtml());
                return;
            }
            // ---- 1. Public Auth Endpoints ----
            if (pathname === '/auth/providers' && method === 'GET') {
                const ldapState = isLdapCurrentlyEnabled(deps);
                sendJson(res, 200, {
                    ldapEnabled: ldapState.enabled,
                    allowLocalFallback: ldapState.allowLocalFallback,
                });
                return;
            }
            if (pathname === '/auth/login' && method === 'GET') {
                if (setupManager?.needsSetup()) {
                    res.writeHead(302, { Location: '/setup', 'Cache-Control': 'no-store' });
                    res.end();
                    return;
                }
                const nextUrl = url.searchParams.get('next') ?? '/';
                const ldapState = isLdapCurrentlyEnabled(deps);
                sendHtml(res, 200, renderLoginPageHtml({
                    next: nextUrl,
                    ldapEnabled: ldapState.enabled,
                    allowLocalFallback: ldapState.allowLocalFallback,
                }));
                return;
            }
            if (pathname === '/auth/login' && method === 'POST') {
                const ip = getClientIp(req);
                const body = await readJsonBody(req);
                const username = typeof body.username === 'string' ? body.username.trim() : '';
                const password = typeof body.password === 'string' ? body.password : '';
                const requestedMode = body.authMode === 'local' || body.authMode === 'ldap' ? body.authMode : 'auto';
                if (!username || !password) {
                    sendJson(res, 400, { error: '请输入用户名和密码' });
                    return;
                }
                const gate = rateLimiter.check(ip, username);
                if (!gate.allowed) {
                    repo.writeAuditLog({
                        action: 'auth.login.ratelimit',
                        target: username,
                        result: 'deny',
                        meta: { ip, dimension: gate.dimension, retryAfterSec: gate.retryAfterSec },
                    });
                    sendJson(res, 429, { error: `登录失败次数过多，请 ${Math.ceil(gate.retryAfterSec / 60)} 分钟后再试` }, { 'Retry-After': String(gate.retryAfterSec) });
                    return;
                }
                const ldapState = isLdapCurrentlyEnabled(deps);
                const existingRow = repo.getUserRowByUsername(username);
                const isExistingLocal = existingRow !== undefined && (existingRow.auth_source ?? 'local') === 'local';
                const tryLocalAuth = async () => {
                    if (!existingRow || (existingRow.auth_source ?? 'local') !== 'local') {
                        return { ok: false, reason: 'not_found' };
                    }
                    const pwMatch = await verifyPassword(password, existingRow.password_hash);
                    if (!pwMatch) {
                        return { ok: false, reason: 'bad_password' };
                    }
                    const pubUser = repo.getUserById(existingRow.id);
                    const activeCheck = isUserCurrentlyActive(pubUser);
                    if (!activeCheck.active) {
                        return {
                            ok: false,
                            reason: activeCheck.reason ?? 'disabled',
                            message: activeCheck.reason === 'expired' ? '该账号授权有效期已届满，请联系管理员续期' : '该账号已被禁用',
                        };
                    }
                    return { ok: true, userId: existingRow.id };
                };
                let authenticatedUserId;
                let usedAuthSource = 'local';
                let failureReason = 'bad_credentials';
                let customDenyStatus = 401;
                let customDenyMessage = '用户名或密码错误';
                if (!ldapState.enabled || requestedMode === 'local') {
                    if (ldapState.enabled && !ldapState.allowLocalFallback && existingRow?.role !== 'admin') {
                        sendJson(res, 403, { error: '系统已要求统一通过企业 LDAP 域账号登录' });
                        return;
                    }
                    const localRes = await tryLocalAuth();
                    if (localRes.ok) {
                        authenticatedUserId = localRes.userId;
                        usedAuthSource = 'local';
                    }
                    else {
                        failureReason = localRes.reason;
                        if (localRes.message)
                            customDenyMessage = localRes.message;
                    }
                }
                else if (requestedMode === 'ldap') {
                    if (!deps.ldapService) {
                        sendJson(res, 502, { error: 'LDAP 服务未就绪' });
                        return;
                    }
                    try {
                        const ldapUser = await deps.ldapService.authenticateAndSync(username, password);
                        authenticatedUserId = ldapUser.id;
                        usedAuthSource = 'ldap';
                        deps.onGrantsChanged?.(ldapUser.id);
                    }
                    catch (err) {
                        if (err instanceof LdapAuthError) {
                            failureReason = err.code;
                            customDenyStatus = err.status;
                            customDenyMessage = err.message;
                        }
                        else {
                            failureReason = 'ldap_error';
                            customDenyStatus = 502;
                            customDenyMessage = 'LDAP 认证服务暂不可用';
                        }
                    }
                }
                else {
                    // `auto` hybrid mode when LDAP is enabled:
                    // 1) If username belongs to a local account (e.g. emergency local admin) and local fallback is allowed (or role === 'admin'), verify locally first!
                    if (isExistingLocal && (ldapState.allowLocalFallback || existingRow?.role === 'admin')) {
                        const localRes = await tryLocalAuth();
                        if (localRes.ok) {
                            authenticatedUserId = localRes.userId;
                            usedAuthSource = 'local';
                        }
                        else {
                            failureReason = localRes.reason;
                            if (localRes.message)
                                customDenyMessage = localRes.message;
                        }
                    }
                    else if (deps.ldapService) {
                        try {
                            const ldapUser = await deps.ldapService.authenticateAndSync(username, password);
                            authenticatedUserId = ldapUser.id;
                            usedAuthSource = 'ldap';
                            deps.onGrantsChanged?.(ldapUser.id);
                        }
                        catch (err) {
                            if (err instanceof LdapAuthError) {
                                failureReason = err.code;
                                customDenyStatus = err.status;
                                customDenyMessage = err.message;
                            }
                            else {
                                failureReason = 'ldap_error';
                                customDenyStatus = 502;
                                customDenyMessage = 'LDAP 认证服务暂不可用';
                            }
                        }
                    }
                }
                if (!authenticatedUserId) {
                    // Only count credential mismatches toward brute-force lockout (not upstream 502 timeouts)
                    const decision = customDenyStatus === 502
                        ? { allowed: true, retryAfterSec: 0 }
                        : rateLimiter.recordFailure(ip, username);
                    repo.writeAuditLog({
                        userId: existingRow?.id ?? null,
                        action: 'auth.login',
                        target: username,
                        result: customDenyStatus === 502 ? 'error' : 'deny',
                        meta: { ip, reason: failureReason, mode: requestedMode },
                    });
                    if (!decision.allowed) {
                        sendJson(res, 429, { error: `登录失败次数过多，账号已临时锁定 ${Math.ceil(decision.retryAfterSec / 60)} 分钟` }, { 'Retry-After': String(decision.retryAfterSec) });
                        return;
                    }
                    sendJson(res, customDenyStatus, { error: customDenyMessage });
                    return;
                }
                rateLimiter.recordSuccess(ip, username);
                repo.recordUserLogin(authenticatedUserId);
                const authedUser = repo.getUserById(authenticatedUserId);
                const cookie = await issueSessionCookieForUser(deps, req, authedUser.id, ip, usedAuthSource);
                repo.writeAuditLog({
                    userId: authedUser.id,
                    action: 'auth.login',
                    target: authedUser.username,
                    result: 'allow',
                    meta: { ip, authSource: usedAuthSource },
                });
                sendJson(res, 200, {
                    user: {
                        id: authedUser.id,
                        username: authedUser.username,
                        displayName: authedUser.displayName,
                        authSource: authedUser.authSource,
                        role: authedUser.role,
                        mustChangePassword: authedUser.mustChangePassword,
                    },
                    uiFlags: buildUiFlags(authedUser.role, config.sandboxEnabled, ldapState.enabled),
                }, { 'Set-Cookie': cookie });
                return;
            }
            if (pathname === '/auth/logout' && method === 'POST') {
                const auth = authenticateRequestUser(req, repo, config.cookieName, sessionKey);
                if (auth) {
                    repo.deleteAuthSession(auth.tokenHash);
                    await registry.revokeToken(auth.tokenHash);
                    repo.writeAuditLog({
                        userId: auth.user.id,
                        action: 'auth.logout',
                        target: auth.user.username,
                        result: 'allow',
                    });
                }
                const secure = shouldSetSecureCookie(config.cookieSecure, deps.protocol?.(), req.headers);
                sendJson(res, 200, { ok: true }, { 'Set-Cookie': buildSessionCookie(config.cookieName, '', 0, secure) });
                return;
            }
            if (pathname === '/auth/me' && method === 'GET') {
                const auth = authenticateRequestUser(req, repo, config.cookieName, sessionKey);
                if (!auth) {
                    sendJson(res, 401, { error: '未登录' });
                    return;
                }
                const usage = repo.getDailyTokenUsage(auth.user.id);
                const wsInfo = deps.workspaceService?.getWorkspaceInfo(auth.user.id);
                const effective = repo.resolveEffectivePermissions(auth.user.id, config);
                const sbxStatus = deps.orchestrator?.getUserStatus(auth.user.id) ?? null;
                const ldapState = isLdapCurrentlyEnabled(deps);
                sendJson(res, 200, {
                    user: auth.user,
                    usage,
                    effective: {
                        dailyTokenLimit: effective.dailyTokenLimit,
                        maxSessions: effective.maxSessions,
                        groups: effective.groups.map((g) => ({ id: g.id, name: g.name })),
                        modelCount: effective.modelGrants.length,
                        pluginCount: effective.pluginGrants.length,
                        sandboxPolicy: effective.sandboxPolicy,
                    },
                    sandbox: sbxStatus,
                    workspace: wsInfo ? { id: wsInfo.workspaceId, title: wsInfo.title } : null,
                    maxUploadBytes: config.maxUploadBytes,
                    uiFlags: buildUiFlags(auth.user.role, config.sandboxEnabled, ldapState.enabled),
                });
                return;
            }
            if (pathname === '/auth/password' && method === 'POST') {
                const auth = authenticateRequestUser(req, repo, config.cookieName, sessionKey);
                if (!auth) {
                    sendJson(res, 401, { error: '未登录' });
                    return;
                }
                if (auth.user.authSource === 'ldap') {
                    sendJson(res, 400, { error: '您的账号由企业 LDAP 目录服务统一托管，请前往企业目录系统修改密码' });
                    return;
                }
                const body = await readJsonBody(req);
                const currentPassword = typeof body.currentPassword === 'string' ? body.currentPassword : '';
                const newPassword = typeof body.newPassword === 'string' ? body.newPassword : '';
                const row = repo.getUserRowById(auth.user.id);
                if (!row || !(await verifyPassword(currentPassword, row.password_hash))) {
                    sendJson(res, 400, { error: '当前密码错误' });
                    return;
                }
                const weakMsg = validatePasswordStrength(newPassword);
                if (weakMsg) {
                    sendJson(res, 400, { error: weakMsg });
                    return;
                }
                const nextHash = await hashPassword(newPassword);
                repo.updateUser(auth.user.id, { passwordHash: nextHash, mustChangePassword: false });
                repo.writeAuditLog({
                    userId: auth.user.id,
                    action: 'auth.password.change',
                    target: auth.user.username,
                    result: 'allow',
                });
                sendJson(res, 200, { ok: true });
                return;
            }
            // ---- 2. Authentication Gate for Everything Else ----
            if (isPublicPath(pathname, config.publicPaths)) {
                await next();
                return;
            }
            const auth = authenticateRequestUser(req, repo, config.cookieName, sessionKey);
            if (!auth) {
                if (isApiOrWsPath(pathname) || req.headers.accept?.includes('application/json')) {
                    sendJson(res, 401, { error: 'Unauthorized: authentication required' });
                    return;
                }
                if (setupManager?.needsSetup()) {
                    res.writeHead(302, { Location: '/setup', 'Cache-Control': 'no-store' });
                    res.end();
                    return;
                }
                const nextEncoded = encodeURIComponent(pathname + url.search);
                res.writeHead(302, {
                    Location: `/auth/login?next=${nextEncoded}`,
                    'Cache-Control': 'no-store',
                });
                res.end();
                return;
            }
            // ---- 2.2 Authenticated User Self-Service Endpoints (`/auth/sessions`, `/auth/workspace`) ----
            if (pathname === '/auth/sessions' && method === 'GET') {
                const sessions = repo.listSessionsForUser(auth.user.id, auth.tokenHash);
                sendJson(res, 200, { sessions });
                return;
            }
            const selfSessMatch = /^\/auth\/sessions\/([a-fA-F0-9]{8,64})$/.exec(pathname);
            if (selfSessMatch && method === 'DELETE') {
                const prefix = selfSessMatch[1];
                const deletedHash = repo.deleteSessionByPrefixForUser(auth.user.id, prefix);
                if (!deletedHash) {
                    throw new HttpError(404, '未找到该登录会话');
                }
                await registry.revokeToken(deletedHash);
                repo.writeAuditLog({
                    userId: auth.user.id,
                    action: 'auth.session.revoke',
                    target: prefix,
                    result: 'allow',
                });
                sendJson(res, 200, { ok: true });
                return;
            }
            if (pathname === '/auth/workspace' && method === 'GET') {
                const subPath = url.searchParams.get('path') ?? '';
                const status = deps.orchestrator
                    ? deps.orchestrator.getUserStatus(auth.user.id, true)
                    : null;
                let files = [];
                try {
                    files = listSafeWorkspaceFiles(auth.user.workspacePath, subPath);
                }
                catch (err) {
                    throw new HttpError(400, err instanceof Error ? err.message : '目录读取失败');
                }
                sendJson(res, 200, {
                    subPath,
                    sandbox: status,
                    files,
                });
                return;
            }
            if (pathname === '/auth/workspace/file' && method === 'DELETE') {
                const relPath = url.searchParams.get('path') ?? '';
                if (!relPath)
                    throw new HttpError(400, '缺少 path 参数');
                const effective = repo.resolveEffectivePermissions(auth.user.id, config);
                if (auth.user.role === 'user' && effective.sandboxPolicy.executionMode === 'readonly') {
                    throw new HttpError(403, '当前账号处于只读沙箱策略，禁止删除文件');
                }
                try {
                    const ok = deleteSafeWorkspaceFile(auth.user.workspacePath, relPath);
                    if (!ok)
                        throw new HttpError(404, '文件不存在');
                    deps.orchestrator?.invalidateStorageCache(auth.user.id);
                    repo.writeAuditLog({
                        userId: auth.user.id,
                        action: 'files.delete',
                        target: relPath,
                        result: 'allow',
                    });
                    sendJson(res, 200, { ok: true });
                }
                catch (err) {
                    if (err instanceof HttpError)
                        throw err;
                    throw new HttpError(403, err instanceof Error ? err.message : '删除文件被拒绝');
                }
                return;
            }
            // ---- 2.4 Native DSH Composer Binary Upload Route (`/api/session/uploadFileBinary`) ----
            // DSH's `createSharedFetchHandler` rejects every non-owner (`dsh-user`) on exact
            // `connection.fetch` routes. Intercepting here restores image & file uploads for
            // authenticated regular users (with strict session ACL + per-user workspace mirror)
            // AND enforces the `< maxUploadBytes` cap (default `< 45 MB`) across ALL modes & users.
            if (pathname === SESSION_FILE_UPLOAD_PATH) {
                if (method !== 'POST') {
                    res.writeHead(405, { Allow: 'POST', 'Cache-Control': 'no-store' });
                    res.end();
                    return;
                }
                const rawCt = readHeader(req.headers, 'content-type') ?? '';
                const ct = rawCt.split(';', 1)[0]?.trim().toLowerCase();
                if (ct !== 'application/octet-stream') {
                    sendJson(res, 415, { error: 'content type must be application/octet-stream' });
                    return;
                }
                const sessionId = url.searchParams.get('sessionId')?.trim() ?? '';
                if (!sessionId) {
                    sendJson(res, 400, { error: 'sessionId is required' });
                    return;
                }
                const fileName = url.searchParams.get('name') ?? undefined;
                const imageMediaType = url.searchParams.get('mediaType') ?? undefined;
                const limitLabel = formatUploadLimitMb(config.maxUploadBytes);
                const tooLargeResult = () => ({
                    ok: false,
                    error: {
                        code: 'session/attachment-invalid',
                        message: `上传文件大小必须小于 ${limitLabel}`,
                        details: {
                            reason: imageMediaType ? 'IMAGE_TOO_LARGE' : 'FILE_TOO_LARGE',
                            maxBytes: config.maxUploadBytes,
                        },
                    },
                });
                // Session ACL check for regular users (with safe cwd auto-claim fallback)
                if (auth.user.role === 'user') {
                    let ownerId = repo.getSessionOwner(sessionId);
                    if (!ownerId && deps.resolveSessionCwd && deps.workspaceService) {
                        const cwd = deps.resolveSessionCwd(sessionId);
                        const matched = deps.workspaceService.findUserIdByCwd(cwd);
                        if (matched === auth.user.id) {
                            try {
                                repo.assignSessionOwner(sessionId, auth.user.id);
                                ownerId = auth.user.id;
                                deps.onGrantsChanged?.(auth.user.id);
                            }
                            catch {
                                ownerId = repo.getSessionOwner(sessionId);
                            }
                        }
                    }
                    if (ownerId !== auth.user.id) {
                        repo.writeAuditLog({
                            userId: auth.user.id,
                            action: 'files.session_upload',
                            target: sessionId,
                            result: 'deny',
                            meta: { reason: 'session-acl-mismatch', owner: ownerId ?? null },
                        });
                        sendJson(res, 200, {
                            ok: false,
                            error: {
                                code: 'rbac/session-forbidden',
                                message: '无权向其他用户的会话上传文件',
                                details: {},
                            },
                        });
                        return;
                    }
                }
                // Fast-fail Content-Length check (strict `< config.maxUploadBytes`)
                const rawLen = readHeader(req.headers, 'content-length');
                if (rawLen !== undefined) {
                    const parsedLen = Number(rawLen);
                    if (Number.isFinite(parsedLen) && parsedLen >= config.maxUploadBytes) {
                        repo.writeAuditLog({
                            userId: auth.user.id,
                            action: 'files.session_upload',
                            target: fileName ?? sessionId,
                            result: 'deny',
                            meta: { reason: 'upload-too-large', declaredBytes: parsedLen, maxBytes: config.maxUploadBytes },
                        });
                        req.resume();
                        sendJson(res, 200, tooLargeResult(), { Connection: 'close' });
                        return;
                    }
                }
                const fileUploadsSvc = deps.fileUploads?.();
                if (!fileUploadsSvc) {
                    if (auth.user.role === 'admin') {
                        await next();
                        return;
                    }
                    sendJson(res, 200, {
                        ok: false,
                        error: {
                            code: 'gateway/unavailable',
                            message: '文件上传服务未就绪，请稍后重试',
                            details: {},
                        },
                    });
                    return;
                }
                const abort = new AbortController();
                const onResClose = () => {
                    if (!res.writableEnded)
                        abort.abort();
                };
                res.on?.('close', onResClose);
                let limitHit = false;
                try {
                    const dataStream = boundedRequestChunks(req, config.maxUploadBytes, () => {
                        limitHit = true;
                        abort.abort();
                    });
                    const value = imageMediaType === undefined
                        ? await fileUploadsSvc.uploadStream({
                            sessionId,
                            data: dataStream,
                            signal: abort.signal,
                            ...(fileName === undefined ? {} : { name: fileName }),
                        })
                        : await fileUploadsSvc.uploadImageStream({
                            sessionId,
                            data: dataStream,
                            mediaType: imageMediaType,
                            signal: abort.signal,
                            ...(fileName === undefined ? {} : { name: fileName }),
                        });
                    // Mirror ONLY this user's own uploaded object into their isolated sandbox workspace
                    if (auth.user.role === 'user' && deps.attachmentMirror) {
                        const attSvc = deps.attachments?.();
                        let hostAttachmentPath;
                        let attachmentId = '';
                        let leafName = fileName;
                        if ('file' in value) {
                            attachmentId = value.file.attachmentId;
                            leafName = value.file.name || fileName;
                            try {
                                hostAttachmentPath = attSvc?.fileHostPath?.(value.file);
                            }
                            catch {
                                hostAttachmentPath = undefined;
                            }
                        }
                        else if ('image' in value) {
                            attachmentId = value.image.attachmentId;
                            leafName = value.image.name || fileName;
                            try {
                                hostAttachmentPath = attSvc?.imageHostPath?.(value.image);
                            }
                            catch {
                                hostAttachmentPath = undefined;
                            }
                        }
                        if (hostAttachmentPath && attachmentId) {
                            const effective = repo.resolveEffectivePermissions(auth.user.id, config);
                            const currentStats = deps.orchestrator?.getUserStorage(auth.user.id);
                            const mirrored = deps.attachmentMirror.mirrorFile({
                                userId: auth.user.id,
                                hostAttachmentPath,
                                attachmentId,
                                leafName,
                                workspacePath: auth.user.workspacePath,
                                maxDiskBytes: effective.sandboxPolicy.maxDiskBytes,
                                currentStats,
                            });
                            if (mirrored) {
                                deps.orchestrator?.invalidateStorageCache(auth.user.id);
                            }
                        }
                    }
                    repo.writeAuditLog({
                        userId: auth.user.id,
                        action: 'files.session_upload',
                        target: fileName ?? sessionId,
                        result: 'allow',
                        meta: {
                            sessionId,
                            kind: imageMediaType ? 'image' : 'file',
                            bytes: 'file' in value ? value.file.bytes : value.image.bytes,
                        },
                    });
                    sendJson(res, 200, { ok: true, value });
                }
                catch (err) {
                    const isTooLarge = limitHit ||
                        (typeof err === 'object' && err !== null && err.code === 'UPLOAD_TOO_LARGE');
                    if (isTooLarge) {
                        repo.writeAuditLog({
                            userId: auth.user.id,
                            action: 'files.session_upload',
                            target: fileName ?? sessionId,
                            result: 'deny',
                            meta: { reason: 'upload-too-large', maxBytes: config.maxUploadBytes },
                        });
                        req.resume();
                        sendJson(res, 200, tooLargeResult(), { Connection: 'close' });
                        return;
                    }
                    const e = err;
                    sendJson(res, 200, {
                        ok: false,
                        error: {
                            code: typeof e?.code === 'string' ? e.code : 'gateway/internal',
                            message: err instanceof Error ? err.message : String(err),
                            details: e?.details && typeof e.details === 'object' ? e.details : {},
                        },
                    });
                }
                finally {
                    res.off?.('close', onResClose);
                }
                return;
            }
            // ---- 2.5 Defense-in-Depth HTTP Path Guard for /api/<namespace>/<method> ----
            if (auth.user.role === 'user' && pathname.startsWith('/api/')) {
                const relEndpoint = pathname.slice('/api/'.length);
                const norm = normalizeEndpoint(relEndpoint);
                const ns = norm.split('/')[0] ?? '';
                if (!ALLOWED_METADATA_ACTIONS.has(norm) &&
                    (BLOCKED_NAMESPACES_FOR_USER.includes(ns) ||
                        BLOCKED_ACTIONS_FOR_USER.has(norm) ||
                        /^settings\/(mutate|set|update|patch|write|reset)$/i.test(norm) ||
                        /^workspace\/(create|delete|rename|initializeDefault)$/i.test(norm) ||
                        /^execHosts?\//i.test(norm))) {
                    repo.writeAuditLog({
                        userId: auth.user.id,
                        action: 'rpc.http.block',
                        target: norm,
                        result: 'deny',
                    });
                    sendJson(res, 403, {
                        ok: false,
                        error: {
                            code: 'rbac/forbidden',
                            message: `普通用户无权调用 ${norm}`,
                            details: { status: 403 },
                        },
                    });
                    return;
                }
                if (/^session(Controller)?\/(create|prompt|send|sendMessage)$/i.test(norm)) {
                    const quota = new QuotaGuard(repo).check(auth.user.id);
                    if (!quota.allowed) {
                        repo.writeAuditLog({
                            userId: auth.user.id,
                            action: 'quota.http.block',
                            target: norm,
                            result: 'deny',
                            meta: { used: quota.used, limit: quota.limit },
                        });
                        sendJson(res, 429, {
                            ok: false,
                            error: {
                                code: 'quota/daily-limit-exceeded',
                                message: `已超出今日 Token 配额（${quota.used} / ${quota.limit}）`,
                                details: { status: 429 },
                            },
                        });
                        return;
                    }
                }
            }
            // ---- 3. Controlled File Upload / Download (Per-User Workspace, Quota & Symlink Checked) ----
            if (pathname === '/files/upload' && method === 'POST') {
                const filename = url.searchParams.get('filename') ?? readHeader(req.headers, 'x-file-name') ?? '';
                if (!filename) {
                    sendJson(res, 400, { error: '缺少 filename 参数' });
                    return;
                }
                const effective = repo.resolveEffectivePermissions(auth.user.id, config);
                if (auth.user.role === 'user' && effective.sandboxPolicy.executionMode === 'readonly') {
                    throw new HttpError(403, '当前账号处于只读沙箱策略，禁止上传文件');
                }
                const data = await readBodyBuffer(req, config.maxUploadBytes, true, `上传文件大小必须小于 ${formatUploadLimitMb(config.maxUploadBytes)}`);
                const dest = resolveSafeUploadPath(config, auth.user.id, auth.user.workspacePath, filename);
                // Enforce per-user workspace disk quota before persisting uploaded bytes
                if (auth.user.role === 'user' && effective.sandboxPolicy.maxDiskBytes > 0) {
                    const currentStats = deps.orchestrator
                        ? deps.orchestrator.getUserStorage(auth.user.id)
                        : scanUserStorageStats(resolveUserSandboxDirs({
                            usersDir: config.usersDir,
                            workspacesDir: config.workspacesDir,
                            explicitWorkspacesDir: config.explicitWorkspacesDir,
                            workspaceDirOverride: auth.user.workspacePath,
                        }, auth.user.id));
                    const existingBytes = fs.existsSync(dest) ? fs.lstatSync(dest).size : 0;
                    try {
                        assertWithinDiskQuota(currentStats, Math.max(0, data.length - existingBytes), effective.sandboxPolicy.maxDiskBytes);
                    }
                    catch (qErr) {
                        if (qErr instanceof SandboxDiskQuotaError) {
                            throw new HttpError(413, qErr.message);
                        }
                        throw qErr;
                    }
                }
                fs.writeFileSync(dest, data, { mode: 0o600 });
                deps.orchestrator?.invalidateStorageCache(auth.user.id);
                repo.writeAuditLog({
                    userId: auth.user.id,
                    action: 'files.upload',
                    target: path.basename(dest),
                    result: 'allow',
                    meta: { bytes: data.length },
                });
                sendJson(res, 201, {
                    ok: true,
                    filename: path.basename(dest),
                    containerPath: `/workspace/uploads/${path.basename(dest)}`,
                    size: data.length,
                });
                return;
            }
            if (pathname === '/files/download' && method === 'GET') {
                const relPathParam = url.searchParams.get('path')?.trim();
                const filename = url.searchParams.get('filename')?.trim() ?? '';
                let target;
                if (relPathParam) {
                    try {
                        const resolved = resolveSafeWorkspaceTarget(auth.user.workspacePath, relPathParam);
                        target = resolved.resolvedPath;
                    }
                    catch (err) {
                        throw new HttpError(403, err instanceof Error ? err.message : '文件路径越界');
                    }
                }
                else if (filename) {
                    target = resolveSafeUploadPath(config, auth.user.id, auth.user.workspacePath, filename);
                }
                else {
                    sendJson(res, 400, { error: '缺少 filename 或 path 参数' });
                    return;
                }
                if (!fs.existsSync(target)) {
                    sendJson(res, 404, { error: '文件不存在' });
                    return;
                }
                const st = fs.lstatSync(target);
                if (st.isSymbolicLink() || !st.isFile()) {
                    throw new HttpError(403, '仅允许下载普通文件');
                }
                const buf = fs.readFileSync(target);
                const safeName = encodeURIComponent(path.basename(target));
                res.writeHead(200, {
                    'Content-Type': 'application/octet-stream',
                    'Content-Disposition': `attachment; filename*=UTF-8''${safeName}`,
                    'X-Content-Type-Options': 'nosniff',
                    'Content-Length': buf.length,
                });
                res.end(buf);
                return;
            }
            // ---- 4. Admin Management API (/admin/api/*) ----
            if (pathname.startsWith('/admin/api/')) {
                if (auth.user.role !== 'admin') {
                    repo.writeAuditLog({
                        userId: auth.user.id,
                        action: 'admin.api.block',
                        target: `${method} ${pathname}`,
                        result: 'deny',
                    });
                    sendJson(res, 403, { error: 'Forbidden: admin role required' });
                    return;
                }
                await handleAdminApi(deps, auth.user.id, method, pathname, url, req, res);
                return;
            }
            await next();
        }
        catch (err) {
            if (err instanceof HttpError) {
                sendJson(res, err.status, { error: err.message });
                return;
            }
            sendJson(res, 500, { error: err instanceof Error ? err.message : 'Internal server error' });
        }
    };
}
function escapeCsvCell(value) {
    const str = value === null || value === undefined ? '' : typeof value === 'string' ? value : JSON.stringify(value);
    if (/[",\r\n]/.test(str)) {
        return `"${str.replaceAll('"', '""')}"`;
    }
    return str;
}
async function handleAdminApi(deps, adminUserId, method, pathname, url, req, res) {
    const { config, repo, registry, sandboxManager, orchestrator, sessionKey } = deps;
    // ---- Overview Dashboard KPIs ----
    if (pathname === '/admin/api/overview' && method === 'GET') {
        const today = formatUtcDate();
        const now = Date.now();
        const allUsers = repo.listUsers();
        const ranking = repo.listDailyUsageRanking(today, 10);
        const totalTokensToday = ranking.reduce((sum, r) => sum + r.totalTokens, 0);
        const recentDenies = repo.listAuditLogs({ result: 'deny', limit: 10 });
        const ldapCfg = repo.getPublicLdapConfig(config.ldapDefaults, sessionKey);
        const sbxDiag = orchestrator ? orchestrator.getHostDiagnostics() : null;
        let activeCount = 0;
        let disabledCount = 0;
        let expiredCount = 0;
        let ldapUsersCount = 0;
        let adminCount = 0;
        for (const u of allUsers) {
            if (u.role === 'admin')
                adminCount++;
            if (u.authSource === 'ldap')
                ldapUsersCount++;
            const state = isUserCurrentlyActive(u, now);
            if (state.active)
                activeCount++;
            else if (state.reason === 'expired')
                expiredCount++;
            else
                disabledCount++;
        }
        sendJson(res, 200, {
            date: today,
            users: {
                total: allUsers.length,
                active: activeCount,
                disabled: disabledCount,
                expired: expiredCount,
                ldap: ldapUsersCount,
                local: allUsers.length - ldapUsersCount,
                admins: adminCount,
            },
            activeSessions: repo.countActiveSessions(now),
            roleGroupsCount: repo.listRoleGroups().length,
            ldap: {
                enabled: ldapCfg.enabled,
                url: ldapCfg.url,
                bindStrategy: ldapCfg.bindStrategy,
            },
            usage: {
                totalTokensToday,
                topUsers: ranking.slice(0, 5),
            },
            sandbox: sbxDiag,
            recentDenies,
        });
        return;
    }
    // ---- Users List ----
    if (pathname === '/admin/api/users' && method === 'GET') {
        const today = formatUtcDate();
        const now = Date.now();
        const users = repo.listUsers().map((u) => {
            const effective = repo.resolveEffectivePermissions(u.id, config, now);
            const sbx = orchestrator
                ? orchestrator.getUserStatus(u.id)
                : (sandboxManager?.getStatusSnapshot(u.id) ?? null);
            return {
                ...u,
                usageToday: repo.getDailyTokenUsage(u.id, today),
                modelGrants: repo.listModelGrants(u.id),
                pluginGrants: repo.listPluginGrants(u.id),
                activeSessionCount: repo.listSessionsForUser(u.id, undefined, now).length,
                effective: {
                    isAccountActive: effective.isAccountActive,
                    inactiveReason: effective.inactiveReason,
                    dailyTokenLimit: effective.dailyTokenLimit,
                    maxSessions: effective.maxSessions,
                    groupNames: effective.groups.map((g) => g.name),
                    modelCount: effective.modelGrants.length,
                    pluginCount: effective.pluginGrants.length,
                    sandboxPolicy: effective.sandboxPolicy,
                },
                sandbox: sbx,
            };
        });
        sendJson(res, 200, { users });
        return;
    }
    // ---- Create User ----
    if (pathname === '/admin/api/users' && method === 'POST') {
        const body = await readJsonBody(req);
        const username = typeof body.username === 'string' ? body.username.trim() : '';
        const password = typeof body.password === 'string' ? body.password : '';
        const role = body.role === 'admin' ? 'admin' : 'user';
        if (!username)
            throw new HttpError(400, '用户名不能为空');
        const weak = validatePasswordStrength(password);
        if (weak)
            throw new HttpError(400, weak);
        if (repo.getUserRowByUsername(username)) {
            throw new HttpError(409, `用户名 "${username}" 已存在`);
        }
        const passwordHash = await hashPassword(password);
        const provisionalId = generateNewUserId();
        const workspacePath = resolveNewUserWorkspacePath(config, provisionalId);
        const explicitDefaultPlugins = Array.isArray(body.defaultPlugins);
        let assignedGroupId = null;
        if (role === 'user') {
            if (body.groupId !== undefined) {
                assignedGroupId = body.groupId ? String(body.groupId).trim() : null;
            }
            else if (!explicitDefaultPlugins) {
                assignedGroupId = repo.getDefaultRoleGroup().id;
            }
            if (assignedGroupId && !repo.getRoleGroup(assignedGroupId)) {
                throw new HttpError(400, `指定的权限组 "${assignedGroupId}" 不存在`);
            }
        }
        const user = repo.createUser({
            id: provisionalId,
            username,
            displayName: body.displayName,
            email: body.email,
            passwordHash,
            role,
            groupId: assignedGroupId,
            extraGroupIds: Array.isArray(body.extraGroupIds) ? body.extraGroupIds : [],
            workspacePath,
            dailyTokenLimit: body.dailyTokenLimit ?? 0,
            maxSessions: body.maxSessions ?? 0,
            mustChangePassword: body.mustChangePassword ?? true,
            expiresAt: body.expiresAt ?? null,
            sandboxPolicy: body.sandboxPolicy,
            note: body.note,
        });
        let assignedPlugins = [];
        if (role === 'user') {
            if (explicitDefaultPlugins) {
                const cleaned = body.defaultPlugins
                    .map((id) => String(id).trim())
                    .filter((id) => id.length > 0 && !isHardBlockedPlugin(id));
                repo.replacePluginGrants(user.id, cleaned.map((pluginId) => ({ pluginId, allowedTools: '*' })));
                assignedPlugins = cleaned;
            }
            else if (!assignedGroupId) {
                ensureDefaultPluginGrants(repo, user.id, false);
                assignedPlugins = DEFAULT_BASE_PLUGIN_GRANTS.map((g) => g.pluginId);
            }
            if (deps.workspaceService) {
                await deps.workspaceService.ensureUserWorkspace(user).catch(() => { });
            }
            deps.onGrantsChanged?.(user.id);
        }
        repo.writeAuditLog({
            userId: adminUserId,
            action: 'admin.user.create',
            target: user.id,
            result: 'allow',
            meta: {
                username: user.username,
                role: user.role,
                groupId: user.groupId,
                defaultPluginGrants: assignedPlugins,
            },
        });
        sendJson(res, 201, { user, pluginGrants: repo.listPluginGrants(user.id) });
        return;
    }
    // ---- Batch User Operations ----
    if (pathname === '/admin/api/users/batch' && method === 'POST') {
        const body = await readJsonBody(req);
        const userIds = Array.isArray(body.userIds)
            ? Array.from(new Set(body.userIds.map((s) => String(s).trim()).filter(Boolean)))
            : [];
        if (userIds.length === 0)
            throw new HttpError(400, '请至少选择一个用户');
        const op = body.operation;
        if (!op)
            throw new HttpError(400, '缺少批量操作类型');
        if (op === 'assign-group' && body.groupId && !repo.getRoleGroup(body.groupId)) {
            throw new HttpError(400, `权限组 "${body.groupId}" 不存在`);
        }
        let affected = 0;
        for (const uid of userIds) {
            const u = repo.getUserById(uid);
            if (!u)
                continue;
            if (uid === adminUserId && (op === 'disable' || op === 'kick'))
                continue;
            if (op === 'enable') {
                repo.updateUser(uid, { status: 'active' });
                deps.onGrantsChanged?.(uid);
                affected++;
            }
            else if (op === 'disable') {
                repo.updateUser(uid, { status: 'disabled' });
                repo.deleteSessionsForUser(uid);
                await registry.revokeUser(uid);
                orchestrator?.killUserProcesses(uid);
                if (sandboxManager)
                    await sandboxManager.destroy(uid, false).catch(() => { });
                deps.onGrantsChanged?.(uid);
                affected++;
            }
            else if (op === 'assign-group') {
                if (u.role === 'user') {
                    repo.updateUser(uid, { groupId: body.groupId ?? null });
                    deps.onGrantsChanged?.(uid);
                    affected++;
                }
            }
            else if (op === 'kick') {
                repo.deleteSessionsForUser(uid);
                await registry.revokeUser(uid);
                orchestrator?.killUserProcesses(uid);
                affected++;
            }
            else if (op === 'reset-sandbox') {
                if (orchestrator) {
                    await orchestrator.cleanupUserSandbox(uid, 'tmp_venv');
                }
                else if (sandboxManager) {
                    await sandboxManager.destroy(uid, false).catch(() => { });
                }
                affected++;
            }
        }
        repo.writeAuditLog({
            userId: adminUserId,
            action: `admin.users.batch.${op}`,
            target: `${affected} users`,
            result: 'allow',
            meta: { userIds, groupId: body.groupId ?? null },
        });
        sendJson(res, 200, { ok: true, affected });
        return;
    }
    // ---- Single User Endpoints (/admin/api/users/:id...) ----
    const userMatch = /^\/admin\/api\/users\/([a-zA-Z0-9_-]+)(?:\/([a-z-]+))?$/.exec(pathname);
    if (userMatch) {
        const targetUserId = userMatch[1];
        const subAction = userMatch[2];
        const existing = repo.getUserById(targetUserId);
        if (!existing)
            throw new HttpError(404, '用户不存在');
        if (subAction === 'detail' && method === 'GET') {
            const effective = repo.resolveEffectivePermissions(targetUserId, config);
            const sessions = repo.listSessionsForUser(targetUserId);
            const sandbox = orchestrator
                ? orchestrator.getUserStatus(targetUserId, true)
                : (sandboxManager?.getStatusSnapshot(targetUserId) ?? null);
            sendJson(res, 200, {
                user: existing,
                directModelGrants: repo.listModelGrants(targetUserId),
                directPluginGrants: repo.listPluginGrants(targetUserId),
                effective,
                sessions,
                sandbox,
                usageToday: repo.getDailyTokenUsage(targetUserId),
            });
            return;
        }
        if (!subAction && method === 'PATCH') {
            const body = await readJsonBody(req);
            let passwordHash;
            if (typeof body.resetPassword === 'string' && body.resetPassword.length > 0) {
                if (existing.authSource === 'ldap') {
                    throw new HttpError(400, 'LDAP 域账号密码由企业目录统一托管，无法在本地重置密码');
                }
                const weak = validatePasswordStrength(body.resetPassword);
                if (weak)
                    throw new HttpError(400, weak);
                passwordHash = await hashPassword(body.resetPassword);
            }
            const nextStatus = body.status === 'active' || body.status === 'disabled' ? body.status : undefined;
            const nextRole = body.role === 'admin' || body.role === 'user' ? body.role : undefined;
            if (targetUserId === adminUserId && (nextStatus === 'disabled' || nextRole === 'user')) {
                throw new HttpError(400, '不能禁用或降级当前登录的管理员账号');
            }
            if (body.groupId && !repo.getRoleGroup(body.groupId)) {
                throw new HttpError(400, `权限组 "${body.groupId}" 不存在`);
            }
            const updated = repo.updateUser(targetUserId, {
                displayName: body.displayName,
                email: body.email,
                role: nextRole,
                status: nextStatus,
                groupId: body.groupId,
                extraGroupIds: body.extraGroupIds,
                dailyTokenLimit: body.dailyTokenLimit,
                maxSessions: body.maxSessions,
                expiresAt: body.expiresAt,
                mustChangePassword: body.mustChangePassword ?? (passwordHash ? true : undefined),
                passwordHash,
                sandboxPolicy: body.sandboxPolicy,
                deniedPlugins: body.deniedPlugins,
                note: body.note,
            });
            if (updated && !isUserCurrentlyActive(updated).active) {
                repo.deleteSessionsForUser(targetUserId);
                await registry.revokeUser(targetUserId);
                orchestrator?.killUserProcesses(targetUserId);
                if (sandboxManager) {
                    await sandboxManager.destroy(targetUserId, false).catch(() => { });
                }
            }
            if (updated && updated.role === 'user' && deps.workspaceService) {
                await deps.workspaceService.ensureUserWorkspace(updated).catch(() => { });
            }
            deps.onGrantsChanged?.(targetUserId);
            repo.writeAuditLog({
                userId: adminUserId,
                action: 'admin.user.update',
                target: targetUserId,
                result: 'allow',
                meta: {
                    status: nextStatus,
                    role: nextRole,
                    groupId: body.groupId,
                    passwordReset: Boolean(passwordHash),
                },
            });
            sendJson(res, 200, { user: updated });
            return;
        }
        if (!subAction && method === 'DELETE') {
            if (targetUserId === adminUserId) {
                throw new HttpError(400, '不能删除当前登录的管理员账号');
            }
            const wipeWorkspace = url.searchParams.get('wipeWorkspace') === 'true';
            repo.deleteSessionsForUser(targetUserId);
            await registry.revokeUser(targetUserId);
            if (orchestrator) {
                await orchestrator.cleanupUserSandbox(targetUserId, wipeWorkspace ? 'full_wipe' : 'kill');
            }
            else if (sandboxManager) {
                await sandboxManager.destroy(targetUserId, wipeWorkspace).catch(() => { });
            }
            repo.deleteUser(targetUserId);
            repo.writeAuditLog({
                userId: adminUserId,
                action: 'admin.user.delete',
                target: targetUserId,
                result: 'allow',
                meta: { wipeWorkspace },
            });
            sendJson(res, 200, { ok: true });
            return;
        }
        if (subAction === 'kick' && method === 'POST') {
            const removedDb = repo.deleteSessionsForUser(targetUserId);
            const kickedLive = await registry.revokeUser(targetUserId);
            const killedProcs = orchestrator?.killUserProcesses(targetUserId) ?? 0;
            repo.writeAuditLog({
                userId: adminUserId,
                action: 'admin.user.kick',
                target: targetUserId,
                result: 'allow',
                meta: { removedDb, kickedLive, killedProcs },
            });
            sendJson(res, 200, { ok: true, removedDb, kickedLive, killedProcs });
            return;
        }
        if (subAction === 'reset-sandbox' && method === 'POST') {
            const body = await readJsonBody(req);
            const wipeWorkspace = Boolean(body.wipeWorkspace) || body.mode === 'full_wipe';
            const mode = body.mode === 'kill' ? 'kill' : wipeWorkspace ? 'full_wipe' : 'tmp_venv';
            let killedProcesses = 0;
            if (orchestrator) {
                const resClean = await orchestrator.cleanupUserSandbox(targetUserId, mode);
                killedProcesses = resClean.killedProcesses;
            }
            else if (sandboxManager) {
                await sandboxManager.destroy(targetUserId, wipeWorkspace);
            }
            else {
                const targetUser = repo.getUserById(targetUserId);
                const dirs = resolveUserSandboxDirs({
                    usersDir: config.usersDir,
                    workspacesDir: config.workspacesDir,
                    explicitWorkspacesDir: config.explicitWorkspacesDir,
                    workspaceDirOverride: targetUser?.workspacePath,
                }, targetUserId);
                if (mode !== 'kill') {
                    if (fs.existsSync(dirs.tmpDir))
                        fs.rmSync(dirs.tmpDir, { recursive: true, force: true });
                    if (fs.existsSync(dirs.venvDir))
                        fs.rmSync(dirs.venvDir, { recursive: true, force: true });
                    if (wipeWorkspace && fs.existsSync(dirs.workspaceDir)) {
                        fs.rmSync(dirs.workspaceDir, { recursive: true, force: true });
                    }
                    resolveUserSandboxDirs({
                        usersDir: config.usersDir,
                        workspacesDir: config.workspacesDir,
                        explicitWorkspacesDir: config.explicitWorkspacesDir,
                        workspaceDirOverride: targetUser?.workspacePath,
                    }, targetUserId);
                }
            }
            repo.writeAuditLog({
                userId: adminUserId,
                action: 'admin.sandbox.reset',
                target: targetUserId,
                result: 'allow',
                meta: {
                    mode,
                    wipeWorkspace,
                    killedProcesses,
                    provider: sandboxManager
                        ? config.sandboxRuntime
                        : (deps.sandboxResolver?.getCachedName() ?? config.sandboxProvider),
                },
            });
            sendJson(res, 200, { ok: true, mode, killedProcesses });
            return;
        }
        if (subAction === 'models' && method === 'PUT') {
            const body = await readJsonBody(req);
            const list = Array.isArray(body.grants) ? body.grants : [];
            const grants = repo.replaceModelGrants(targetUserId, list);
            deps.onGrantsChanged?.(targetUserId);
            repo.writeAuditLog({
                userId: adminUserId,
                action: 'admin.grant.models',
                target: targetUserId,
                result: 'allow',
                meta: { count: grants.length },
            });
            sendJson(res, 200, { grants });
            return;
        }
        if (subAction === 'plugins' && method === 'PUT') {
            const body = await readJsonBody(req);
            const list = Array.isArray(body.grants) ? body.grants : [];
            const blocked = list.map((g) => String(g.pluginId ?? '').trim()).filter((id) => isHardBlockedPlugin(id));
            if (blocked.length > 0) {
                repo.writeAuditLog({
                    userId: adminUserId,
                    action: 'admin.grant.plugins.blocked',
                    target: targetUserId,
                    result: 'deny',
                    meta: { blocked },
                });
                throw new HttpError(400, `禁止向普通用户授权系统控制面插件：${blocked.join(', ')}`);
            }
            const grants = repo.replacePluginGrants(targetUserId, list);
            if (Array.isArray(body.deniedPlugins)) {
                repo.updateUser(targetUserId, { deniedPlugins: body.deniedPlugins });
            }
            deps.onGrantsChanged?.(targetUserId);
            repo.writeAuditLog({
                userId: adminUserId,
                action: 'admin.grant.plugins',
                target: targetUserId,
                result: 'allow',
                meta: { count: grants.length },
            });
            sendJson(res, 200, { grants });
            return;
        }
        if (subAction === 'default-grants' && method === 'POST') {
            const body = await readJsonBody(req);
            const presetKey = (body.preset ?? 'minimal');
            if (presetKey === 'minimal' || presetKey === 'sandbox-dev' || presetKey === 'sandbox-full') {
                const catalog = deps.listInstalledPlugins ? await deps.listInstalledPlugins().catch(() => []) : [];
                const presetPlugins = resolvePresetPluginIds(presetKey, catalog);
                repo.replacePluginGrants(targetUserId, presetPlugins.map((pluginId) => ({ pluginId, allowedTools: '*' })));
            }
            else {
                ensureDefaultPluginGrants(repo, targetUserId, true);
            }
            const grants = repo.listPluginGrants(targetUserId);
            deps.onGrantsChanged?.(targetUserId);
            repo.writeAuditLog({
                userId: adminUserId,
                action: 'admin.grant.defaults',
                target: targetUserId,
                result: 'allow',
                meta: { preset: presetKey, plugins: grants.map((g) => g.pluginId) },
            });
            sendJson(res, 200, { grants });
            return;
        }
    }
    // ---- Role Groups CRUD (/admin/api/groups...) ----
    if (pathname === '/admin/api/groups' && method === 'GET') {
        const allUsers = repo.listUsers();
        const groups = repo.listRoleGroups().map((g) => ({
            ...g,
            memberCount: allUsers.filter((u) => u.role === 'user' && (u.groupId === g.id || u.extraGroupIds.includes(g.id))).length,
        }));
        sendJson(res, 200, { groups });
        return;
    }
    if (pathname === '/admin/api/groups' && method === 'POST') {
        const body = await readJsonBody(req);
        if (!body.name?.trim())
            throw new HttpError(400, '权限组名称不能为空');
        const blocked = (body.pluginGrants ?? [])
            .map((p) => String(p.pluginId ?? '').trim())
            .filter((id) => isHardBlockedPlugin(id));
        if (blocked.length > 0) {
            throw new HttpError(400, `禁止在权限组中配置高危控制面插件：${blocked.join(', ')}`);
        }
        const group = repo.createRoleGroup({
            id: body.id,
            name: body.name,
            description: body.description,
            isDefault: body.isDefault,
            dailyTokenLimit: body.dailyTokenLimit,
            maxSessions: body.maxSessions,
            sandboxPolicy: body.sandboxPolicy,
            modelGrants: body.modelGrants,
            pluginGrants: body.pluginGrants ?? DEFAULT_BASE_PLUGIN_GRANTS,
        });
        repo.writeAuditLog({
            userId: adminUserId,
            action: 'admin.group.create',
            target: group.id,
            result: 'allow',
            meta: { name: group.name },
        });
        sendJson(res, 201, { group });
        return;
    }
    const groupMatch = /^\/admin\/api\/groups\/([a-zA-Z0-9_-]+)$/.exec(pathname);
    if (groupMatch) {
        const groupId = groupMatch[1];
        if (method === 'PATCH') {
            const body = await readJsonBody(req);
            if (body.pluginGrants) {
                const blocked = body.pluginGrants
                    .map((p) => String(p.pluginId ?? '').trim())
                    .filter((id) => isHardBlockedPlugin(id));
                if (blocked.length > 0) {
                    throw new HttpError(400, `禁止在权限组中配置高危控制面插件：${blocked.join(', ')}`);
                }
            }
            const updated = repo.updateRoleGroup(groupId, body);
            if (!updated)
                throw new HttpError(404, '权限组不存在');
            deps.onGrantsChanged?.();
            repo.writeAuditLog({
                userId: adminUserId,
                action: 'admin.group.update',
                target: groupId,
                result: 'allow',
                meta: { name: updated.name },
            });
            sendJson(res, 200, { group: updated });
            return;
        }
        if (method === 'DELETE') {
            try {
                const deleted = repo.deleteRoleGroup(groupId);
                if (!deleted)
                    throw new HttpError(404, '权限组不存在');
            }
            catch (err) {
                if (err instanceof HttpError)
                    throw err;
                throw new HttpError(400, err instanceof Error ? err.message : '删除权限组失败');
            }
            deps.onGrantsChanged?.();
            repo.writeAuditLog({
                userId: adminUserId,
                action: 'admin.group.delete',
                target: groupId,
                result: 'allow',
            });
            sendJson(res, 200, { ok: true });
            return;
        }
    }
    // ---- LDAP Configuration & Diagnostic Tester ----
    if (pathname === '/admin/api/ldap/config' && method === 'GET') {
        const ldap = repo.getPublicLdapConfig(config.ldapDefaults, sessionKey);
        sendJson(res, 200, { ldap });
        return;
    }
    if (pathname === '/admin/api/ldap/config' && method === 'PUT') {
        if (!sessionKey || sessionKey.length < 16) {
            throw new HttpError(500, '服务端缺少有效的 sessionKey，无法安全加密存储 LDAP 凭据');
        }
        const body = await readJsonBody(req);
        if (body.url !== undefined) {
            try {
                const u = new URL(body.url.trim());
                if (u.protocol !== 'ldap:' && u.protocol !== 'ldaps:') {
                    throw new Error('bad protocol');
                }
            }
            catch {
                throw new HttpError(400, '无效的 LDAP URL，必须以 ldap:// 或 ldaps:// 开头');
            }
        }
        const saved = repo.saveLdapConfig(body, config.ldapDefaults, sessionKey);
        repo.writeAuditLog({
            userId: adminUserId,
            action: 'admin.ldap.config.save',
            target: saved.url,
            result: 'allow',
            meta: { enabled: saved.enabled, bindStrategy: saved.bindStrategy, autoCreateUser: saved.autoCreateUser },
        });
        sendJson(res, 200, { ldap: saved });
        return;
    }
    if (pathname === '/admin/api/ldap/test' && method === 'POST') {
        if (!deps.ldapService) {
            throw new HttpError(500, 'LDAP 服务实例未挂载');
        }
        const body = await readJsonBody(req);
        const result = await deps.ldapService.testConnection(body.config, {
            testUsername: body.testUsername,
            testPassword: body.testPassword,
        });
        repo.writeAuditLog({
            userId: adminUserId,
            action: 'admin.ldap.test',
            target: body.testUsername?.trim() || body.config?.url || 'connection',
            result: result.ok ? 'allow' : 'error',
            meta: { stage: result.stage, latencyMs: result.latencyMs, message: result.message },
        });
        sendJson(res, 200, { result });
        return;
    }
    // ---- Sandbox Monitor ----
    if (pathname === '/admin/api/sandbox/status' && method === 'GET') {
        const diagnostics = orchestrator ? orchestrator.getHostDiagnostics() : null;
        const users = repo
            .listUsers()
            .filter((u) => u.role === 'user')
            .map((u) => ({
            userId: u.id,
            username: u.username,
            displayName: u.displayName,
            groupId: u.groupId,
            status: u.status,
            sandbox: orchestrator
                ? orchestrator.getUserStatus(u.id, url.searchParams.get('refresh') === 'true')
                : null,
        }));
        sendJson(res, 200, { diagnostics, users });
        return;
    }
    // ---- Catalogs, Usage & Audit ----
    if (pathname === '/admin/api/catalog/plugins' && method === 'GET') {
        const plugins = deps.listInstalledPlugins ? await deps.listInstalledPlugins() : [];
        sendJson(res, 200, { plugins });
        return;
    }
    if (pathname === '/admin/api/catalog/models' && method === 'GET') {
        const models = deps.listCatalogModels ? await deps.listCatalogModels() : [];
        sendJson(res, 200, { models });
        return;
    }
    if (pathname === '/admin/api/usage' && method === 'GET') {
        const date = url.searchParams.get('date') ?? formatUtcDate();
        const ranking = repo.listDailyUsageRanking(date, 200);
        sendJson(res, 200, { date, ranking });
        return;
    }
    if (pathname === '/admin/api/audit' && method === 'GET') {
        const userId = url.searchParams.get('userId') ?? undefined;
        const action = url.searchParams.get('action') ?? undefined;
        const actionPrefix = url.searchParams.get('actionPrefix') ?? undefined;
        const query = url.searchParams.get('query') ?? undefined;
        const rawRes = url.searchParams.get('result');
        const result = rawRes === 'allow' || rawRes === 'deny' || rawRes === 'error' ? rawRes : undefined;
        const limit = Number.parseInt(url.searchParams.get('limit') ?? '100', 10) || 100;
        const offset = Number.parseInt(url.searchParams.get('offset') ?? '0', 10) || 0;
        const logs = repo.listAuditLogs({ userId, action, actionPrefix, result, query, limit, offset });
        sendJson(res, 200, { logs });
        return;
    }
    if (pathname === '/admin/api/audit/export' && method === 'GET') {
        const format = (url.searchParams.get('format') ?? 'csv').toLowerCase();
        const rawRes = url.searchParams.get('result');
        const result = rawRes === 'allow' || rawRes === 'deny' || rawRes === 'error' ? rawRes : undefined;
        const logs = repo.listAuditLogs({
            userId: url.searchParams.get('userId') ?? undefined,
            actionPrefix: url.searchParams.get('actionPrefix') ?? undefined,
            query: url.searchParams.get('query') ?? undefined,
            result,
            limit: 1000,
        });
        const stamp = formatUtcDate();
        if (format === 'json') {
            const payload = JSON.stringify({ exportedAt: Date.now(), count: logs.length, logs }, null, 2);
            res.writeHead(200, {
                'Content-Type': 'application/json; charset=utf-8',
                'Content-Disposition': `attachment; filename="dsh-audit-${stamp}.json"`,
                'X-Content-Type-Options': 'nosniff',
            });
            res.end(payload);
            return;
        }
        const header = 'id,iso_time,user_id,username,action,target,result,meta_json';
        const lines = logs.map((l) => [
            l.id,
            new Date(l.timestamp).toISOString(),
            escapeCsvCell(l.userId ?? ''),
            escapeCsvCell(l.username ?? ''),
            escapeCsvCell(l.action),
            escapeCsvCell(l.target ?? ''),
            escapeCsvCell(l.result),
            escapeCsvCell(l.meta ? JSON.stringify(l.meta) : ''),
        ].join(','));
        const csv = `\uFEFF${[header, ...lines].join('\r\n')}`;
        res.writeHead(200, {
            'Content-Type': 'text/csv; charset=utf-8',
            'Content-Disposition': `attachment; filename="dsh-audit-${stamp}.csv"`,
            'X-Content-Type-Options': 'nosniff',
        });
        res.end(csv);
        return;
    }
    throw new HttpError(404, `Unknown admin endpoint: ${method} ${pathname}`);
}
//# sourceMappingURL=routes.js.map