import crypto from 'node:crypto';
import { isUserCurrentlyActive } from '../db/repository.js';
import { ensureUserDirectories } from '../storage/paths.js';
import { escapeLdapDnValue, escapeLdapFilterValue } from './ldap-ber.js';
import { LDAP_RESULT_INVALID_CREDENTIALS, LDAP_RESULT_SIZE_LIMIT_EXCEEDED, LDAP_RESULT_SUCCESS, LdapClient, LdapProtocolError, getEntryAttributeValues, getEntryFirstAttribute, } from './ldap-client.js';
import path from 'node:path';
import fs from 'node:fs';
export class LdapAuthError extends Error {
    code;
    status;
    constructor(message, code, status = 401) {
        super(message);
        this.code = code;
        this.status = status;
        this.name = 'LdapAuthError';
    }
}
/** Extract short CN/RDN value from a full LDAP group DN (e.g. `CN=AI-Devs,OU=Groups,DC=corp` -> `ai-devs`). */
export function extractGroupCn(dnOrName) {
    const trimmed = dnOrName.trim();
    const m = /^(?:cn|ou|uid)=([^,]+)/i.exec(trimmed);
    return (m ? m[1] : trimmed).trim().toLowerCase();
}
/** Match a user's LDAP groups against a configured pattern (supports full DN or short group CN). */
export function matchesLdapGroupPattern(userGroups, pattern) {
    const normPat = pattern.trim().toLowerCase();
    if (!normPat)
        return false;
    const patCn = extractGroupCn(normPat);
    for (const rawGrp of userGroups) {
        const normGrp = rawGrp.trim().toLowerCase();
        if (!normGrp)
            continue;
        if (normGrp === normPat)
            return true;
        const grpCn = extractGroupCn(normGrp);
        if (!normPat.includes('=') && grpCn === patCn)
            return true;
    }
    return false;
}
/** Sanitize an LDAP login identifier into a valid DSH `username` (`[a-zA-Z0-9._@-]{2,64}`). */
export function normalizeLdapUsername(raw) {
    const cleaned = raw.trim().replace(/[^a-zA-Z0-9._@-]/g, '_').slice(0, 64);
    if (cleaned.length < 2) {
        return `ldap_${cleaned || 'user'}`;
    }
    return cleaned;
}
function interpolateFilter(template, vars) {
    return template.replace(/\{\{\s*([a-zA-Z0-9_]+)\s*\}\}/g, (_m, key) => {
        const val = vars[key] ?? '';
        return escapeLdapFilterValue(val);
    });
}
function interpolateDnTemplate(template, username) {
    // Support AD UPN templates like `{{username}}@corp.example.com` as well as RDN templates `uid={{username}},ou=...`
    if (!template.includes('=')) {
        const safeUpnUser = username.trim().replace(/[\0\r\n]/g, '');
        return template.replace(/\{\{\s*username\s*\}\}/g, safeUpnUser);
    }
    return template.replace(/\{\{\s*username\s*\}\}/g, escapeLdapDnValue(username.trim()));
}
/**
 * Evaluate LDAP group memberships against `allowedGroups`, `adminGroups`, and `groupMappings`.
 */
export function evaluateLdapGroupMapping(groups, cfg) {
    if (cfg.allowedGroups.length > 0) {
        const hit = cfg.allowedGroups.some((pat) => matchesLdapGroupPattern(groups, pat));
        if (!hit) {
            return { allowed: false, role: 'user', groupIds: [] };
        }
    }
    let role = 'user';
    if (cfg.adminGroups.some((pat) => matchesLdapGroupPattern(groups, pat))) {
        role = 'admin';
    }
    const matchedGroupIds = [];
    for (const rule of cfg.groupMappings) {
        if (!matchesLdapGroupPattern(groups, rule.ldapGroup))
            continue;
        if (rule.targetRole === 'admin') {
            role = 'admin';
        }
        if (rule.targetGroupId && !matchedGroupIds.includes(rule.targetGroupId)) {
            matchedGroupIds.push(rule.targetGroupId);
        }
    }
    if (matchedGroupIds.length === 0 && cfg.defaultGroupId) {
        matchedGroupIds.push(cfg.defaultGroupId);
    }
    return { allowed: true, role, groupIds: matchedGroupIds };
}
/**
 * Enterprise LDAPv3 / Active Directory / OpenLDAP Authentication & JIT Provisioning Service.
 */
export class LdapAuthService {
    deps;
    clientFactory;
    constructor(deps) {
        this.deps = deps;
        this.clientFactory = deps.clientFactory ?? ((opts) => new LdapClient(opts));
    }
    getActiveConfig() {
        return this.deps.repo.getLdapConfig(this.deps.config.ldapDefaults, this.deps.sessionKey);
    }
    isEnabled() {
        return this.getActiveConfig().enabled;
    }
    createClient(cfg) {
        return this.clientFactory({
            url: cfg.url,
            startTls: cfg.startTls,
            tlsRejectUnauthorized: cfg.tlsRejectUnauthorized,
            caCertPem: cfg.caCertPem,
            timeoutMs: cfg.timeoutMs,
        });
    }
    resolveWorkspaceForNewUser(userId) {
        const { config } = this.deps;
        if (config.explicitWorkspacesDir) {
            const ws = path.join(config.workspacesDir, userId);
            fs.mkdirSync(ws, { recursive: true, mode: 0o700 });
            fs.mkdirSync(path.join(ws, 'uploads'), { recursive: true, mode: 0o700 });
            return ws;
        }
        return ensureUserDirectories(config.usersDir, userId).workspaceDir;
    }
    async resolveGroupsForEntry(client, cfg, entry, canonicalUsername) {
        const groupSet = new Set();
        for (const val of getEntryAttributeValues(entry, cfg.memberOfAttr)) {
            if (val.trim())
                groupSet.add(val.trim());
        }
        // Optional secondary group filter lookup (common on OpenLDAP posixGroup / groupOfNames)
        if (cfg.groupFilter.trim()) {
            const grpBase = cfg.groupBaseDn.trim() || cfg.baseDn.trim();
            if (grpBase) {
                const filter = interpolateFilter(cfg.groupFilter, {
                    dn: entry.dn,
                    username: canonicalUsername,
                });
                const res = await client.search({
                    baseDn: grpBase,
                    scope: 'sub',
                    filter,
                    attributes: ['cn', 'dn'],
                    sizeLimit: 200,
                });
                if (res.done.resultCode === LDAP_RESULT_SUCCESS ||
                    res.done.resultCode === LDAP_RESULT_SIZE_LIMIT_EXCEEDED) {
                    for (const gEntry of res.entries) {
                        if (gEntry.dn)
                            groupSet.add(gEntry.dn);
                        const cn = getEntryFirstAttribute(gEntry, 'cn');
                        if (cn)
                            groupSet.add(cn);
                    }
                }
            }
        }
        return [...groupSet];
    }
    buildIdentityFromEntry(entry, fallbackUsername, extraGroups, cfg) {
        const rawUser = getEntryFirstAttribute(entry, cfg.usernameAttr, 'uid', 'sAMAccountName', 'cn') ||
            fallbackUsername;
        const username = normalizeLdapUsername(rawUser);
        const displayName = getEntryFirstAttribute(entry, cfg.displayNameAttr, 'displayName', 'cn') || username;
        const email = getEntryFirstAttribute(entry, cfg.emailAttr, 'mail', 'userPrincipalName');
        const mapping = evaluateLdapGroupMapping(extraGroups, cfg);
        return {
            dn: entry.dn,
            username,
            displayName,
            email,
            groups: extraGroups,
            mappedRole: mapping.role,
            mappedGroupIds: mapping.groupIds,
        };
    }
    /**
     * Authenticate a user against LDAP and synchronize/provision their DSH account in SQLite.
     */
    async authenticateAndSync(rawUsername, password) {
        const cfg = this.getActiveConfig();
        if (!cfg.enabled) {
            throw new LdapAuthError('LDAP 认证未启用', 'LDAP_DISABLED', 401);
        }
        const loginInput = rawUsername.trim();
        // CRITICAL RFC 4513 §5.1.2 Defense: NEVER allow empty/whitespace password in LDAP Simple Bind!
        if (!loginInput || typeof password !== 'string' || password.length === 0 || password.trim().length === 0) {
            throw new LdapAuthError('请输入有效的域账号和密码', 'LDAP_INVALID_CREDENTIALS', 401);
        }
        let identity;
        if (cfg.bindStrategy === 'direct_dn') {
            if (!cfg.userDnTemplate.trim()) {
                throw new LdapAuthError('LDAP direct_dn 模式缺少 userDnTemplate 配置', 'LDAP_UPSTREAM_ERROR', 502);
            }
            const bindDn = interpolateDnTemplate(cfg.userDnTemplate, loginInput);
            const client = this.createClient(cfg);
            try {
                await client.connect();
                const bindRes = await client.bindSimple(bindDn, password);
                if (bindRes.resultCode === LDAP_RESULT_INVALID_CREDENTIALS) {
                    throw new LdapAuthError('域账号用户名或密码错误', 'LDAP_INVALID_CREDENTIALS', 401);
                }
                if (bindRes.resultCode !== LDAP_RESULT_SUCCESS) {
                    throw new LdapAuthError(`LDAP 绑定失败 (code=${bindRes.resultCode})`, 'LDAP_UPSTREAM_ERROR', 502);
                }
                // Read user attributes after direct bind
                const searchBase = cfg.baseDn.trim() || bindDn;
                const searchFilter = cfg.baseDn.trim()
                    ? interpolateFilter(cfg.userFilter, { username: loginInput })
                    : '(objectClass=*)';
                const searchRes = await client.search({
                    baseDn: searchBase,
                    scope: cfg.baseDn.trim() ? 'sub' : 'base',
                    filter: searchFilter,
                    attributes: [
                        cfg.usernameAttr,
                        cfg.displayNameAttr,
                        cfg.emailAttr,
                        cfg.memberOfAttr,
                        'cn',
                        'uid',
                        'sAMAccountName',
                        'mail',
                    ],
                    sizeLimit: 2,
                });
                const entry = searchRes.entries[0] ?? { dn: bindDn, attributes: {} };
                const groups = await this.resolveGroupsForEntry(client, cfg, entry, loginInput);
                const mapping = evaluateLdapGroupMapping(groups, cfg);
                if (!mapping.allowed) {
                    throw new LdapAuthError('您的域账号不在允许登录的 LDAP 用户组白名单内', 'LDAP_GROUP_FORBIDDEN', 403);
                }
                identity = this.buildIdentityFromEntry(entry, loginInput, groups, cfg);
            }
            catch (err) {
                if (err instanceof LdapAuthError)
                    throw err;
                throw new LdapAuthError(`LDAP 服务认证异常: ${err instanceof Error ? err.message : String(err)}`, 'LDAP_UPSTREAM_ERROR', 502);
            }
            finally {
                await client.unbindAndClose();
            }
        }
        else {
            // Standard Enterprise `search_bind` strategy
            if (!cfg.baseDn.trim()) {
                throw new LdapAuthError('LDAP search_bind 模式缺少 baseDn 配置', 'LDAP_UPSTREAM_ERROR', 502);
            }
            const searchClient = this.createClient(cfg);
            let entry;
            let groups;
            try {
                await searchClient.connect();
                if (cfg.bindDn.trim()) {
                    const svcBind = await searchClient.bindSimple(cfg.bindDn.trim(), cfg.bindPassword ?? '');
                    if (svcBind.resultCode !== LDAP_RESULT_SUCCESS) {
                        throw new LdapAuthError(`LDAP 服务账号绑定失败 (code=${svcBind.resultCode})`, 'LDAP_UPSTREAM_ERROR', 502);
                    }
                }
                const filter = interpolateFilter(cfg.userFilter, { username: loginInput });
                const searchRes = await searchClient.search({
                    baseDn: cfg.baseDn.trim(),
                    scope: 'sub',
                    filter,
                    attributes: [
                        cfg.usernameAttr,
                        cfg.displayNameAttr,
                        cfg.emailAttr,
                        cfg.memberOfAttr,
                        'cn',
                        'uid',
                        'sAMAccountName',
                        'mail',
                    ],
                    sizeLimit: 2,
                });
                if (searchRes.done.resultCode !== LDAP_RESULT_SUCCESS || searchRes.entries.length === 0) {
                    throw new LdapAuthError('域账号用户名或密码错误', 'LDAP_INVALID_CREDENTIALS', 401);
                }
                if (searchRes.entries.length > 1) {
                    throw new LdapAuthError('LDAP 匹配到多个同名条目，请联系管理员检查 userFilter', 'LDAP_INVALID_CREDENTIALS', 401);
                }
                entry = searchRes.entries[0];
                if (!entry.dn) {
                    throw new LdapAuthError('LDAP 用户条目缺少有效 DN', 'LDAP_UPSTREAM_ERROR', 502);
                }
                const rawUser = getEntryFirstAttribute(entry, cfg.usernameAttr, 'uid', 'sAMAccountName', 'cn') ||
                    loginInput;
                groups = await this.resolveGroupsForEntry(searchClient, cfg, entry, rawUser);
            }
            catch (err) {
                if (err instanceof LdapAuthError)
                    throw err;
                throw new LdapAuthError(`LDAP 目录查询异常: ${err instanceof Error ? err.message : String(err)}`, 'LDAP_UPSTREAM_ERROR', 502);
            }
            finally {
                await searchClient.unbindAndClose();
            }
            // Verify end-user password on a dedicated clean LDAP bind session
            const verifyClient = this.createClient(cfg);
            try {
                await verifyClient.connect();
                const userBind = await verifyClient.bindSimple(entry.dn, password);
                if (userBind.resultCode !== LDAP_RESULT_SUCCESS) {
                    throw new LdapAuthError('域账号用户名或密码错误', 'LDAP_INVALID_CREDENTIALS', 401);
                }
            }
            catch (err) {
                if (err instanceof LdapAuthError)
                    throw err;
                throw new LdapAuthError(`LDAP 用户凭据校验异常: ${err instanceof Error ? err.message : String(err)}`, 'LDAP_UPSTREAM_ERROR', 502);
            }
            finally {
                await verifyClient.unbindAndClose();
            }
            const mapping = evaluateLdapGroupMapping(groups, cfg);
            if (!mapping.allowed) {
                throw new LdapAuthError('您的域账号不在允许登录的 LDAP 用户组白名单内', 'LDAP_GROUP_FORBIDDEN', 403);
            }
            identity = this.buildIdentityFromEntry(entry, loginInput, groups, cfg);
        }
        return this.provisionOrSyncLocalRecord(identity, cfg);
    }
    async provisionOrSyncLocalRecord(identity, cfg) {
        const { repo, workspaceService } = this.deps;
        // 1. Match existing account by externalDn first, then by username
        const byDn = repo.getUserRowByExternalDn(identity.dn);
        const byName = repo.getUserRowByUsername(identity.username);
        const existingRow = byDn ?? byName;
        if (existingRow) {
            // Security boundary: NEVER allow an LDAP account to hijack a local account (`auth_source === 'local'`)!
            if ((existingRow.auth_source ?? 'local') !== 'ldap') {
                throw new LdapAuthError(`本地已存在同名账号 "${existingRow.username}"，出于安全策略禁止 LDAP 覆盖本地账号`, 'LDAP_LOCAL_COLLISION', 403);
            }
            const existingUser = repo.getUserById(existingRow.id);
            const activeCheck = isUserCurrentlyActive(existingUser);
            if (!activeCheck.active) {
                throw new LdapAuthError(activeCheck.reason === 'expired' ? '该账号授权有效期已届满' : '该账号已被管理员禁用', 'LDAP_ACCOUNT_INACTIVE', 403);
            }
            const now = Date.now();
            if (cfg.syncAttributesOnLogin) {
                const validGroupIds = identity.mappedGroupIds.filter((gid) => Boolean(repo.getRoleGroup(gid)));
                const primaryGroup = validGroupIds[0] ?? existingUser.groupId ?? repo.getDefaultRoleGroup().id;
                const extraGroups = validGroupIds.slice(1);
                const shouldSyncRole = cfg.adminGroups.length > 0 || cfg.groupMappings.some((m) => m.targetRole === 'admin');
                const updated = repo.updateUser(existingUser.id, {
                    displayName: identity.displayName,
                    email: identity.email,
                    externalDn: identity.dn,
                    ldapGroups: identity.groups,
                    role: shouldSyncRole ? identity.mappedRole : existingUser.role,
                    groupId: primaryGroup,
                    extraGroupIds: extraGroups,
                    lastLoginAt: now,
                });
                return updated ?? existingUser;
            }
            repo.recordUserLogin(existingUser.id, now);
            return repo.getUserById(existingUser.id) ?? existingUser;
        }
        // 2. First-time LDAP login -> JIT Provisioning
        if (!cfg.autoCreateUser) {
            throw new LdapAuthError('系统未开启 LDAP 自动建号，请联系管理员预先开通账号权限', 'LDAP_USER_NOT_PROVISIONED', 403);
        }
        const newUserId = `u_${crypto.randomBytes(8).toString('hex')}`;
        const workspacePath = this.resolveWorkspaceForNewUser(newUserId);
        const validGroupIds = identity.mappedGroupIds.filter((gid) => Boolean(repo.getRoleGroup(gid)));
        const primaryGroup = validGroupIds[0] ?? repo.getDefaultRoleGroup().id;
        const extraGroups = validGroupIds.slice(1);
        const created = repo.createUser({
            id: newUserId,
            username: identity.username,
            displayName: identity.displayName,
            email: identity.email,
            authSource: 'ldap',
            externalDn: identity.dn,
            ldapGroups: identity.groups,
            passwordHash: '!ldap-managed!', // Never matches scrypt verifyPassword()
            role: identity.mappedRole,
            groupId: identity.mappedRole === 'user' ? primaryGroup : null,
            extraGroupIds: identity.mappedRole === 'user' ? extraGroups : [],
            workspacePath,
            mustChangePassword: false,
        });
        repo.recordUserLogin(created.id);
        if (created.role === 'user' && workspaceService) {
            await workspaceService.ensureUserWorkspace(created).catch(() => { });
        }
        return repo.getUserById(created.id) ?? created;
    }
    /**
     * Diagnostic connectivity, Service Bind, User Lookup & optional User Bind tester for the Admin UI.
     */
    async testConnection(partialOverride, options = {}) {
        const t0 = Date.now();
        const stored = this.getActiveConfig();
        const cfg = {
            ...stored,
            ...partialOverride,
            bindPassword: partialOverride?.bindPassword !== undefined && partialOverride.bindPassword !== ''
                ? partialOverride.bindPassword
                : stored.bindPassword,
        };
        const client = this.createClient(cfg);
        let stage = 'connect';
        try {
            await client.connect();
            if (cfg.bindStrategy === 'search_bind' && cfg.bindDn.trim()) {
                stage = 'service_bind';
                const svc = await client.bindSimple(cfg.bindDn.trim(), cfg.bindPassword ?? '');
                if (svc.resultCode !== LDAP_RESULT_SUCCESS) {
                    return {
                        ok: false,
                        latencyMs: Date.now() - t0,
                        stage,
                        message: `服务账号绑定失败 (code=${svc.resultCode}): ${svc.diagnosticMessage || '请检查 bindDn 与 bindPassword'}`,
                    };
                }
            }
            const testUser = options.testUsername?.trim();
            if (!testUser) {
                return {
                    ok: true,
                    latencyMs: Date.now() - t0,
                    stage: 'complete',
                    message: cfg.bindStrategy === 'search_bind' && cfg.bindDn.trim()
                        ? 'LDAP 服务器连接与服务账号绑定验证成功'
                        : 'LDAP 服务器网络连接与协议握手成功',
                };
            }
            let entry;
            if (cfg.bindStrategy === 'direct_dn') {
                const targetDn = interpolateDnTemplate(cfg.userDnTemplate, testUser);
                if (options.testPassword) {
                    stage = 'user_bind';
                    const uBind = await client.bindSimple(targetDn, options.testPassword);
                    if (uBind.resultCode !== LDAP_RESULT_SUCCESS) {
                        return {
                            ok: false,
                            latencyMs: Date.now() - t0,
                            stage,
                            message: `测试用户直接绑定失败 (code=${uBind.resultCode}): ${uBind.diagnosticMessage || '凭据无效'}`,
                        };
                    }
                }
                entry = { dn: targetDn, attributes: {} };
                if (cfg.baseDn.trim()) {
                    stage = 'user_search';
                    const sr = await client.search({
                        baseDn: cfg.baseDn.trim(),
                        scope: 'sub',
                        filter: interpolateFilter(cfg.userFilter, { username: testUser }),
                        attributes: [
                            cfg.usernameAttr,
                            cfg.displayNameAttr,
                            cfg.emailAttr,
                            cfg.memberOfAttr,
                            'cn',
                            'uid',
                            'sAMAccountName',
                            'mail',
                        ],
                        sizeLimit: 2,
                    });
                    if (sr.entries[0])
                        entry = sr.entries[0];
                }
            }
            else {
                stage = 'user_search';
                const sr = await client.search({
                    baseDn: cfg.baseDn.trim(),
                    scope: 'sub',
                    filter: interpolateFilter(cfg.userFilter, { username: testUser }),
                    attributes: [
                        cfg.usernameAttr,
                        cfg.displayNameAttr,
                        cfg.emailAttr,
                        cfg.memberOfAttr,
                        'cn',
                        'uid',
                        'sAMAccountName',
                        'mail',
                    ],
                    sizeLimit: 2,
                });
                if (sr.done.resultCode !== LDAP_RESULT_SUCCESS || sr.entries.length === 0) {
                    return {
                        ok: false,
                        latencyMs: Date.now() - t0,
                        stage,
                        message: `在 Base DN "${cfg.baseDn}" 下未找到匹配用户 "${testUser}"`,
                    };
                }
                entry = sr.entries[0];
            }
            stage = 'group_search';
            const groups = await this.resolveGroupsForEntry(client, cfg, entry, testUser);
            const mapping = evaluateLdapGroupMapping(groups, cfg);
            const resolvedIdentity = this.buildIdentityFromEntry(entry, testUser, groups, cfg);
            if (options.testPassword && cfg.bindStrategy === 'search_bind') {
                stage = 'user_bind';
                const verifyClient = this.createClient(cfg);
                try {
                    await verifyClient.connect();
                    const uBind = await verifyClient.bindSimple(entry.dn, options.testPassword);
                    if (uBind.resultCode !== LDAP_RESULT_SUCCESS) {
                        return {
                            ok: false,
                            latencyMs: Date.now() - t0,
                            stage,
                            message: `已找到用户 DN (${entry.dn})，但密码校验未通过 (code=${uBind.resultCode})`,
                            resolvedIdentity,
                        };
                    }
                }
                finally {
                    await verifyClient.unbindAndClose();
                }
            }
            if (!mapping.allowed) {
                return {
                    ok: false,
                    latencyMs: Date.now() - t0,
                    stage: 'group_search',
                    message: `已找到用户 (${entry.dn})，但其所属 LDAP 组未命中允许登录白名单`,
                    resolvedIdentity,
                };
            }
            return {
                ok: true,
                latencyMs: Date.now() - t0,
                stage: 'complete',
                message: options.testPassword
                    ? `测试用户 "${resolvedIdentity.username}" 查询、密码绑定及权限组映射全部通过`
                    : `测试用户 "${resolvedIdentity.username}" 目录条目与权限组映射解析成功`,
                resolvedIdentity,
            };
        }
        catch (err) {
            const pStage = err instanceof LdapProtocolError && err.stage
                ? err.stage
                : stage;
            return {
                ok: false,
                latencyMs: Date.now() - t0,
                stage: pStage,
                message: err instanceof Error ? err.message : String(err),
            };
        }
        finally {
            await client.unbindAndClose();
        }
    }
}
//# sourceMappingURL=ldap-service.js.map