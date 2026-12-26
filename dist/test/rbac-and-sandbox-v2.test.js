import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { Readable } from 'node:stream';
import test from 'node:test';
import { ActiveSessionRegistry, LdapAuthService, LoginRateLimiter, MultiuserRepository, QuotaGuard, SandboxConcurrencyError, SandboxDiskQuotaError, SandboxOrchestrator, SandboxProviderResolver, applyAgentGuard, buildBwrapArgs, buildLandlockArgs, buildPrlimitArgs, createHttpMiddleware, createSandboxToolGuards, ensureSessionKey, ensureUserDirectories, evaluateRpcAccess, evaluateToolPermission, executeToolInSandbox, hashPassword, parseCookie, resolveConfig, } from '../host/index.js';
function makeTempDir(prefix) {
    return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}
function makeFakePeer(principal) {
    const controller = new AbortController();
    return {
        id: `peer_${Math.random().toString(36).slice(2)}`,
        ctx: {},
        principal,
        interactions: 'answer',
        signal: controller.signal,
        async dispose() {
            controller.abort();
        },
    };
}
/**
 * Dispatch an HTTP request directly into `createHttpMiddleware` in-process
 * without binding any TCP port (runs cleanly in any restricted sandbox).
 */
async function invokeMiddleware(middleware, options) {
    let payloadBuf;
    const reqHeaders = {};
    for (const [k, v] of Object.entries(options.headers ?? {})) {
        reqHeaders[k.toLowerCase()] = v;
    }
    if (options.body === undefined) {
        payloadBuf = Buffer.alloc(0);
    }
    else if (Buffer.isBuffer(options.body)) {
        payloadBuf = options.body;
    }
    else if (typeof options.body === 'string') {
        payloadBuf = Buffer.from(options.body, 'utf8');
    }
    else {
        payloadBuf = Buffer.from(JSON.stringify(options.body), 'utf8');
        reqHeaders['content-type'] ??= 'application/json';
    }
    const reqStream = Readable.from(payloadBuf.length > 0 ? [payloadBuf] : []);
    reqStream.method = options.method ?? 'GET';
    reqStream.url = options.url;
    reqStream.headers = reqHeaders;
    reqStream.socket = {
        remoteAddress: '127.0.0.1',
    };
    let statusCode = 200;
    const resHeaders = {};
    const outChunks = [];
    const fakeRes = {
        writeHead(code, hdrs) {
            statusCode = code;
            if (hdrs) {
                for (const [k, v] of Object.entries(hdrs)) {
                    resHeaders[k.toLowerCase()] = Array.isArray(v) ? v : String(v);
                }
            }
            return this;
        },
        write(chunk) {
            outChunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
            return true;
        },
        end(chunk) {
            if (chunk !== undefined) {
                outChunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
            }
            return this;
        },
    };
    await middleware(reqStream, fakeRes, async () => {
        fakeRes.writeHead(200, { 'content-type': 'text/plain' });
        fakeRes.end('NEXT_PASSTHROUGH');
    });
    const bodyBuffer = Buffer.concat(outChunks);
    const text = bodyBuffer.toString('utf8');
    return {
        status: statusCode,
        headers: resHeaders,
        bodyBuffer,
        text,
        json: () => JSON.parse(text),
    };
}
test('seamless auto-migration from v0.1 SQLite database preserves users & seeds Role Groups', async () => {
    const dir = makeTempDir('dsh-mu-mig-');
    const dbPath = path.join(dir, 'legacy-v01.db');
    // 1. Construct exact v0.1 schema WITHOUT v0.2 columns or tables
    const rawDb = new DatabaseSync(dbPath);
    rawDb.exec(`
    CREATE TABLE users (
      id TEXT PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'active',
      workspace_path TEXT NOT NULL,
      daily_token_limit INTEGER NOT NULL DEFAULT 0,
      must_change_password INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );
    CREATE TABLE auth_sessions (
      token_hash TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      ip_address TEXT,
      user_agent TEXT,
      expires_at INTEGER NOT NULL,
      created_at INTEGER NOT NULL
    );
  `);
    const pwHash = await hashPassword('LegacyPass_2026!');
    rawDb
        .prepare(`INSERT INTO users (id, username, password_hash, role, status, workspace_path, daily_token_limit, must_change_password, created_at, updated_at)
       VALUES ('u_legacy', 'legacy_bob', ?, 'user', 'active', '/tmp/ws/u_legacy', 50000, 0, 1700000000000, 1700000000000)`)
        .run(pwHash);
    rawDb.close();
    // 2. Open with v0.2 MultiuserRepository -> must migrate cleanly without data loss
    const repo = new MultiuserRepository(dbPath);
    try {
        const bob = repo.getUserById('u_legacy');
        assert.ok(bob);
        assert.equal(bob.username, 'legacy_bob');
        assert.equal(bob.displayName, 'legacy_bob');
        assert.equal(bob.authSource, 'local');
        assert.equal(bob.dailyTokenLimit, 50000);
        const groups = repo.listRoleGroups();
        assert.ok(groups.some((g) => g.id === 'grp_standard' && g.isDefault));
        assert.ok(groups.some((g) => g.id === 'grp_developer'));
        assert.ok(groups.some((g) => g.id === 'grp_readonly'));
    }
    finally {
        repo.close();
        fs.rmSync(dir, { recursive: true, force: true });
    }
});
test('Role Groups inheritance, per-user deniedPlugins, account expiry & session concurrency eviction', async () => {
    const repo = new MultiuserRepository(':memory:');
    const quota = new QuotaGuard(repo);
    const config = resolveConfig({ sandboxEnabled: true });
    try {
        // Configure grp_developer with wildcard deepseek provider
        repo.updateRoleGroup('grp_developer', {
            dailyTokenLimit: 100_000,
            maxSessions: 2,
            modelGrants: [{ providerId: 'deepseek-official', modelId: '*', isDefault: false }],
        });
        const pw = await hashPassword('DevPass_2026!');
        const dev = repo.createUser({
            id: 'u_dev1',
            username: 'dev1',
            passwordHash: pw,
            role: 'user',
            groupId: 'grp_developer',
            workspacePath: '/tmp/ws/u_dev1',
            deniedPlugins: ['tool-web'], // Explicitly block tool-web even though grp_developer grants it!
        });
        // 1. Inherits model grant from grp_developer
        assert.equal(repo.hasModelGrant(dev.id, 'deepseek-official', 'deepseek-reasoner'), true);
        assert.equal(repo.hasModelGrant(dev.id, 'openai', 'gpt-4.1'), false);
        // 2. Inherits tool-bash from grp_developer, while tool-web is blocked by deniedPlugins
        assert.equal(evaluateToolPermission({ name: 'web_search', pluginId: 'tool-web' }, dev.id, repo, false).allowed, false);
        assert.equal(evaluateToolPermission({ name: 'skill', pluginId: 'include:tool-skill' }, dev.id, repo, false).allowed, true);
        // 3. applyAgentGuard normalizes include:* on skills too
        const removedSkills = [];
        repo.assignSessionOwner('sess_dev1', dev.id);
        await applyAgentGuard({
            sessionId: 'sess_dev1',
            skills: {
                list: () => [
                    { name: 'allowed_skill', pluginId: 'include:tool-skill' },
                    { name: 'denied_web_skill', pluginId: 'tool-web' },
                ],
                unregister: (s) => removedSkills.push(s),
            },
        }, { repo, sandboxEnabled: true, config });
        assert.deepEqual(removedSkills, ['denied_web_skill']);
        // 4. Inherits 100,000 daily token quota from grp_developer
        assert.equal(quota.check(dev.id).limit, 100_000);
        // 5. Concurrent session limit (maxSessions = 2) evicts oldest sessions
        const expFuture = Date.now() + 3600_000;
        repo.createAuthSession({ tokenHash: 'hash_111111111111', userId: dev.id, expiresAt: expFuture });
        await new Promise((r) => setTimeout(r, 5));
        repo.createAuthSession({ tokenHash: 'hash_222222222222', userId: dev.id, expiresAt: expFuture });
        await new Promise((r) => setTimeout(r, 5));
        repo.createAuthSession({ tokenHash: 'hash_333333333333', userId: dev.id, expiresAt: expFuture });
        const evicted = repo.enforceMaxSessionsForUser(dev.id, 2);
        assert.deepEqual(evicted, ['hash_111111111111']);
        assert.equal(repo.getActiveSessionWithUser('hash_111111111111'), undefined);
        assert.ok(repo.getActiveSessionWithUser('hash_333333333333'));
        // 6. Account expiration immediately blocks sessions, quota, and RPC evaluation
        repo.updateUser(dev.id, { expiresAt: Date.now() - 1000 });
        assert.equal(repo.getActiveSessionWithUser('hash_333333333333'), undefined);
        assert.equal(quota.check(dev.id).allowed, false);
        const devPeer = makeFakePeer({ kind: 'dsh-user', userId: dev.id, username: 'dev1', role: 'user' });
        const rpcVerdict = evaluateRpcAccess({
            endpoint: 'session/get',
            payload: { sessionId: 'sess_dev1' },
            peer: devPeer,
            repo,
            quotaGuard: quota,
        });
        assert.equal(rpcVerdict.allow, false);
        assert.equal(rpcVerdict.code, 'auth/account-expired');
    }
    finally {
        repo.close();
    }
});
test('SandboxOrchestrator: >512KB non-truncating edit, disk quota, readonly policy, concurrency & live process kill', async () => {
    const tmpDir = makeTempDir('dsh-mu-orch-');
    const config = resolveConfig({
        dataDir: tmpDir,
        sandboxEnabled: true,
        sandboxMaxDiskBytes: 2 * 1024 * 1024, // 2 MiB disk quota for test
        sandboxMaxSingleFileBytes: 1024 * 1024,
        sandboxMaxConcurrentPerUser: 1,
    });
    const repo = new MultiuserRepository(config.dbPath);
    // Mock provider that supports abortable long commands
    const mockProvider = {
        name: 'bwrap',
        workspaceMountPath: '/workspace',
        isAvailable: async () => true,
        execute: async (opts) => {
            if (opts.command === 'sleep_long') {
                await new Promise((resolve) => {
                    if (opts.signal?.aborted) {
                        resolve();
                        return;
                    }
                    const t = setTimeout(resolve, 10_000);
                    opts.signal?.addEventListener('abort', () => {
                        clearTimeout(t);
                        resolve();
                    }, { once: true });
                });
                return {
                    exitCode: opts.signal?.aborted ? 130 : 0,
                    signal: opts.signal?.aborted ? 'SIGKILL' : null,
                    stdout: '',
                    stderr: opts.signal?.aborted ? 'killed' : '',
                    timedOut: false,
                    aborted: Boolean(opts.signal?.aborted),
                    truncatedStdout: false,
                    truncatedStderr: false,
                    provider: 'bwrap',
                };
            }
            return {
                exitCode: 0,
                signal: null,
                stdout: 'ok\n',
                stderr: '',
                timedOut: false,
                aborted: false,
                truncatedStdout: false,
                truncatedStderr: false,
                provider: 'bwrap',
            };
        },
    };
    const resolver = new SandboxProviderResolver({
        preference: 'bwrap',
        allowUnsafeLocalExec: false,
        candidates: { bwrap: mockProvider },
    });
    const orchestrator = new SandboxOrchestrator({ config, repo, resolver });
    try {
        const dirs = ensureUserDirectories(config.usersDir, 'u_alice');
        const alice = repo.createUser({
            id: 'u_alice',
            username: 'alice',
            passwordHash: 'hash',
            role: 'user',
            workspacePath: dirs.workspaceDir,
            sandboxPolicy: {
                executionMode: 'enabled',
                maxDiskMb: 2, // 2 MiB
                maxConcurrentExecs: 1,
            },
        });
        repo.assignSessionOwner('s_alice', alice.id);
        // 1. prlimit --fsize & --nofile args verification
        const prArgs = buildPrlimitArgs({
            memoryLimitBytes: 512 * 1024 * 1024,
            maxProcs: 32,
            cpuLimitSec: 10,
            maxSingleFileBytes: 64 * 1024 * 1024,
            maxOpenFiles: 256,
        });
        assert.ok(prArgs.includes(`--fsize=${64 * 1024 * 1024}`));
        assert.ok(prArgs.includes('--nofile=256'));
        // 2. Readonly bwrap / landlock mount flag verification
        const roBwrap = buildBwrapArgs({
            workspaceDir: dirs.workspaceDir,
            venvDir: dirs.venvDir,
            readOnlyWorkspace: true,
            allowNetwork: true,
            proxyUrl: 'http://proxy.internal:3128',
            argv: ['ls'],
        });
        assert.ok(roBwrap.join(' ').includes(`--ro-bind ${path.resolve(dirs.workspaceDir)} /workspace`));
        assert.ok(roBwrap.join(' ').includes('--setenv HTTP_PROXY http://proxy.internal:3128'));
        const roLandlock = buildLandlockArgs({
            workspaceDir: dirs.workspaceDir,
            venvDir: dirs.venvDir,
            tmpDir: dirs.tmpDir,
            readOnlyWorkspace: true,
            argv: ['ls'],
        });
        assert.ok(roLandlock.join(' ').includes(`--ro ${path.resolve(dirs.workspaceDir)}`));
        // 3. Large file (> 700 KB, exceeding 512 KB stdout cap!) write + edit + read WITHOUT silent truncation!
        const policy = orchestrator.resolveEffectivePolicy(alice.id);
        const largeBody = `${'A'.repeat(700 * 1024)}\nMARKER_TARGET\n${'Z'.repeat(50 * 1024)}`;
        const writeRes = await executeToolInSandbox({
            name: 'write',
            args: { file_path: '/workspace/big.txt', content: largeBody },
            userId: alice.id,
            hostWorkspacePath: dirs.workspaceDir,
            provider: mockProvider,
            orchestrator,
            policy,
        });
        assert.equal(writeRes.isError, false);
        const editRes = await executeToolInSandbox({
            name: 'edit',
            args: {
                file_path: '/workspace/big.txt',
                old_string: 'MARKER_TARGET',
                new_string: 'MARKER_REPLACED_SAFELY',
            },
            userId: alice.id,
            hostWorkspacePath: dirs.workspaceDir,
            provider: mockProvider,
            orchestrator,
            policy,
        });
        assert.equal(editRes.isError, false);
        const diskContent = fs.readFileSync(path.join(dirs.workspaceDir, 'big.txt'), 'utf8');
        assert.equal(diskContent.length, largeBody.length + ('MARKER_REPLACED_SAFELY'.length - 'MARKER_TARGET'.length));
        assert.ok(diskContent.endsWith('Z'.repeat(50 * 1024)), 'tail after 512KB MUST NOT be truncated!');
        // 4. Disk quota enforcement blocks writing 1.6 MiB more (total > 2 MiB)
        const overWrite = await executeToolInSandbox({
            name: 'write',
            args: { file_path: '/workspace/too_big.bin', content: 'X'.repeat(1600 * 1024) },
            userId: alice.id,
            hostWorkspacePath: dirs.workspaceDir,
            provider: mockProvider,
            orchestrator,
            policy,
        });
        assert.equal(overWrite.isError, true);
        assert.equal(overWrite.error?.code, 'SANDBOX_DISK_QUOTA_EXCEEDED');
        // 5. Readonly policy blocks write/edit in preExecute & executeToolInSandbox
        repo.updateUser(alice.id, { sandboxPolicy: { executionMode: 'readonly', maxDiskMb: 2 } });
        const guards = createSandboxToolGuards({ repo, config, orchestrator, sandboxResolver: resolver });
        const roPre = await guards.preExecute({ name: 'write', arguments: { file_path: 'a.txt', content: '1' }, agent: { sessionId: 's_alice' } }, async () => ({ kind: 'allow' }));
        assert.equal(roPre.kind, 'deny');
        repo.updateUser(alice.id, { sandboxPolicy: { executionMode: 'enabled', maxDiskMb: 2, maxConcurrentExecs: 1 } });
        // 6. Per-user concurrency cap & instant live process kill
        const inflight = orchestrator.executeForUser(alice.id, { command: 'sleep_long' });
        await new Promise((r) => setTimeout(r, 15));
        assert.equal(orchestrator.getUserStatus(alice.id).activeExecutions, 1);
        await assert.rejects(() => orchestrator.executeForUser(alice.id, { command: 'echo second' }), (err) => err instanceof SandboxConcurrencyError);
        const killedCount = orchestrator.killUserProcesses(alice.id);
        assert.equal(killedCount, 1);
        const finished = await inflight;
        assert.equal(finished.aborted, true);
        assert.equal(orchestrator.getUserStatus(alice.id).activeExecutions, 0);
        // Ensure SandboxDiskQuotaError class export works
        assert.ok(new SandboxDiskQuotaError(100, 50).code === 'SANDBOX_DISK_QUOTA_EXCEEDED');
    }
    finally {
        repo.close();
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});
test('v0.2 HTTP APIs (in-process): setup, Admin Overview, Role Groups, Batch Users, Workspace Self-Service & Audit CSV Export', async () => {
    const tmpDir = makeTempDir('dsh-mu-api-v2-');
    const config = resolveConfig({
        dataDir: tmpDir,
        cookieSecure: 'false',
        sandboxEnabled: true,
        allowUnsafeLocalExec: true,
    });
    const sessionKey = ensureSessionKey(config.dataDir).key;
    const repo = new MultiuserRepository(config.dbPath);
    const rateLimiter = new LoginRateLimiter();
    const registry = new ActiveSessionRegistry();
    const resolver = SandboxProviderResolver.fromConfig(config);
    const orchestrator = new SandboxOrchestrator({ config, repo, resolver });
    const ldapService = new LdapAuthService({ config, repo, sessionKey });
    const adminPw = await hashPassword('AdminStrong!2026');
    const userPw = await hashPassword('AliceStrong!2026');
    repo.createUser({
        id: 'u_admin',
        username: 'admin',
        displayName: '系统管理员',
        passwordHash: adminPw,
        role: 'admin',
        workspacePath: ensureUserDirectories(config.usersDir, 'u_admin').workspaceDir,
    });
    repo.createUser({
        id: 'u_alice',
        username: 'alice',
        displayName: 'Alice',
        passwordHash: userPw,
        role: 'user',
        groupId: 'grp_standard',
        workspacePath: ensureUserDirectories(config.usersDir, 'u_alice').workspaceDir,
    });
    const middleware = createHttpMiddleware({
        config,
        repo,
        rateLimiter,
        registry,
        sessionKey,
        ldapService,
        orchestrator,
        sandboxResolver: resolver,
        protocol: () => 'http:',
    });
    try {
        // 1. Login as admin
        const adminLogin = await invokeMiddleware(middleware, {
            method: 'POST',
            url: '/auth/login',
            body: { username: 'admin', password: 'AdminStrong!2026' },
        });
        assert.equal(adminLogin.status, 200);
        const adminCookie = `dsh_session=${parseCookie(String(adminLogin.headers['set-cookie']).split(';')[0], 'dsh_session')}`;
        // 2. GET /admin/api/overview
        const overview = await invokeMiddleware(middleware, {
            url: '/admin/api/overview',
            headers: { cookie: adminCookie },
        });
        assert.equal(overview.status, 200);
        const ovData = overview.json();
        assert.equal(ovData.users.total, 2);
        assert.equal(ovData.roleGroupsCount, 3);
        // 3. Role Groups CRUD
        const createGrp = await invokeMiddleware(middleware, {
            method: 'POST',
            url: '/admin/api/groups',
            headers: { cookie: adminCookie },
            body: {
                name: 'AI 算法组',
                dailyTokenLimit: 500_000,
                modelGrants: [{ providerId: 'deepseek-official', modelId: 'deepseek-reasoner', isDefault: true }],
                pluginGrants: [{ pluginId: 'tool-todo', allowedTools: '*' }],
            },
        });
        assert.equal(createGrp.status, 201);
        const newGroupId = createGrp.json().group.id;
        // 4. Batch assign alice to new group
        const batchRes = await invokeMiddleware(middleware, {
            method: 'POST',
            url: '/admin/api/users/batch',
            headers: { cookie: adminCookie },
            body: {
                userIds: ['u_alice'],
                operation: 'assign-group',
                groupId: newGroupId,
            },
        });
        assert.equal(batchRes.status, 200);
        assert.equal(repo.getUserById('u_alice')?.groupId, newGroupId);
        assert.equal(repo.hasModelGrant('u_alice', 'deepseek-official', 'deepseek-reasoner'), true);
        // 5. Alice login, self-service upload, workspace listing, session list & download
        const aliceLogin = await invokeMiddleware(middleware, {
            method: 'POST',
            url: '/auth/login',
            body: { username: 'alice', password: 'AliceStrong!2026' },
        });
        assert.equal(aliceLogin.status, 200);
        const aliceCookie = `dsh_session=${parseCookie(String(aliceLogin.headers['set-cookie']).split(';')[0], 'dsh_session')}`;
        const up = await invokeMiddleware(middleware, {
            method: 'POST',
            url: '/files/upload?filename=report.md',
            headers: { cookie: aliceCookie },
            body: '# Sandbox Report\nAll clean!',
        });
        assert.equal(up.status, 201);
        const wsRes = await invokeMiddleware(middleware, {
            url: '/auth/workspace?path=uploads',
            headers: { cookie: aliceCookie },
        });
        assert.equal(wsRes.status, 200);
        const wsFiles = wsRes.json().files;
        assert.equal(wsFiles[0]?.name, 'report.md');
        const dlByPath = await invokeMiddleware(middleware, {
            url: '/files/download?path=uploads/report.md',
            headers: { cookie: aliceCookie },
        });
        assert.equal(dlByPath.status, 200);
        assert.equal(dlByPath.text, '# Sandbox Report\nAll clean!');
        const mySessions = await invokeMiddleware(middleware, {
            url: '/auth/sessions',
            headers: { cookie: aliceCookie },
        });
        assert.equal(mySessions.status, 200);
        assert.equal(mySessions.json().sessions[0]?.isCurrent, true);
        // 6. Admin Sandbox Monitor & Audit CSV Export
        const sbxMon = await invokeMiddleware(middleware, {
            url: '/admin/api/sandbox/status?refresh=true',
            headers: { cookie: adminCookie },
        });
        assert.equal(sbxMon.status, 200);
        assert.equal(sbxMon.json().users.length, 1);
        const csvExp = await invokeMiddleware(middleware, {
            url: '/admin/api/audit/export?format=csv',
            headers: { cookie: adminCookie },
        });
        assert.equal(csvExp.status, 200);
        assert.match(csvExp.text, /id,iso_time,user_id,username,action,target,result,meta_json/);
        assert.match(csvExp.text, /admin\.group\.create/);
    }
    finally {
        repo.close();
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});
//# sourceMappingURL=rbac-and-sandbox-v2.test.js.map