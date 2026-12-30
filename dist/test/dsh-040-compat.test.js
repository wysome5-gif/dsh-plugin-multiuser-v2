import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { ALWAYS_ALLOWED_BASE_TOOLS, MANDATORY_DENY_TOOLS, } from '../host/guard/agent-guard.js';
import { apply, buildLandlockArgs, classifyPluginRisk, createMultiuserRemoteAccessPolicy, createSandboxToolGuards, evaluateRpcAccess, executeToolInSandbox, extractUsageTokens, hashPassword, inject, MultiuserRepository, QuotaGuard, resolveBwrapCwd, resolveConfig, resolveUserSandboxDirs, SandboxOrchestrator, SandboxProviderResolver, UnsafeLocalSandboxProvider, validateWorkspaceFileRpcArgs, } from '../host/index.js';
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
function makeHostWorkspaceProvider(wsDir) {
    const realWs = fs.realpathSync(wsDir);
    return {
        name: 'unsafe-local',
        workspaceMountPath: undefined,
        async isAvailable() {
            return true;
        },
        async execute(opts) {
            return {
                provider: 'unsafe-local',
                exitCode: 0,
                signal: null,
                stdout: opts.command?.includes('find .') ? '.\n./note.txt\n' : '',
                stderr: '',
                timedOut: false,
                aborted: false,
                durationMs: 1,
                truncatedStdout: false,
                truncatedStderr: false,
            };
        },
        // Keep unused variable referenced cleanly
        ...(realWs ? {} : {}),
    };
}
test('package.json declares DSH 0.4.0-rc.1 manifestVersion and compatibility', () => {
    const pkgPath = path.resolve('package.json');
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
    assert.equal(pkg.version, '0.3.0');
    assert.equal(pkg.dependencies, undefined);
    assert.equal(pkg.dsh?.manifestVersion, 1);
    assert.equal(pkg.engines?.dsh, '>=0.3.0-alpha.1');
    assert.equal(pkg.dsh?.compatibility?.dshReleases?.['0.4.0-rc.1'], 'compatible');
    assert.equal(pkg.dsh?.compatibility?.dshReleases?.['0.3.0-rc.4'], 'compatible');
    assert.equal(pkg.dsh?.compatibility?.dshReleases?.['0.3.0-rc.5'], 'compatible');
});
test('inject declares connection:authentication and apply works with DSH 0.4.0-rc.1 Cordis proxy & session/event token metering', async () => {
    assert.deepEqual(inject, ['connection', 'connection:authentication']);
    assert.equal(inject.includes('connection.authentication'), false);
    const tmp = makeTempDir('dsh-040-apply-');
    const listeners = new Map();
    const disposers = [];
    let registeredProvider;
    const authService = {
        register(provider) {
            registeredProvider = provider;
            return async () => { };
        },
        authenticate() {
            return { rejection: 401 };
        },
    };
    // Simulate Cordis `createTraceable` trap: accessing `connection.authentication`
    // throws unless `'connection:authentication'` is declared in `inject`.
    const connectionProxy = {
        get authentication() {
            if (!inject.includes('connection:authentication')) {
                throw new Error('cannot get property "connection:authentication" without inject');
            }
            return authService;
        },
        rpc: {
            handle: () => async () => { },
            intercept: () => async () => { },
        },
        createPeer: ({ principal }) => makeFakePeer(principal),
    };
    const mockCtx = {
        logger: {
            info() { },
            warn() { },
            error() { },
            debug() { },
        },
        connection: connectionProxy,
        'connection:authentication': authService,
        get(name) {
            if (name === 'connection')
                return this.connection;
            if (name === 'connection:authentication')
                return authService;
            return undefined;
        },
        effect(fn) {
            const cleanup = fn();
            if (cleanup)
                disposers.push(cleanup);
            return async () => {
                if (cleanup)
                    await cleanup();
            };
        },
        inject() { },
        on(event, listener) {
            const list = listeners.get(event) ?? [];
            list.push(listener);
            listeners.set(event, list);
            return () => {
                const cur = listeners.get(event) ?? [];
                const idx = cur.indexOf(listener);
                if (idx >= 0)
                    cur.splice(idx, 1);
            };
        },
    };
    try {
        const dbPath = path.join(tmp, 'auth.db');
        await apply(mockCtx, {
            dataDir: tmp,
            dbPath,
            sandboxEnabled: false,
            failClosed: true,
        });
        assert.ok(registeredProvider, 'auth provider must register via connection.authentication / connection:authentication');
        const repo = new MultiuserRepository(dbPath);
        try {
            const pw = await hashPassword('AlicePass123!');
            repo.createUser({
                id: 'u_alice',
                username: 'alice',
                passwordHash: pw,
                role: 'user',
                workspacePath: path.join(tmp, 'ws', 'u_alice'),
                dailyTokenLimit: 1000,
            });
            repo.assignSessionOwner('sess_040', 'u_alice');
            // Direct usage shape & stream chunk usage shape
            assert.deepEqual(extractUsageTokens({
                usage: { inputTokens: 100, cacheReadTokens: 40, cacheWriteTokens: 10, outputTokens: 50 },
            }), { promptTokens: 150, completionTokens: 50 });
            assert.deepEqual(extractUsageTokens({
                stream: [
                    { type: 'text', text: 'hi' },
                    { type: 'usage', usage: { inputTokens: 20, outputTokens: 15 } },
                ],
            }), { promptTokens: 20, completionTokens: 15 });
            const sessionEventListeners = listeners.get('session/event') ?? [];
            assert.ok(sessionEventListeners.length > 0, 'session/event listener must be registered');
            for (const fn of sessionEventListeners) {
                fn({ id: 'sess_040' }, {
                    type: 'assistant/message',
                    seq: 1,
                    data: {
                        usage: { inputTokens: 100, cacheReadTokens: 40, cacheWriteTokens: 10, outputTokens: 50 },
                    },
                });
                // Duplicate seq must be ignored
                fn({ id: 'sess_040' }, {
                    type: 'assistant/message',
                    seq: 1,
                    data: {
                        usage: { inputTokens: 100, cacheReadTokens: 40, cacheWriteTokens: 10, outputTokens: 50 },
                    },
                });
                // Stream-embedded usage on assistant/attempt
                fn({ id: 'sess_040' }, {
                    type: 'assistant/attempt',
                    seq: 2,
                    data: {
                        stream: [
                            { type: 'chunk', text: 'partial' },
                            { type: 'usage', usage: { inputTokens: 20, outputTokens: 15 } },
                        ],
                    },
                });
            }
            const quota = new QuotaGuard(repo);
            const status = quota.check('u_alice');
            assert.equal(status.used, 235);
        }
        finally {
            repo.close();
        }
    }
    finally {
        for (const d of disposers.reverse()) {
            await d();
        }
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});
test('DSH 0.4.0-rc.1 RBAC policy allows required user actions and blocks admin/host-bypass endpoints & workspace escapes', async () => {
    const tmp = makeTempDir('dsh-040-rbac-');
    const aliceWs = path.join(tmp, 'ws_alice');
    const bobWs = path.join(tmp, 'ws_bob');
    fs.mkdirSync(aliceWs, { recursive: true });
    fs.mkdirSync(bobWs, { recursive: true });
    const aliceInside = path.join(aliceWs, 'docs');
    fs.mkdirSync(aliceInside, { recursive: true });
    const aliceFile = path.join(aliceInside, 'hello.txt');
    const bobFile = path.join(bobWs, 'secret.txt');
    fs.writeFileSync(aliceFile, 'hello alice', 'utf8');
    fs.writeFileSync(bobFile, 'secret bob', 'utf8');
    const symlinkEscape = path.join(aliceWs, 'escape.txt');
    fs.symlinkSync(bobFile, symlinkEscape);
    const repo = new MultiuserRepository(':memory:');
    const quota = new QuotaGuard(repo);
    try {
        const pw = await hashPassword('UserPass123!');
        repo.createUser({ id: 'u_alice', username: 'alice', passwordHash: pw, role: 'user', workspacePath: aliceWs });
        repo.createUser({ id: 'u_bob', username: 'bob', passwordHash: pw, role: 'user', workspacePath: bobWs });
        repo.assignSessionOwner('sess_a', 'u_alice');
        repo.assignSessionOwner('sess_b', 'u_bob');
        const policy = createMultiuserRemoteAccessPolicy(repo, quota);
        const alicePrincipal = { kind: 'dsh-user', userId: 'u_alice', username: 'alice', role: 'user' };
        const bindings = policy.bindings(alicePrincipal);
        const checkPolicy = (action, resource, args) => {
            for (const b of bindings) {
                if (b.resource.kind !== resource.kind || b.resource.id !== resource.id)
                    continue;
                if (!b.role.actions.includes(action))
                    continue;
                if (!b.condition)
                    return { kind: 'allow' };
                return b.condition({ action, resource, args });
            }
            return { kind: 'deny', reason: 'no-allow' };
        };
        // Newly allowed global & session actions
        for (const act of [
            'account/watch',
            'session/searchStream',
            'web/listProviders',
            'event:llm/adapters-updated',
            'agentPresets/label',
            'productAnalytics/report',
            'officeKit/generation',
        ]) {
            assert.equal(checkPolicy(act, { kind: 'global' }).kind, 'allow', `global action ${act} should be allowed`);
        }
        for (const act of [
            'session/searchStream',
            'session/resumeQueue',
            'messageFeedback/put',
            'actionCards/act',
            'readAloud/plan',
            'workspaceFiles/read',
        ]) {
            assert.equal(checkPolicy(act, { kind: 'session', id: 'sess_a' }).kind, 'allow', `own session action ${act} should be allowed`);
            assert.equal(checkPolicy(act, { kind: 'session', id: 'sess_b' }).kind, 'deny', `other session action ${act} must be denied`);
        }
        // Newly blocked 0.4.0-rc.1 namespaces & actions
        const alicePeer = makeFakePeer(alicePrincipal);
        for (const blocked of [
            'terminal/create',
            'connectors/saveServer',
            'connectorAccounts/start',
            'remoteConnection/loginUrl',
            'execHostOption/connect',
            'deviceHub/list',
            'schedule/create',
            'cuaAccess/applications',
            'dynamicCordisRunner/invoke',
            'liveshareShares/create',
            'forgePanel/merge',
            'worktreeUi/requestWorktree',
            'imConnector/create',
            'deepseekChatImport/limits',
            'pluginRegistryProbe/fastest',
            'permissionPresets/set',
            'workspace/updateEnvironment',
            'account/signOut',
            'agentPresets/select',
            'agentTeams/setEnabled',
            'speech/configure',
            'readAloud/configure',
            'settings/replace',
        ]) {
            assert.equal(checkPolicy(blocked, { kind: 'global' }).kind, 'deny', `policy must deny ${blocked}`);
            assert.equal(evaluateRpcAccess({ endpoint: blocked, payload: {}, peer: alicePeer, repo, quotaGuard: quota }).allow, false, `rpc guard must deny ${blocked}`);
        }
        // workspaceFiles/* & officeKit/render path confinement
        assert.equal(checkPolicy('workspaceFiles/read', { kind: 'session', id: 'sess_a' }, { location: { path: aliceFile } }).kind, 'allow');
        assert.equal(checkPolicy('workspaceFiles/readBytes', { kind: 'session', id: 'sess_a' }, { location: { path: 'hello.txt' }, options: { baseFile: path.join(aliceInside, 'other.txt') } }).kind, 'allow');
        assert.equal(checkPolicy('officeKit/render', { kind: 'session', id: 'sess_a' }, { path: aliceFile }).kind, 'allow');
        assert.deepEqual(checkPolicy('workspaceFiles/read', { kind: 'session', id: 'sess_a' }, { location: { path: '/etc/passwd' } }), { kind: 'deny', reason: 'workspace-path-outside-sandbox' });
        assert.deepEqual(checkPolicy('workspaceFiles/read', { kind: 'session', id: 'sess_a' }, { location: { path: bobFile } }), { kind: 'deny', reason: 'workspace-path-outside-sandbox' });
        assert.deepEqual(checkPolicy('workspaceFiles/read', { kind: 'session', id: 'sess_a' }, { location: { path: symlinkEscape } }), { kind: 'deny', reason: 'workspace-path-outside-sandbox' });
        assert.deepEqual(checkPolicy('workspaceFiles/readBytes', { kind: 'session', id: 'sess_a' }, { location: { path: '../../ws_bob/secret.txt' }, options: { baseFile: aliceFile } }), { kind: 'deny', reason: 'workspace-path-outside-sandbox' });
        assert.deepEqual(checkPolicy('workspaceFiles/list', { kind: 'session', id: 'sess_a' }, { location: { hostId: 'ssh-prod', path: aliceWs } }), { kind: 'deny', reason: 'remote-exec-host-forbidden' });
        assert.deepEqual(validateWorkspaceFileRpcArgs('officeKit/render', { path: path.join(aliceWs, '..', 'ws_bob', 'secret.txt') }, aliceWs), { kind: 'deny', reason: 'workspace-path-outside-sandbox' });
        assert.equal(evaluateRpcAccess({
            endpoint: 'workspaceFiles/read',
            payload: { location: { path: '/etc/passwd' } },
            peer: alicePeer,
            repo,
            quotaGuard: quota,
        }).allow, false);
    }
    finally {
        repo.close();
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});
test('DSH 0.4.0-rc.1 tool guards, str_replace_editor, read_image, and session_event_read ACL', async () => {
    for (const denied of [
        'schedule_create',
        'cordis_inspect',
        'cua_run_code',
        'terminal_open',
        'session_send_message',
        'load_workspace_dependencies',
    ]) {
        assert.equal(MANDATORY_DENY_TOOLS.has(denied), true, `${denied} must be mandatory-denied`);
    }
    for (const allowed of ['ask_user_question', 'get_goal', 'create_goal', 'update_goal', 'todo_write']) {
        assert.equal(ALWAYS_ALLOWED_BASE_TOOLS.has(allowed), true, `${allowed} must be allowed base tool`);
    }
    const tmp = makeTempDir('dsh-040-tools-');
    const aliceWs = path.join(tmp, 'ws_alice');
    const bobWs = path.join(tmp, 'ws_bob');
    fs.mkdirSync(aliceWs, { recursive: true });
    fs.mkdirSync(bobWs, { recursive: true });
    const imgInside = path.join(aliceWs, 'ok.png');
    const imgOutside = path.join(bobWs, 'secret.png');
    fs.writeFileSync(imgInside, 'png');
    fs.writeFileSync(imgOutside, 'png');
    const imgSymlink = path.join(aliceWs, 'sym.png');
    fs.symlinkSync(imgOutside, imgSymlink);
    const repo = new MultiuserRepository(':memory:');
    try {
        const pw = await hashPassword('UserPass123!');
        repo.createUser({ id: 'u_alice', username: 'alice', passwordHash: pw, role: 'user', workspacePath: aliceWs });
        repo.createUser({ id: 'u_bob', username: 'bob', passwordHash: pw, role: 'user', workspacePath: bobWs });
        repo.assignSessionOwner('sess_a', 'u_alice');
        repo.assignSessionOwner('sess_b', 'u_bob');
        const config = resolveConfig({ dataDir: tmp, sandboxEnabled: true });
        const provider = makeHostWorkspaceProvider(aliceWs);
        const guards = createSandboxToolGuards({ repo, config });
        const agent = { sessionId: 'sess_a' };
        // str_replace_editor create / view / str_replace / insert returns plain string value
        const createRes = await executeToolInSandbox({
            name: 'str_replace_editor',
            args: { command: 'create', path: path.join(aliceWs, 'note.txt'), file_text: 'line1\ndup\ndup' },
            hostWorkspacePath: aliceWs,
            userId: 'u_alice',
            provider,
        });
        assert.equal(createRes.isError, false);
        assert.equal(typeof createRes.value, 'string');
        const dupFail = await executeToolInSandbox({
            name: 'str_replace_editor',
            args: { command: 'str_replace', path: path.join(aliceWs, 'note.txt'), old_str: 'dup', new_str: 'one' },
            hostWorkspacePath: aliceWs,
            userId: 'u_alice',
            provider,
        });
        assert.equal(dupFail.isError, true);
        assert.equal(dupFail.error?.code, 'EDIT_NOT_UNIQUE');
        const repRes = await executeToolInSandbox({
            name: 'str_replace_editor',
            args: { command: 'str_replace', path: path.join(aliceWs, 'note.txt'), old_str: 'line1', new_str: 'LINE_ONE' },
            hostWorkspacePath: aliceWs,
            userId: 'u_alice',
            provider,
        });
        assert.equal(repRes.isError, false);
        assert.equal(typeof repRes.value, 'string');
        const insRes = await executeToolInSandbox({
            name: 'str_replace_editor',
            args: { command: 'insert', path: path.join(aliceWs, 'note.txt'), insert_line: 1, new_str: 'inserted' },
            hostWorkspacePath: aliceWs,
            userId: 'u_alice',
            provider,
        });
        assert.equal(insRes.isError, false);
        assert.equal(typeof insRes.value, 'string');
        const viewRes = await executeToolInSandbox({
            name: 'str_replace_editor',
            args: { command: 'view', path: path.join(aliceWs, 'note.txt'), view_range: [1, 2] },
            hostWorkspacePath: aliceWs,
            userId: 'u_alice',
            provider,
        });
        assert.equal(viewRes.isError, false);
        assert.equal(typeof viewRes.value, 'string');
        assert.ok(String(viewRes.value).includes('1\tLINE_ONE'));
        assert.ok(String(viewRes.value).includes('2\tinserted'));
        // Escape blocked
        const escapeRes = await executeToolInSandbox({
            name: 'str_replace_editor',
            args: { command: 'view', path: '/etc/passwd' },
            hostWorkspacePath: aliceWs,
            userId: 'u_alice',
            provider,
        });
        assert.equal(escapeRes.isError, true);
        assert.equal(escapeRes.error?.code, 'SANDBOX_ACCESS_DENIED');
        // Readonly allows view, blocks create/str_replace/insert
        const roView = await executeToolInSandbox({
            name: 'str_replace_editor',
            args: { command: 'view', path: path.join(aliceWs, 'note.txt') },
            hostWorkspacePath: aliceWs,
            userId: 'u_alice',
            provider,
            policy: {
                executionMode: 'readonly',
                networkPolicy: 'isolated',
                memoryLimitBytes: 512 * 1024 * 1024,
                maxProcs: 32,
                cpuLimitSec: 30,
                timeoutMs: 30_000,
                maxDiskBytes: 1024 * 1024,
                maxSingleFileBytes: 1024 * 1024,
                maxConcurrentExecs: 2,
                maxOutputBytes: 512 * 1024,
            },
        });
        assert.equal(roView.isError, false);
        const roCreate = await executeToolInSandbox({
            name: 'str_replace_editor',
            args: { command: 'create', path: path.join(aliceWs, 'ro.txt'), file_text: 'x' },
            hostWorkspacePath: aliceWs,
            userId: 'u_alice',
            provider,
            policy: {
                executionMode: 'readonly',
                networkPolicy: 'isolated',
                memoryLimitBytes: 512 * 1024 * 1024,
                maxProcs: 32,
                cpuLimitSec: 30,
                timeoutMs: 30_000,
                maxDiskBytes: 1024 * 1024,
                maxSingleFileBytes: 1024 * 1024,
                maxConcurrentExecs: 2,
                maxOutputBytes: 512 * 1024,
            },
        });
        assert.equal(roCreate.isError, true);
        assert.equal(roCreate.error?.code, 'SANDBOX_READONLY_POLICY');
        // read_image containment in preExecute & aroundExecute
        const okImgPre = await guards.preExecute({ name: 'read_image', arguments: { file_path: imgInside }, agent }, async () => ({ kind: 'allow' }));
        assert.equal(okImgPre.kind, 'allow');
        const badImgPre = await guards.preExecute({ name: 'read_image', arguments: { file_path: imgSymlink }, agent }, async () => ({ kind: 'allow' }));
        assert.equal(badImgPre.kind, 'deny');
        let nextCalled = false;
        const okImgExec = await guards.aroundExecute({ name: 'read_image', arguments: { file_path: imgInside }, agent }, async () => {
            nextCalled = true;
            return { isError: false, value: { ok: true }, content: [{ type: 'text', text: 'ok' }] };
        });
        assert.equal(nextCalled, true);
        assert.equal(okImgExec.isError, false);
        nextCalled = false;
        const badImgExec = await guards.aroundExecute({ name: 'read_image', arguments: { file_path: imgOutside }, agent }, async () => {
            nextCalled = true;
            return { isError: false, value: { ok: true }, content: [{ type: 'text', text: 'ok' }] };
        });
        assert.equal(nextCalled, false);
        assert.equal(badImgExec.isError, true);
        assert.equal(badImgExec.error?.code, 'SANDBOX_ACCESS_DENIED');
        // session_event_read ACL
        const badSessQuery = await guards.preExecute({ name: 'session_event_read', arguments: { session_id: 'sess_b' }, agent }, async () => ({ kind: 'allow' }));
        assert.equal(badSessQuery.kind, 'deny');
        const okSessQuery = await guards.preExecute({ name: 'session_event_read', arguments: { session_id: 'sess_a' }, agent }, async () => ({ kind: 'allow' }));
        assert.equal(okSessQuery.kind, 'allow');
    }
    finally {
        repo.close();
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});
test('DSH 0.4.0-rc.1 plugin risk classification covers system_core, admin_only, and new tool plugins', () => {
    for (const [id, mod] of [
        ['mcp-resources', '@deepseek-ai/dsh-mcp-resources'],
        ['auxiliary-model', '@deepseek-ai/dsh-auxiliary-model'],
        ['action-cards', '@deepseek-ai/dsh-action-cards'],
        ['workspace-changes', '@deepseek-ai/dsh-workspace-changes'],
    ]) {
        const info = classifyPluginRisk({ id, moduleName: mod });
        assert.equal(info.layer, 'system_core', `${id} must be system_core`);
        assert.equal(info.grantable, false);
    }
    for (const id of [
        'schedule',
        'tool-terminal',
        'tool-session-control',
        'device-hub',
        'mcp-account',
        'ui-cua',
        'experimental-liveshare',
        'experimental-forge-bundle',
    ]) {
        const info = classifyPluginRisk({ id });
        assert.equal(info.layer, 'admin_only', `${id} must be admin_only`);
        assert.equal(info.riskLevel, 'forbidden');
        assert.equal(info.grantable, false);
    }
    const editor = classifyPluginRisk({ id: 'tool-str-replace-editor', moduleName: '@deepseek-ai/dsh-tool-str-replace-editor' });
    assert.equal(editor.layer, 'business');
    assert.equal(editor.group, 'sandbox_exec');
    assert.ok(editor.tools.includes('str_replace_editor'));
    const query = classifyPluginRisk({ id: 'tool-session-query', moduleName: '@deepseek-ai/dsh-tool-session-query' });
    assert.equal(query.layer, 'business');
    assert.equal(query.group, 'basic_chat');
    assert.ok(query.tools.includes('session_event_read'));
});
test('migrated v0.1 workspacePath works across SandboxOrchestrator, UnsafeLocal, Landlock, and Bwrap while blocking host escapes', async () => {
    const tmp = makeTempDir('dsh-legacy-ws-');
    const legacyWs = path.join(tmp, 'workspaces', 'u_legacy_v1');
    const outsideDir = path.join(tmp, 'host_secret');
    fs.mkdirSync(legacyWs, { recursive: true });
    fs.mkdirSync(outsideDir, { recursive: true });
    const outsideFile = path.join(outsideDir, 'secret.txt');
    fs.writeFileSync(outsideFile, 'top-secret', 'utf8');
    const existingLegacyFile = path.join(legacyWs, 'legacy.txt');
    fs.writeFileSync(existingLegacyFile, 'from-v1', 'utf8');
    const symlinkToOutside = path.join(legacyWs, 'sym_escape.txt');
    fs.symlinkSync(outsideFile, symlinkToOutside);
    const symlinkDirEscape = path.join(legacyWs, 'sym_dir_escape');
    fs.symlinkSync(outsideDir, symlinkDirEscape);
    const repo = new MultiuserRepository(':memory:');
    try {
        const config = resolveConfig({
            dataDir: tmp,
            sandboxEnabled: true,
            sandboxProvider: 'unsafe-local',
            allowUnsafeLocalExec: true,
        });
        // Explicitly assert we are testing the default v0.2/v0.3 layout (explicitWorkspacesDir === false)
        assert.equal(config.explicitWorkspacesDir, false);
        const pw = await hashPassword('LegacyPass123!');
        repo.createUser({
            id: 'u_legacy_v1',
            username: 'legacyuser',
            passwordHash: pw,
            role: 'user',
            workspacePath: legacyWs,
        });
        repo.assignSessionOwner('sess_legacy', 'u_legacy_v1');
        const unsafeProvider = UnsafeLocalSandboxProvider.fromConfig(config);
        const resolver = SandboxProviderResolver.fromConfig(config);
        const orchestrator = new SandboxOrchestrator({ config, repo, resolver });
        // 1. Orchestrator resolves authoritative legacy workspacePath & counts its files
        const resolvedDirs = orchestrator.resolveUserDirs('u_legacy_v1');
        assert.equal(resolvedDirs.workspaceDir, path.resolve(legacyWs));
        const storage = orchestrator.getUserStorage('u_legacy_v1', true);
        assert.ok(storage.totalBytes >= Buffer.byteLength('from-v1', 'utf8'));
        // 2. bash (pwd), write, read, glob succeed inside legacy v0.1 workspace
        const pwdRes = await executeToolInSandbox({
            name: 'bash',
            args: { command: 'pwd', workdir: legacyWs },
            hostWorkspacePath: legacyWs,
            userId: 'u_legacy_v1',
            provider: unsafeProvider,
            orchestrator,
        });
        assert.equal(pwdRes.isError, false, pwdRes.error?.message);
        assert.equal((pwdRes.value?.stdout?.text ?? '').trim(), fs.realpathSync(legacyWs));
        const writeRes = await executeToolInSandbox({
            name: 'write',
            args: { file_path: path.join(legacyWs, 'created.txt'), content: 'hello-legacy' },
            hostWorkspacePath: legacyWs,
            userId: 'u_legacy_v1',
            provider: unsafeProvider,
            orchestrator,
        });
        assert.equal(writeRes.isError, false, writeRes.error?.message);
        const readRes = await executeToolInSandbox({
            name: 'read',
            args: { file_path: path.join(legacyWs, 'created.txt') },
            hostWorkspacePath: legacyWs,
            userId: 'u_legacy_v1',
            provider: unsafeProvider,
            orchestrator,
        });
        assert.equal(readRes.isError, false, readRes.error?.message);
        assert.ok(readRes.content[0]?.text.includes('hello-legacy'));
        const globRes = await executeToolInSandbox({
            name: 'glob',
            args: { pattern: '*.txt' },
            hostWorkspacePath: legacyWs,
            userId: 'u_legacy_v1',
            provider: unsafeProvider,
            orchestrator,
        });
        assert.equal(globRes.isError, false, globRes.error?.message);
        assert.ok(globRes.content[0]?.text.includes('legacy.txt'));
        assert.ok(globRes.content[0]?.text.includes('created.txt'));
        // 3. Escapes & symlinks outside legacy workspace are strictly blocked
        const etcWorkdir = await executeToolInSandbox({
            name: 'bash',
            args: { command: 'pwd', workdir: '/etc' },
            hostWorkspacePath: legacyWs,
            userId: 'u_legacy_v1',
            provider: unsafeProvider,
            orchestrator,
        });
        assert.equal(etcWorkdir.isError, true);
        assert.equal(etcWorkdir.error?.code, 'SANDBOX_ACCESS_DENIED');
        const etcRead = await executeToolInSandbox({
            name: 'read',
            args: { file_path: '/etc/hostname' },
            hostWorkspacePath: legacyWs,
            userId: 'u_legacy_v1',
            provider: unsafeProvider,
            orchestrator,
        });
        assert.equal(etcRead.isError, true);
        assert.equal(etcRead.error?.code, 'SANDBOX_ACCESS_DENIED');
        const symRead = await executeToolInSandbox({
            name: 'read',
            args: { file_path: symlinkToOutside },
            hostWorkspacePath: legacyWs,
            userId: 'u_legacy_v1',
            provider: unsafeProvider,
            orchestrator,
        });
        assert.equal(symRead.isError, true);
        assert.equal(symRead.error?.code, 'SANDBOX_ACCESS_DENIED');
        const symWorkdir = await unsafeProvider.execute({
            userId: 'u_legacy_v1',
            command: 'pwd',
            cwd: symlinkDirEscape,
            workspaceDirOverride: legacyWs,
        }).then(() => ({ ok: true }), (err) => ({ ok: false, message: String(err) }));
        assert.equal(symWorkdir.ok, false);
        assert.ok(symWorkdir.message.includes('symlink escape denied'));
        // 4. Bwrap cwd normalization accepts legacy workspace & rejects /etc
        assert.equal(resolveBwrapCwd(legacyWs, legacyWs), '/workspace');
        assert.equal(resolveBwrapCwd(path.join(legacyWs, 'sub'), legacyWs), '/workspace/sub');
        assert.throws(() => resolveBwrapCwd('/etc', legacyWs), /access denied outside \/workspace/);
        // 5. Landlock directory resolution & args honor workspaceDirOverride
        const landlockDirs = resolveUserSandboxDirs({
            usersDir: config.usersDir,
            workspacesDir: config.workspacesDir,
            explicitWorkspacesDir: false,
            workspaceDirOverride: legacyWs,
        }, 'u_legacy_v1');
        assert.equal(landlockDirs.workspaceDir, path.resolve(legacyWs));
        const llArgs = buildLandlockArgs({
            workspaceDir: landlockDirs.workspaceDir,
            venvDir: landlockDirs.venvDir,
            tmpDir: landlockDirs.tmpDir,
            argv: ['/bin/sh', '-c', 'pwd'],
        });
        const rwIdx = llArgs.indexOf(path.resolve(legacyWs));
        assert.ok(rwIdx > 0 && llArgs[rwIdx - 1] === '--rw', 'landlock args must mount legacy workspacePath rw');
    }
    finally {
        repo.close();
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});
//# sourceMappingURL=dsh-040-compat.test.js.map