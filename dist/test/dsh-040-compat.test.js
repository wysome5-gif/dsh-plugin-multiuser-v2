import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import test from 'node:test';
import { ALWAYS_ALLOWED_BASE_TOOLS, MANDATORY_DENY_TOOLS, } from '../host/guard/agent-guard.js';
import { ActiveSessionRegistry, ALLOWED_USER_AGENT_PRESETS, apply, buildLandlockArgs, classifyPluginRisk, createHttpMiddleware, createMultiuserRemoteAccessPolicy, createSandboxToolGuards, DEFAULT_CODING_AGENT_PREFIX, DEFAULT_MAX_UPLOAD_BYTES, DEFAULT_TASK_MODE_PROMPT, ensureSessionKey, ensureUserDirectories, evaluateRpcAccess, executeToolInSandbox, extractUsageTokens, hashPassword, inject, installTaskModePrompt, isTaskModeSession, LoginRateLimiter, MultiuserRepository, parseCookie, projectAgentPresetLabel, projectAgentPresetRoster, QuotaGuard, resolveBwrapCwd, resolveConfig, resolveUserSandboxDirs, rewriteTaskModeAssembly, SandboxOrchestrator, SandboxProviderResolver, SESSION_FILE_UPLOAD_PATH, TASK_MODE_PERSONA_PREFIX, TASK_MODE_PROMPT_ORDER, TASK_MODE_PROMPT_SECTION_NAME, UnsafeLocalSandboxProvider, UserAttachmentMirror, validateWorkspaceFileRpcArgs, } from '../host/index.js';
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
            'agentTeams/setEnabled',
            'speech/configure',
            'readAloud/configure',
            'settings/replace',
        ]) {
            assert.equal(checkPolicy(blocked, { kind: 'global' }).kind, 'deny', `policy must deny ${blocked}`);
            assert.equal(evaluateRpcAccess({ endpoint: blocked, payload: {}, peer: alicePeer, repo, quotaGuard: quota }).allow, false, `rpc guard must deny ${blocked}`);
        }
        // agentPresets/select: allowed on own session ONLY for `standard` (`任务模式`)
        assert.deepEqual([...ALLOWED_USER_AGENT_PRESETS], ['standard']);
        assert.equal(checkPolicy('agentPresets/select', { kind: 'session', id: 'sess_a' }, { agentPreset: 'standard' }).kind, 'allow', 'own session should allow preset standard');
        assert.equal(checkPolicy('agentPresets/select', { kind: 'session', id: 'sess_b' }, { agentPreset: 'standard' }).kind, 'deny', 'other user session must deny preset standard');
        assert.equal(evaluateRpcAccess({
            endpoint: 'agentPresets/select',
            payload: { sessionId: 'sess_a', agentPreset: 'standard' },
            peer: alicePeer,
            repo,
            quotaGuard: quota,
        }).allow, true);
        assert.equal(checkPolicy('session/create', { kind: 'global' }, { request: { agentPreset: 'standard' } }).kind, 'allow');
        for (const badPreset of ['chat', 'ptc', 'minimal', 'cordis', 'custom-mode']) {
            assert.deepEqual(checkPolicy('agentPresets/select', { kind: 'session', id: 'sess_a' }, { agentPreset: badPreset }), { kind: 'deny', reason: 'agent-preset-not-allowed' });
            assert.deepEqual(checkPolicy('session/create', { kind: 'global' }, { request: { agentPreset: badPreset } }), { kind: 'deny', reason: 'agent-preset-not-allowed' });
            assert.equal(evaluateRpcAccess({
                endpoint: 'agentPresets/select',
                payload: { sessionId: 'sess_a', agentPreset: badPreset },
                peer: alicePeer,
                repo,
                quotaGuard: quota,
            }).allow, false);
            assert.equal(evaluateRpcAccess({
                endpoint: 'session/create',
                payload: { request: { agentPreset: badPreset } },
                peer: alicePeer,
                repo,
                quotaGuard: quota,
            }).allow, false);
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
test('projectAgentPresetRoster and projectAgentPresetLabel rename standard -> 任务模式 and restrict regular users', () => {
    const fullRoster = {
        presets: [
            { id: 'standard', isDefault: false, order: 1 },
            { id: 'chat', isDefault: false, order: 2 },
            { id: 'ptc', isDefault: true, order: 3 },
            { id: 'minimal', isDefault: false, order: 4 },
            { id: 'cordis', isDefault: false, order: 5 },
            { id: 'custom-team', isDefault: false, order: 6 },
        ],
    };
    // Regular user: ONLY [standard], renamed to 任务模式, default = true
    const userRoster = projectAgentPresetRoster(fullRoster, true);
    assert.deepEqual(userRoster.presets.map((p) => p.id), ['standard']);
    assert.equal(userRoster.presets[0]?.name, '任务模式');
    assert.equal(userRoster.presets[0]?.isDefault, true);
    assert.ok(userRoster.presets[0]?.description?.includes('不主动外连服务或修改配置'));
    // Admin: keeps all presets, with standard renamed to 任务模式
    const adminRoster = projectAgentPresetRoster(fullRoster, false);
    assert.equal(adminRoster.presets.length, 6);
    assert.equal(adminRoster.presets.find((p) => p.id === 'standard')?.name, '任务模式');
    assert.equal(adminRoster.presets.find((p) => p.id === 'ptc')?.isDefault, true);
    // Header label rename
    const stdLabel = { id: 'standard' };
    assert.equal(projectAgentPresetLabel(stdLabel)?.name, '任务模式');
    assert.equal(projectAgentPresetLabel({ id: 'chat', name: '聊天模式' })?.name, '聊天模式');
    assert.equal(projectAgentPresetLabel(null), null);
});
test('Task Mode system prompt injects guidance and rewrites coding-agent persona for Task Mode sessions only', async () => {
    // Default prompt covers all required behavioral rules
    assert.ok(DEFAULT_TASK_MODE_PROMPT.includes('技能与官方文档优先'));
    assert.ok(DEFAULT_TASK_MODE_PROMPT.includes('禁止未经要求探测本机或沙箱宿主机环境'));
    assert.ok(DEFAULT_TASK_MODE_PROMPT.includes('禁止未经要求翻找历史文件或目标主机连接信息'));
    assert.ok(DEFAULT_TASK_MODE_PROMPT.includes('不主动尝试连接任何外部服务'));
    assert.ok(DEFAULT_TASK_MODE_PROMPT.includes('不主动修改任何配置文件'));
    // Config override via option and env var
    assert.equal(resolveConfig().taskModePrompt, DEFAULT_TASK_MODE_PROMPT);
    assert.equal(resolveConfig({ taskModePrompt: '自定义任务提示词' }).taskModePrompt, '自定义任务提示词');
    assert.equal(resolveConfig({}, { DSH_TASK_MODE_PROMPT: '来自环境变量的任务提示词' }).taskModePrompt, '来自环境变量的任务提示词');
    const repo = new MultiuserRepository(':memory:');
    try {
        const pw = await hashPassword('Pass1234!');
        repo.createUser({ id: 'u_admin', username: 'admin', passwordHash: pw, role: 'admin', workspacePath: '/tmp/admin' });
        repo.createUser({ id: 'u_alice', username: 'alice', passwordHash: pw, role: 'user', workspacePath: '/tmp/alice' });
        repo.assignSessionOwner('sess_user', 'u_alice');
        repo.assignSessionOwner('sess_admin_std', 'u_admin');
        repo.assignSessionOwner('sess_admin_cordis', 'u_admin');
        repo.assignSessionOwner('sess_admin_ptc', 'u_admin');
        repo.assignSessionOwner('sess_admin_default', 'u_admin');
        const presetMap = {
            sess_user: 'chat', // Even if an old session recorded `chat`, regular users still get Task Mode policy
            sess_admin_std: 'standard',
            sess_admin_cordis: 'cordis',
            sess_admin_ptc: 'ptc',
            sess_admin_default: null,
        };
        const fakeAgentPresets = {
            defaultId: 'standard',
            presetForSession: (s) => presetMap[s.id ?? ''] ?? null,
        };
        // Direct isTaskModeSession checks
        assert.equal(isTaskModeSession({ session: { id: 'sess_user' }, repo, agentPresets: fakeAgentPresets }), true);
        assert.equal(isTaskModeSession({ session: { id: 'sess_admin_std' }, repo, agentPresets: fakeAgentPresets }), true);
        assert.equal(isTaskModeSession({ session: { id: 'sess_admin_default' }, repo, agentPresets: fakeAgentPresets }), true);
        assert.equal(isTaskModeSession({ session: { id: 'sess_admin_cordis' }, repo, agentPresets: fakeAgentPresets }), false);
        assert.equal(isTaskModeSession({ session: { id: 'sess_admin_ptc' }, repo, agentPresets: fakeAgentPresets }), false);
        // Direct rewriteTaskModeAssembly check
        const codingAssembly = {
            sections: [{ name: 'deployment:persona-prefix', order: 0, text: DEFAULT_CODING_AGENT_PREFIX }],
        };
        const rewritten = rewriteTaskModeAssembly(codingAssembly, true);
        assert.equal(rewritten.sections[0]?.text, TASK_MODE_PERSONA_PREFIX);
        const untouched = rewriteTaskModeAssembly(codingAssembly, false);
        assert.equal(untouched.sections[0]?.text, DEFAULT_CODING_AGENT_PREFIX);
        // Full installTaskModePrompt wiring test against mock Cordis context
        let registeredSection;
        let assembleListener;
        const systemPromptSvc = {
            section(def) {
                registeredSection = def;
                return () => {
                    registeredSection = undefined;
                };
            },
        };
        const mockCtx = {
            logger: { info() { }, warn() { }, error() { }, debug() { } },
            get(name) {
                if (name === 'systemPrompt')
                    return systemPromptSvc;
                if (name === 'agentPresets')
                    return fakeAgentPresets;
                return undefined;
            },
            effect() {
                return async () => { };
            },
            inject(deps, fn) {
                if (deps.includes('systemPrompt')) {
                    void fn(mockCtx);
                }
            },
            on(event, listener) {
                if (event === 'system-prompt/assemble') {
                    assembleListener = listener;
                }
                return () => { };
            },
        };
        const cfg = resolveConfig({ dataDir: os.tmpdir(), dbPath: ':memory:' });
        installTaskModePrompt(mockCtx, { config: cfg, repo });
        assert.ok(registeredSection);
        assert.equal(registeredSection.name, TASK_MODE_PROMPT_SECTION_NAME);
        assert.equal(registeredSection.order, TASK_MODE_PROMPT_ORDER);
        assert.equal(registeredSection.interpolate, false);
        assert.equal(registeredSection.text({ session: { id: 'sess_user' } }), DEFAULT_TASK_MODE_PROMPT);
        assert.equal(registeredSection.text({ session: { id: 'sess_admin_std' } }), DEFAULT_TASK_MODE_PROMPT);
        assert.equal(registeredSection.text({ session: { id: 'sess_admin_default' } }), DEFAULT_TASK_MODE_PROMPT);
        assert.equal(registeredSection.text({ session: { id: 'sess_admin_cordis' } }), '');
        assert.equal(registeredSection.text({ session: { id: 'sess_admin_ptc' } }), '');
        assert.ok(assembleListener);
        const userAssembly = {
            sections: [{ name: 'deployment:persona-prefix', order: 0, text: DEFAULT_CODING_AGENT_PREFIX }],
        };
        const userOut = await assembleListener(userAssembly, { session: { id: 'sess_user' } }, async () => userAssembly);
        assert.equal(userOut.sections[0]?.text, TASK_MODE_PERSONA_PREFIX);
        const cordisAssembly = {
            sections: [{ name: 'deployment:persona-prefix', order: 0, text: DEFAULT_CODING_AGENT_PREFIX }],
        };
        const cordisOut = await assembleListener(cordisAssembly, { session: { id: 'sess_admin_cordis' } }, async () => cordisAssembly);
        assert.equal(cordisOut.sections[0]?.text, DEFAULT_CODING_AGENT_PREFIX);
    }
    finally {
        repo.close();
    }
});
async function dispatchHttp(middleware, opts) {
    const hdrs = {};
    for (const [k, v] of Object.entries(opts.headers ?? {}))
        hdrs[k.toLowerCase()] = v;
    let chunks = [];
    if (opts.chunks) {
        chunks = opts.chunks;
    }
    else if (Buffer.isBuffer(opts.body)) {
        chunks = opts.body.length > 0 ? [opts.body] : [];
    }
    else if (typeof opts.body === 'string') {
        chunks = opts.body.length > 0 ? [Buffer.from(opts.body, 'utf8')] : [];
    }
    else if (opts.body !== undefined) {
        chunks = [Buffer.from(JSON.stringify(opts.body), 'utf8')];
        hdrs['content-type'] ??= 'application/json';
    }
    const req = Readable.from(chunks);
    req.method = opts.method ?? 'GET';
    req.url = opts.url;
    req.headers = hdrs;
    req.socket = { remoteAddress: '127.0.0.1' };
    let statusCode = 200;
    const resHeaders = {};
    const out = [];
    const resObj = {
        writableEnded: false,
        on() {
            return this;
        },
        off() {
            return this;
        },
        writeHead(code, h) {
            statusCode = code;
            if (h) {
                for (const [k, v] of Object.entries(h)) {
                    resHeaders[k.toLowerCase()] = Array.isArray(v) ? v : String(v);
                }
            }
            return this;
        },
        write(c) {
            out.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
            return true;
        },
        end(c) {
            if (c !== undefined)
                out.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
            this.writableEnded = true;
            return this;
        },
    };
    const res = resObj;
    await middleware(req, res, async () => {
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.end('NEXT_PASSTHROUGH');
    });
    const text = Buffer.concat(out).toString('utf8');
    return { status: statusCode, headers: resHeaders, text, json: () => JSON.parse(text) };
}
test('uploadFileBinary route restores regular-user image/file uploads, enforces strict < 45MB cap for ALL roles, and mirrors safely per-user', async () => {
    // Default cap is strictly 45 MiB
    assert.equal(DEFAULT_MAX_UPLOAD_BYTES, 45 * 1024 * 1024);
    assert.equal(resolveConfig().maxUploadBytes, 45 * 1024 * 1024);
    const tmp = makeTempDir('dsh-upload-v3-');
    const testCap = 1024; // 1 KiB for fast exact boundary tests
    const config = resolveConfig({
        dataDir: tmp,
        cookieSecure: 'false',
        sandboxEnabled: true,
        allowUnsafeLocalExec: true,
        maxUploadBytes: testCap,
    });
    const sessionKey = ensureSessionKey(config.dataDir).key;
    const repo = new MultiuserRepository(config.dbPath);
    const quota = new QuotaGuard(repo);
    const rateLimiter = new LoginRateLimiter();
    const registry = new ActiveSessionRegistry();
    const attachmentMirror = new UserAttachmentMirror();
    const storeRoot = path.join(tmp, 'attachments', 'v1');
    fs.mkdirSync(path.join(storeRoot, 'files'), { recursive: true });
    fs.mkdirSync(path.join(storeRoot, 'images'), { recursive: true });
    const storedFiles = new Map();
    const storedImages = new Map();
    const fakeFileUploads = {
        async uploadStream(req) {
            const bufs = [];
            for await (const c of req.data)
                bufs.push(Buffer.from(c));
            const raw = Buffer.concat(bufs);
            const digest = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
            const dir = path.join(storeRoot, 'files', digest);
            fs.mkdirSync(dir, { recursive: true });
            const leaf = req.name ?? 'file.txt';
            const hostPath = path.join(dir, leaf);
            fs.writeFileSync(hostPath, raw);
            storedFiles.set(`sha256:${digest}`, hostPath);
            return {
                receiptId: 'rcpt-file-1',
                file: { attachmentId: `sha256:${digest}`, name: leaf, bytes: raw.byteLength },
            };
        },
        async uploadImageStream(req) {
            const bufs = [];
            for await (const c of req.data)
                bufs.push(Buffer.from(c));
            const raw = Buffer.concat(bufs);
            const digest = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
            const hostPath = path.join(storeRoot, 'images', `${digest}.png`);
            fs.writeFileSync(hostPath, raw);
            storedImages.set(`sha256:${digest}`, hostPath);
            return {
                receiptId: 'rcpt-img-1',
                image: {
                    attachmentId: `sha256:${digest}`,
                    mediaType: req.mediaType,
                    bytes: raw.byteLength,
                    width: 10,
                    height: 10,
                    ...(req.name ? { name: req.name } : {}),
                },
            };
        },
    };
    const fakeAttachments = {
        fileHostPath: (ref) => storedFiles.get(ref.attachmentId),
        imageHostPath: (ref) => storedImages.get(ref.attachmentId),
    };
    const adminWs = ensureUserDirectories(config.usersDir, 'u_admin').workspaceDir;
    const aliceWs = ensureUserDirectories(config.usersDir, 'u_alice').workspaceDir;
    const bobWs = ensureUserDirectories(config.usersDir, 'u_bob').workspaceDir;
    const adminPw = await hashPassword('AdminStrong!2026');
    const userPw = await hashPassword('AliceStrong!2026');
    repo.createUser({ id: 'u_admin', username: 'admin', passwordHash: adminPw, role: 'admin', workspacePath: adminWs });
    repo.createUser({ id: 'u_alice', username: 'alice', passwordHash: userPw, role: 'user', workspacePath: aliceWs });
    repo.createUser({ id: 'u_bob', username: 'bob', passwordHash: userPw, role: 'user', workspacePath: bobWs });
    repo.assignSessionOwner('sess_alice', 'u_alice');
    repo.assignSessionOwner('sess_bob', 'u_bob');
    const middleware = createHttpMiddleware({
        config,
        repo,
        rateLimiter,
        registry,
        sessionKey,
        attachmentMirror,
        fileUploads: () => fakeFileUploads,
        attachments: () => fakeAttachments,
        protocol: () => 'http:',
    });
    try {
        const aliceLogin = await dispatchHttp(middleware, {
            method: 'POST',
            url: '/auth/login',
            body: { username: 'alice', password: 'AliceStrong!2026' },
        });
        const aliceCookie = `dsh_session=${parseCookie(String(aliceLogin.headers['set-cookie']).split(';')[0], 'dsh_session')}`;
        const adminLogin = await dispatchHttp(middleware, {
            method: 'POST',
            url: '/auth/login',
            body: { username: 'admin', password: 'AdminStrong!2026' },
        });
        const adminCookie = `dsh_session=${parseCookie(String(adminLogin.headers['set-cookie']).split(';')[0], 'dsh_session')}`;
        // 1. Regular user uploads a normal file to own session -> 200 ok + mirrored to aliceWs
        const upFile = await dispatchHttp(middleware, {
            method: 'POST',
            url: `${SESSION_FILE_UPLOAD_PATH}?sessionId=sess_alice&name=doc.txt`,
            headers: { cookie: aliceCookie, 'content-type': 'application/octet-stream' },
            body: Buffer.from('hello attachment content'),
        });
        assert.equal(upFile.status, 200);
        assert.equal(upFile.json().ok, true);
        assert.equal(upFile.json().value.receiptId, 'rcpt-file-1');
        const mirroredFile = path.join(aliceWs, 'uploads', '_attachments', 'aaaaaaaaaaaaaaaa', 'doc.txt');
        assert.equal(fs.readFileSync(mirroredFile, 'utf8'), 'hello attachment content');
        // 2. Regular user uploads a normal image to own session -> 200 ok + mirrored to aliceWs
        const upImg = await dispatchHttp(middleware, {
            method: 'POST',
            url: `${SESSION_FILE_UPLOAD_PATH}?sessionId=sess_alice&name=pic.png&mediaType=image/png`,
            headers: { cookie: aliceCookie, 'content-type': 'application/octet-stream' },
            body: Buffer.from('fake-png-bytes'),
        });
        assert.equal(upImg.status, 200);
        assert.equal(upImg.json().ok, true);
        assert.equal(upImg.json().value.receiptId, 'rcpt-img-1');
        const mirroredImg = path.join(aliceWs, 'uploads', '_attachments', 'bbbbbbbbbbbbbbbb', 'pic.png');
        assert.equal(fs.existsSync(mirroredImg), true);
        // 3. Regular user CANNOT upload to Bob's session
        const upOther = await dispatchHttp(middleware, {
            method: 'POST',
            url: `${SESSION_FILE_UPLOAD_PATH}?sessionId=sess_bob&name=hack.txt`,
            headers: { cookie: aliceCookie, 'content-type': 'application/octet-stream' },
            body: Buffer.from('nope'),
        });
        assert.equal(upOther.status, 200);
        assert.equal(upOther.json().ok, false);
        assert.equal(upOther.json().error.code, 'rbac/session-forbidden');
        // 4. Exact-limit (>= testCap) rejected for BOTH regular user AND admin (via Content-Length AND streaming chunks)
        const exactLimitBuf = Buffer.alloc(testCap, 0x41);
        const aliceOver = await dispatchHttp(middleware, {
            method: 'POST',
            url: `${SESSION_FILE_UPLOAD_PATH}?sessionId=sess_alice&name=big.bin`,
            headers: {
                cookie: aliceCookie,
                'content-type': 'application/octet-stream',
                'content-length': String(exactLimitBuf.byteLength),
            },
            body: exactLimitBuf,
        });
        assert.equal(aliceOver.status, 200);
        assert.equal(aliceOver.json().ok, false);
        assert.equal(aliceOver.json().error.code, 'session/attachment-invalid');
        assert.equal(aliceOver.json().error.details.reason, 'FILE_TOO_LARGE');
        const adminOverStream = await dispatchHttp(middleware, {
            method: 'POST',
            url: `${SESSION_FILE_UPLOAD_PATH}?sessionId=sess_admin&name=big.png&mediaType=image/png`,
            headers: { cookie: adminCookie, 'content-type': 'application/octet-stream' },
            chunks: [Buffer.alloc(600, 1), Buffer.alloc(500, 2)],
        });
        assert.equal(adminOverStream.status, 200);
        assert.equal(adminOverStream.json().ok, false);
        assert.equal(adminOverStream.json().error.code, 'session/attachment-invalid');
        assert.equal(adminOverStream.json().error.details.reason, 'IMAGE_TOO_LARGE');
        // 5. /files/upload strict `< testCap`
        const drawerOver = await dispatchHttp(middleware, {
            method: 'POST',
            url: '/files/upload?filename=big.bin',
            headers: { cookie: aliceCookie },
            body: exactLimitBuf,
        });
        assert.equal(drawerOver.status, 413);
        // 6. RPC base64 upload & session/prompt inline image `>= testCap` denied
        const alicePeer = makeFakePeer({ kind: 'dsh-user', userId: 'u_alice', username: 'alice', role: 'user' });
        const bigB64 = Buffer.alloc(testCap, 0x42).toString('base64');
        assert.equal(evaluateRpcAccess({
            endpoint: 'fileUploads/upload',
            payload: { sessionId: 'sess_alice', request: { data: bigB64, name: 'x.bin' } },
            peer: alicePeer,
            repo,
            quotaGuard: quota,
            maxUploadBytes: testCap,
        }).allow, false);
        assert.equal(evaluateRpcAccess({
            endpoint: 'session/prompt',
            payload: { sessionId: 'sess_alice', request: { content: [{ type: 'image', data: bigB64 }] } },
            peer: alicePeer,
            repo,
            quotaGuard: quota,
            maxUploadBytes: testCap,
        }).allow, false);
        // 7. Sandbox tool access: Alice CAN read/read_image her own mirrored host attachment path,
        //    while Bob is strictly DENIED access to Alice's attachment path!
        const hostDocPath = storedFiles.get('sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa');
        const hostImgPath = storedImages.get('sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb');
        const unsafeProvider = UnsafeLocalSandboxProvider.fromConfig(config);
        const guards = createSandboxToolGuards({ repo, config, attachmentMirror });
        const aliceRead = await executeToolInSandbox({
            name: 'read',
            args: { file_path: hostDocPath },
            hostWorkspacePath: aliceWs,
            userId: 'u_alice',
            provider: unsafeProvider,
            attachmentMirror,
        });
        assert.equal(aliceRead.isError, false, aliceRead.error?.message);
        assert.ok(aliceRead.content[0]?.text.includes('hello attachment content'));
        const aliceImgArgs = { file_path: hostImgPath };
        const aliceImgPre = await guards.preExecute({ name: 'read_image', arguments: aliceImgArgs, agent: { sessionId: 'sess_alice' } }, async () => ({ kind: 'allow' }));
        assert.equal(aliceImgPre.kind, 'allow');
        assert.equal(aliceImgArgs.file_path, fs.realpathSync(mirroredImg));
        // Restart-safe fallback check on a fresh mirror instance (no in-memory map)
        const freshMirror = new UserAttachmentMirror();
        assert.equal(freshMirror.resolveForUser('u_alice', hostDocPath, aliceWs), fs.realpathSync(mirroredFile));
        assert.equal(freshMirror.resolveForUser('u_bob', hostDocPath, bobWs), undefined);
        // Bob attempting to read Alice's host attachment path MUST fail closed!
        const bobRead = await executeToolInSandbox({
            name: 'read',
            args: { file_path: hostDocPath },
            hostWorkspacePath: bobWs,
            userId: 'u_bob',
            provider: unsafeProvider,
            attachmentMirror,
        });
        assert.equal(bobRead.isError, true);
        assert.equal(bobRead.error?.code, 'SANDBOX_ACCESS_DENIED');
    }
    finally {
        repo.close();
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});
//# sourceMappingURL=dsh-040-compat.test.js.map