import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { DEFAULT_BASE_PLUGIN_GRANTS, DEFAULT_BUILTIN_BASIC_AND_SANDBOX_PLUGIN_IDS, DEFAULT_BUILTIN_BASIC_CHAT_PLUGIN_IDS, DEFAULT_BUILTIN_NETWORK_WEB_PLUGIN_IDS, MultiuserRepository, classifyPluginRisk, evaluateToolPermission, humanizePluginId, resolveLocalizedText, resolvePresetPluginIds, } from '../host/index.js';
test('resolveLocalizedText unwraps strings, i18n objects, nested objects, and never returns [object Object]', () => {
    assert.equal(resolveLocalizedText('  Hello DSH  '), 'Hello DSH');
    assert.equal(resolveLocalizedText({ 'zh-CN': '中文标题', en: 'English Title' }), '中文标题');
    assert.equal(resolveLocalizedText({ zh: '简体中文', en: 'English' }), '简体中文');
    assert.equal(resolveLocalizedText({ 'zh-Hans': '汉化名称', en: 'English' }), '汉化名称');
    assert.equal(resolveLocalizedText({ en: 'English Only' }), 'English Only');
    assert.equal(resolveLocalizedText({ default: 'Default Text' }), 'Default Text');
    assert.equal(resolveLocalizedText({ label: { zh: '嵌套标签', en: 'Nested Label' } }), '嵌套标签');
    assert.equal(resolveLocalizedText({ customLocale: 'Fallback String' }), 'Fallback String');
    // Non-string / empty objects MUST fall back cleanly and never produce [object Object]
    assert.equal(resolveLocalizedText({ count: 123, nested: true }, 'Fallback'), 'Fallback');
    assert.equal(resolveLocalizedText({}, 'Fallback'), 'Fallback');
    assert.equal(resolveLocalizedText(null, 'Fallback'), 'Fallback');
    assert.equal(resolveLocalizedText(undefined, ''), '');
    // Circular reference safety
    const cyclic = {};
    cyclic.self = cyclic;
    assert.equal(resolveLocalizedText(cyclic, 'Safe'), 'Safe');
    assert.equal(humanizePluginId('include:deepseek-llm-api-extensions'), 'Deepseek LLM API Extensions');
    assert.equal(humanizePluginId('acme-data-sync'), 'Acme Data Sync');
});
test('include:* runtime components are classified as system_core and never network_web', () => {
    const coreIds = [
        'include:timer',
        'include:hmr',
        'include:llm',
        'include:deepseek-llm-api-extensions',
    ];
    for (const id of coreIds) {
        const info = classifyPluginRisk({
            id,
            title: { en: `Title for ${id}`, 'zh-CN': `组件 ${id}` },
            description: { en: 'Host runtime component' },
            moduleName: `@deepseek-ai/dsh-${id.replace('include:', '')}`,
            enabled: true,
        });
        assert.equal(info.layer, 'system_core', `${id} must be system_core`);
        assert.equal(info.group, undefined, `${id} must not be assigned a business group`);
        assert.equal(info.grantable, false, `${id} must not be grantable`);
        assert.ok(!info.name.includes('[object Object]'));
        assert.ok(!info.description.includes('[object Object]'));
    }
    // Admin-only entries MUST stay admin_only even when prefixed with include:
    for (const id of ['include:plugin-manager', 'credentials', 'tool-plugin-market', 'builtin-browser', 'tool-cordis']) {
        const info = classifyPluginRisk({ id, name: id });
        assert.equal(info.layer, 'admin_only', `${id} must be admin_only`);
        assert.equal(info.riskLevel, 'forbidden');
        assert.equal(info.grantable, false);
    }
});
test('unknown third-party plugins fall into unclassified with unverified risk (never safe or network_web)', () => {
    const ext = classifyPluginRisk({
        id: 'acme-custom-ext',
        title: { en: 'Acme Custom Extension' },
        description: { someNonText: 42 },
        moduleName: 'acme-custom-ext',
        tools: ['acme_run', 'acme_query'],
    });
    assert.equal(ext.layer, 'business');
    assert.equal(ext.group, 'unclassified');
    assert.equal(ext.riskLevel, 'unverified');
    assert.equal(ext.grantable, true);
    assert.equal(ext.name, 'Acme Custom Extension');
    assert.equal(ext.description, '未在内置字典中登记的外部插件');
    assert.deepEqual(ext.tools, ['acme_run', 'acme_query']);
    // Builtin catalog items preserve Chinese metadata, capabilities, tools, and honest risk level
    const todo = classifyPluginRisk({ id: 'tool-todo', name: { en: 'Todo' } });
    assert.equal(todo.layer, 'business');
    assert.equal(todo.group, 'basic_chat');
    assert.equal(todo.riskLevel, 'safe');
    assert.equal(todo.name, '任务清单 (Todo)');
    assert.ok(todo.tools.includes('todo_write'));
    const web = classifyPluginRisk({ id: 'tool-web', name: 'tool-web', tools: ['extra_fetch'] });
    assert.equal(web.layer, 'business');
    assert.equal(web.group, 'network_web');
    assert.equal(web.riskLevel, 'network');
    assert.ok(web.tools.includes('web_search'));
    assert.ok(web.tools.includes('extra_fetch'));
    const advisor = classifyPluginRisk({ id: 'db-advisor', moduleName: 'dsh-plugin-db-advisor' });
    assert.equal(advisor.layer, 'business');
    assert.equal(advisor.group, 'third_party_mcp');
    assert.equal(advisor.riskLevel, 'network');
    assert.deepEqual(advisor.tools, ['db_official_doc_lookup']);
    // Third-party plugins mounted via cordis-plugin-include (`include:*`) MUST NOT be swallowed into system_core
    const includedAdvisor = classifyPluginRisk({
        id: 'include:db-advisor',
        moduleName: 'dsh-plugin-db-advisor',
        enabled: true,
    });
    assert.equal(includedAdvisor.layer, 'business');
    assert.equal(includedAdvisor.group, 'third_party_mcp');
    assert.equal(includedAdvisor.riskLevel, 'network');
    assert.equal(includedAdvisor.grantable, true);
    const includedUnknown = classifyPluginRisk({
        id: 'include:my-custom-ext',
        moduleName: 'dsh-plugin-my-custom',
        enabled: true,
    });
    assert.equal(includedUnknown.layer, 'business');
    assert.equal(includedUnknown.group, 'unclassified');
    assert.equal(includedUnknown.riskLevel, 'unverified');
    assert.equal(includedUnknown.grantable, true);
    // Official helper mounted alongside third-party bundle stays in system_core
    const includedSkills = classifyPluginRisk({
        id: 'include:db-advisor-skills',
        moduleName: '@deepseek-ai/dsh-skill-filesystem',
        enabled: true,
    });
    assert.equal(includedSkills.layer, 'system_core');
    assert.equal(includedSkills.grantable, false);
    // Dynamic preset resolution from live catalog
    const catalog = [
        classifyPluginRisk({ id: 'tool-todo' }),
        classifyPluginRisk({ id: 'tool-bash' }),
        classifyPluginRisk({ id: 'tool-web' }),
        classifyPluginRisk({ id: 'acme-custom-ext' }),
        classifyPluginRisk({ id: 'plugin-manager' }),
        classifyPluginRisk({ id: 'include:timer' }),
    ];
    assert.deepEqual(resolvePresetPluginIds('minimal', catalog), ['tool-todo']);
    assert.deepEqual(resolvePresetPluginIds('sandbox-dev', catalog), ['tool-todo', 'tool-bash']);
    assert.deepEqual(resolvePresetPluginIds('sandbox-full', catalog), ['tool-todo', 'tool-bash', 'tool-web']);
});
test('evaluateToolPermission matches include:* plugin grants with unprefixed tool pluginId', () => {
    const repo = new MultiuserRepository(':memory:');
    try {
        repo.createUser({
            id: 'u_alice',
            username: 'alice',
            passwordHash: 'dummy-hash',
            role: 'user',
            workspacePath: '/tmp/u_alice',
        });
        repo.replacePluginGrants('u_alice', [{ pluginId: 'include:db-advisor', allowedTools: '*' }]);
        assert.deepEqual(evaluateToolPermission({ name: 'db_official_doc_lookup', pluginId: 'db-advisor' }, 'u_alice', repo, false), { allowed: true });
        assert.deepEqual(evaluateToolPermission({ name: 'db_official_doc_lookup', pluginId: 'include:db-advisor' }, 'u_alice', repo, false), { allowed: true });
        assert.equal(evaluateToolPermission({ name: 'other_tool', pluginId: 'other-plugin' }, 'u_alice', repo, false).allowed, false);
    }
    finally {
        repo.close();
    }
});
test('capability matrix defaults grant all built-in basic + sandbox plugins while isolating web search and third-party plugins', () => {
    const repo = new MultiuserRepository(':memory:');
    try {
        const std = repo.getRoleGroup('grp_standard');
        const stdIds = new Set(std.pluginGrants.map((g) => g.pluginId));
        for (const id of DEFAULT_BUILTIN_BASIC_AND_SANDBOX_PLUGIN_IDS) {
            assert.ok(stdIds.has(id), `grp_standard must include built-in plugin ${id}`);
        }
        for (const webId of DEFAULT_BUILTIN_NETWORK_WEB_PLUGIN_IDS) {
            assert.equal(stdIds.has(webId), false, `grp_standard must NOT include standalone web plugin ${webId}`);
        }
        assert.equal(stdIds.has('db-advisor'), false, 'grp_standard must NOT include third-party plugin db-advisor');
        const dev = repo.getRoleGroup('grp_developer');
        const devIds = new Set(dev.pluginGrants.map((g) => g.pluginId));
        for (const id of DEFAULT_BUILTIN_BASIC_AND_SANDBOX_PLUGIN_IDS) {
            assert.ok(devIds.has(id), `grp_developer must include built-in plugin ${id}`);
        }
        assert.ok(devIds.has('tool-web'), 'grp_developer includes standalone tool-web');
        const ro = repo.getRoleGroup('grp_readonly');
        const roIds = new Set(ro.pluginGrants.map((g) => g.pluginId));
        for (const id of DEFAULT_BUILTIN_BASIC_CHAT_PLUGIN_IDS) {
            assert.ok(roIds.has(id), `grp_readonly must include basic_chat plugin ${id}`);
        }
        assert.equal(roIds.has('tool-bash'), false);
        assert.equal(roIds.has('tool-web'), false);
        assert.deepEqual(DEFAULT_BASE_PLUGIN_GRANTS.map((g) => g.pluginId), [...DEFAULT_BUILTIN_BASIC_AND_SANDBOX_PLUGIN_IDS]);
        // User in grp_standard can use built-in tool-document/office-kit, NOT tool-web or third-party db-advisor
        repo.createUser({
            id: 'u_std',
            username: 'stduser',
            passwordHash: 'dummy-hash',
            role: 'user',
            groupId: 'grp_standard',
            workspacePath: '/tmp/u_std',
        });
        assert.equal(evaluateToolPermission({ name: 'document_render', pluginId: 'tool-document' }, 'u_std', repo, true).allowed, true);
        assert.equal(evaluateToolPermission({ name: 'web_search', pluginId: 'tool-web' }, 'u_std', repo, true).allowed, false);
        assert.equal(evaluateToolPermission({ name: 'db_official_doc_lookup', pluginId: 'db-advisor' }, 'u_std', repo, true).allowed, false);
    }
    finally {
        repo.close();
    }
});
test('migratePluginMatrixV3 upgrades legacy 7-plugin grp_standard once without clobbering admin grants', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-mat-mig-'));
    const dbPath = path.join(dir, 'auth.db');
    try {
        // 1. Create fresh DB, then downgrade grp_standard to legacy 7 plugins + custom admin grant + clear migration flag
        const repo1 = new MultiuserRepository(dbPath);
        repo1.close();
        const raw = new DatabaseSync(dbPath);
        raw.prepare('DELETE FROM system_settings WHERE key = ?').run('migration.plugin_matrix_v3');
        raw.prepare('UPDATE role_groups SET plugin_grants_json = ? WHERE id = ?').run(JSON.stringify([
            { pluginId: 'tool-todo', allowedTools: '*' },
            { pluginId: 'tool-bash', allowedTools: '*' },
            { pluginId: 'db-advisor', allowedTools: ['db_official_doc_lookup'] },
        ]), 'grp_standard');
        raw.close();
        // 2. Re-open: migration should add missing built-in basic + sandbox plugins AND keep db-advisor
        const repo2 = new MultiuserRepository(dbPath);
        const stdAfter = repo2.getRoleGroup('grp_standard');
        const stdIds = new Set(stdAfter.pluginGrants.map((g) => g.pluginId));
        for (const id of DEFAULT_BUILTIN_BASIC_AND_SANDBOX_PLUGIN_IDS) {
            assert.ok(stdIds.has(id), `migrated grp_standard missing ${id}`);
        }
        const advisorGrant = stdAfter.pluginGrants.find((g) => g.pluginId === 'db-advisor');
        assert.deepEqual(advisorGrant?.allowedTools, ['db_official_doc_lookup']);
        assert.equal(stdIds.has('tool-web'), false);
        // 3. Admin deliberately removes tool-document afterwards; re-opening must NOT re-add it (idempotent one-time!)
        const pruned = stdAfter.pluginGrants.filter((g) => g.pluginId !== 'tool-document');
        repo2.updateRoleGroup('grp_standard', { pluginGrants: pruned });
        repo2.close();
        const repo3 = new MultiuserRepository(dbPath);
        const stdFinal = repo3.getRoleGroup('grp_standard');
        assert.equal(stdFinal.pluginGrants.some((g) => g.pluginId === 'tool-document'), false);
        repo3.close();
    }
    finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});
//# sourceMappingURL=plugin-catalog.test.js.map