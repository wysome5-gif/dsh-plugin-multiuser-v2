import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Duplex } from 'node:stream';
import test from 'node:test';
import { LDAP_RESULT_INVALID_CREDENTIALS, LDAP_RESULT_SUCCESS, LdapAuthError, LdapAuthService, LdapClient, MultiuserRepository, STARTTLS_OID, berEnumerated, berInteger, berOctetString, berSequence, berSet, compileLdapFilter, decryptSecret, encodeBerTag, encryptSecret, escapeLdapDnValue, escapeLdapFilterValue, hashPassword, readBerInteger, readBerString, resolveConfig, tryReadBerElement, } from '../host/index.js';
function makeTempDir(prefix) {
    return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}
/** Create an in-memory bi-directional Duplex stream pair (clientSocket <-> serverSocket) with zero TCP sockets. */
function createDuplexPair() {
    let peerOfA = null;
    let peerOfB = null;
    const clientSide = new Duplex({
        read() { },
        write(chunk, _enc, cb) {
            queueMicrotask(() => {
                if (peerOfA && !peerOfA.destroyed)
                    peerOfA.push(chunk);
            });
            cb();
        },
        final(cb) {
            queueMicrotask(() => peerOfA?.push(null));
            cb();
        },
    });
    const serverSide = new Duplex({
        read() { },
        write(chunk, _enc, cb) {
            queueMicrotask(() => {
                if (peerOfB && !peerOfB.destroyed)
                    peerOfB.push(chunk);
            });
            cb();
        },
        final(cb) {
            queueMicrotask(() => peerOfB?.push(null));
            cb();
        },
    });
    peerOfA = serverSide;
    peerOfB = clientSide;
    return { clientSide, serverSide };
}
/**
 * Attach a real ASN.1 BER LDAPv3 protocol server state machine onto `serverSide`.
 */
function attachMockLdapServer(serverSide, directory) {
    let buf = Buffer.alloc(0);
    const sendResult = (msgId, appTag, code, diag = '') => {
        const op = berSequence([berEnumerated(code), berOctetString(''), berOctetString(diag)], appTag);
        serverSide.write(berSequence([berInteger(msgId), op]));
    };
    const extractFilterTextStrings = (el, acc = []) => {
        if (!el.constructed) {
            acc.push(readBerString(el.value));
        }
        else {
            for (const c of el.children)
                extractFilterTextStrings(c, acc);
        }
        return acc;
    };
    serverSide.on('data', (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        while (buf.length > 0) {
            const parsed = tryReadBerElement(buf, 0);
            if (!parsed)
                break;
            buf = buf.subarray(parsed.bytesConsumed);
            const msg = parsed.element;
            const msgId = readBerInteger(msg.children[0].value);
            const op = msg.children[1];
            // UnbindRequest [APPLICATION 2]
            if (op.tagClass === 1 && op.tagNumber === 2) {
                serverSide.end();
                return;
            }
            // ExtendedRequest [APPLICATION 23] (StartTLS)
            if (op.tagClass === 1 && op.tagNumber === 23) {
                const oid = op.children[0] ? readBerString(op.children[0].value) : '';
                if (oid === STARTTLS_OID && directory.supportStartTls !== false) {
                    sendResult(msgId, 0x78, LDAP_RESULT_SUCCESS, 'StartTLS ready');
                    directory.onStartTlsUpgraded?.();
                }
                else {
                    sendResult(msgId, 0x78, 52, 'StartTLS unsupported');
                }
                continue;
            }
            // BindRequest [APPLICATION 0]
            if (op.tagClass === 1 && op.tagNumber === 0) {
                const dn = readBerString(op.children[1].value);
                const pw = readBerString(op.children[2].value);
                if (dn.toLowerCase() === directory.serviceDn.toLowerCase() && pw === directory.servicePassword) {
                    sendResult(msgId, 0x61, LDAP_RESULT_SUCCESS);
                    continue;
                }
                const matchedUser = directory.users.find((u) => u.dn.toLowerCase() === dn.toLowerCase());
                if (matchedUser && matchedUser.password === pw) {
                    sendResult(msgId, 0x61, LDAP_RESULT_SUCCESS);
                }
                else {
                    sendResult(msgId, 0x61, LDAP_RESULT_INVALID_CREDENTIALS, 'Invalid credentials');
                }
                continue;
            }
            // SearchRequest [APPLICATION 3]
            if (op.tagClass === 1 && op.tagNumber === 3) {
                const baseDn = readBerString(op.children[0].value).toLowerCase();
                const filterEl = op.children[6];
                const tokens = extractFilterTextStrings(filterEl).map((t) => t.toLowerCase());
                if (baseDn.includes('ou=groups')) {
                    // Group search by member={{dn}}
                    for (const g of directory.groups) {
                        if (g.members.some((m) => tokens.includes(m.toLowerCase()))) {
                            const attrList = [
                                berSequence([berOctetString('cn'), berSet([berOctetString(g.cn)])]),
                            ];
                            const entryOp = berSequence([berOctetString(g.dn), berSequence(attrList)], 0x64);
                            serverSide.write(berSequence([berInteger(msgId), entryOp]));
                        }
                    }
                    sendResult(msgId, 0x65, LDAP_RESULT_SUCCESS);
                    continue;
                }
                // User search
                for (const u of directory.users) {
                    const uid = (u.attributes.uid?.[0] ?? '').toLowerCase();
                    const mail = (u.attributes.mail?.[0] ?? '').toLowerCase();
                    if ((uid && tokens.includes(uid)) || (mail && tokens.includes(mail)) || baseDn === u.dn.toLowerCase()) {
                        const attrSeqs = Object.entries(u.attributes).map(([k, vals]) => berSequence([berOctetString(k), berSet(vals.map((v) => berOctetString(v)))]));
                        const entryOp = berSequence([berOctetString(u.dn), berSequence(attrSeqs)], 0x64);
                        // Deliberately split frame into 2 chunks to exercise TCP partial-frame streaming reader!
                        const fullFrame = berSequence([berInteger(msgId), entryOp]);
                        const splitAt = Math.max(1, Math.floor(fullFrame.length / 2));
                        serverSide.write(fullFrame.subarray(0, splitAt));
                        serverSide.write(fullFrame.subarray(splitAt));
                    }
                }
                sendResult(msgId, 0x65, LDAP_RESULT_SUCCESS);
            }
        }
    });
}
test('ASN.1 BER codec, indefinite length, RFC 4515 filter compiler & LDAP injection escaping', () => {
    // Multi-byte integer & large payload framing
    for (const n of [0, 1, 127, 128, 255, 256, 65535, -1, -128, -32000]) {
        const encoded = berInteger(n);
        const parsed = tryReadBerElement(encoded, 0);
        assert.ok(parsed);
        assert.equal(readBerInteger(parsed.element.value), n);
    }
    // Indefinite-length constructed BER decoding (0x30, 0x80, ...children..., 0x00, 0x00)
    const child1 = berOctetString('hello');
    const child2 = berInteger(42);
    const indef = Buffer.concat([Buffer.from([0x30, 0x80]), child1, child2, Buffer.from([0x00, 0x00])]);
    const parsedIndef = tryReadBerElement(indef, 0);
    assert.ok(parsedIndef);
    assert.equal(parsedIndef.bytesConsumed, indef.length);
    assert.equal(parsedIndef.element.children.length, 2);
    assert.equal(readBerString(parsedIndef.element.children[0].value), 'hello');
    assert.equal(readBerInteger(parsedIndef.element.children[1].value), 42);
    // Partial TCP chunk returns null until complete
    assert.equal(tryReadBerElement(indef.subarray(0, 5), 0), null);
    // Escaping blocks filter & DN injection
    const malicious = 'alice*)(|(uid=*)\0\\';
    const escaped = escapeLdapFilterValue(malicious);
    assert.equal(escaped.includes('*'), false);
    assert.equal(escaped.includes('('), false);
    assert.equal(escaped.includes(')'), false);
    assert.equal(escapeLdapDnValue(' alice,ou=admin+root '), '\\ alice\\,ou\\=admin\\+root\\ ');
    // Complex RFC 4515 filter including AD extensibleMatch (1.2.840.113556.1.4.1941)
    const filterBer = compileLdapFilter(`(&(|(uid=${escaped})(cn=Al*ce*))(objectClass=*)(!(disabled=TRUE))(member:1.2.840.113556.1.4.1941:=CN=Alice,DC=corp))`);
    const parsedFilter = tryReadBerElement(filterBer, 0);
    assert.ok(parsedFilter);
    assert.equal(parsedFilter.element.tag, 0xa0); // AND [0]
    assert.equal(parsedFilter.element.children.length, 4);
    // Empty password encode check
    assert.equal(encodeBerTag(0x80, Buffer.alloc(0)).length, 2);
});
test('AES-256-GCM secret-box encrypts LDAP bindPassword in SQLite without leaking to public config', () => {
    const repo = new MultiuserRepository(':memory:');
    const config = resolveConfig();
    const masterKey = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
    try {
        const cipher = encryptSecret('SuperSecretBindPass!2026', masterKey);
        assert.ok(cipher.startsWith('$aes256gcm$'));
        assert.equal(cipher.includes('SuperSecretBindPass'), false);
        assert.equal(decryptSecret(cipher, masterKey), 'SuperSecretBindPass!2026');
        assert.equal(decryptSecret(cipher, 'wrong_key_0000000000000000000000'), '');
        const pub1 = repo.saveLdapConfig({
            enabled: true,
            url: 'ldap://ldap.corp.local:389',
            bindDn: 'cn=svc,dc=corp,dc=local',
            bindPassword: 'MyLdapSvcPassword#1',
            baseDn: 'dc=corp,dc=local',
        }, config.ldapDefaults, masterKey);
        assert.equal(pub1.hasBindPassword, true);
        assert.equal('bindPassword' in pub1, false);
        // Raw DB JSON must NOT contain plaintext password
        const rawStored = JSON.stringify(repo.getSystemSetting('ldap.config'));
        assert.equal(rawStored.includes('MyLdapSvcPassword#1'), false);
        // Subsequent save without bindPassword preserves existing encrypted password
        const pub2 = repo.saveLdapConfig({ timeoutMs: 12000 }, config.ldapDefaults, masterKey);
        assert.equal(pub2.hasBindPassword, true);
        const full = repo.getLdapConfig(config.ldapDefaults, masterKey);
        assert.equal(full.bindPassword, 'MyLdapSvcPassword#1');
        assert.equal(full.timeoutMs, 12000);
    }
    finally {
        repo.close();
    }
});
test('LDAPv3 search_bind, StartTLS, JIT provisioning, group-to-RoleGroup sync & security defenses', async () => {
    const tmpDir = makeTempDir('dsh-mu-ldap-');
    const masterKey = 'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789';
    const config = resolveConfig({
        dataDir: tmpDir,
        sandboxEnabled: true,
    });
    const repo = new MultiuserRepository(config.dbPath);
    let startTlsUpgradedCount = 0;
    const directoryUsers = [
        {
            dn: 'uid=zhangsan,ou=People,dc=corp,dc=local',
            password: 'DomainPass_2026!',
            attributes: {
                uid: ['zhangsan'],
                displayName: ['张三 (研发)'],
                mail: ['zhangsan@corp.local'],
                memberOf: ['cn=ai-developers,ou=Groups,dc=corp,dc=local'],
            },
        },
        {
            dn: 'uid=outsider,ou=People,dc=corp,dc=local',
            password: 'OutsiderPass_2026!',
            attributes: {
                uid: ['outsider'],
                displayName: ['外部人员'],
                mail: ['outsider@corp.local'],
                memberOf: ['cn=unapproved,ou=Groups,dc=corp,dc=local'],
            },
        },
        {
            dn: 'uid=admin,ou=People,dc=corp,dc=local',
            password: 'LdapAdminHijackAttempt!',
            attributes: {
                uid: ['admin'],
                displayName: ['Fake LDAP Admin'],
                mail: ['evil@corp.local'],
                memberOf: ['cn=ai-developers,ou=Groups,dc=corp,dc=local'],
            },
        },
    ];
    const directoryGroups = [
        {
            dn: 'cn=dba-team,ou=Groups,dc=corp,dc=local',
            cn: 'dba-team',
            members: ['uid=zhangsan,ou=People,dc=corp,dc=local'],
        },
    ];
    // Create local break-glass super-admin `admin` to verify anti-collision defense
    repo.createUser({
        id: 'u_admin',
        username: 'admin',
        passwordHash: await hashPassword('LocalBreakGlass!123'),
        role: 'admin',
        workspacePath: path.join(config.usersDir, 'u_admin', 'workspace'),
    });
    // Create custom DBA group to test multi-group LDAP mapping
    const dbaGroup = repo.createRoleGroup({
        id: 'grp_dba',
        name: 'DBA 专家组',
        pluginGrants: [{ pluginId: 'include:db-advisor', allowedTools: '*' }],
    });
    repo.saveLdapConfig({
        enabled: true,
        url: 'ldap://ldap.corp.local:389',
        startTls: true,
        bindStrategy: 'search_bind',
        bindDn: 'cn=readonly,dc=corp,dc=local',
        bindPassword: 'SvcSecretPassword!',
        baseDn: 'dc=corp,dc=local',
        userFilter: '(&(objectClass=person)(|(uid={{username}})(mail={{username}})))',
        groupBaseDn: 'ou=Groups,dc=corp,dc=local',
        groupFilter: '(&(objectClass=groupOfNames)(member={{dn}}))',
        allowedGroups: ['ai-developers', 'dba-team'],
        defaultGroupId: 'grp_standard',
        groupMappings: [
            { ldapGroup: 'ai-developers', targetRole: 'user', targetGroupId: 'grp_developer' },
            { ldapGroup: 'dba-team', targetRole: 'user', targetGroupId: dbaGroup.id },
        ],
        autoCreateUser: true,
        syncAttributesOnLogin: true,
    }, config.ldapDefaults, masterKey);
    const ldapService = new LdapAuthService({
        config,
        repo,
        sessionKey: masterKey,
        clientFactory: (opts) => new LdapClient({
            ...opts,
            connectTransport: async () => {
                const { clientSide, serverSide } = createDuplexPair();
                attachMockLdapServer(serverSide, {
                    serviceDn: 'cn=readonly,dc=corp,dc=local',
                    servicePassword: 'SvcSecretPassword!',
                    users: directoryUsers,
                    groups: directoryGroups,
                    supportStartTls: true,
                    onStartTlsUpgraded: () => {
                        startTlsUpgradedCount++;
                    },
                });
                return clientSide;
            },
            upgradeTlsTransport: async (sock) => sock,
        }),
    });
    try {
        // 1. Live diagnostic tester verifies StartTLS, Service Bind, User Search, Group Search & Mapping
        const diag = await ldapService.testConnection(undefined, {
            testUsername: 'zhangsan',
            testPassword: 'DomainPass_2026!',
        });
        assert.equal(diag.ok, true, diag.message);
        assert.equal(diag.stage, 'complete');
        assert.ok(startTlsUpgradedCount >= 1);
        assert.equal(diag.resolvedIdentity?.displayName, '张三 (研发)');
        assert.deepEqual(diag.resolvedIdentity?.mappedGroupIds, ['grp_developer', 'grp_dba']);
        // 2. First LDAP login auto-provisions zhangsan (JIT) with isolated dirs & multi-group permissions
        const user1 = await ldapService.authenticateAndSync('zhangsan', 'DomainPass_2026!');
        assert.equal(user1.username, 'zhangsan');
        assert.equal(user1.displayName, '张三 (研发)');
        assert.equal(user1.email, 'zhangsan@corp.local');
        assert.equal(user1.authSource, 'ldap');
        assert.equal(user1.groupId, 'grp_developer');
        assert.deepEqual(user1.extraGroupIds, ['grp_dba']);
        assert.equal(fs.existsSync(user1.workspacePath), true);
        // Effective permissions include BOTH grp_developer ('tool-bash', 'tool-web') AND grp_dba ('include:db-advisor')!
        const eff = repo.resolveEffectivePermissions(user1.id, config);
        const effPluginIds = eff.pluginGrants.map((g) => g.pluginId);
        assert.ok(effPluginIds.includes('tool-bash'));
        assert.ok(effPluginIds.includes('tool-web'));
        assert.ok(effPluginIds.includes('include:db-advisor'));
        assert.equal(eff.sandboxPolicy.memoryLimitBytes, 2048 * 1024 * 1024);
        // 3. Subsequent LDAP login syncs updated directory displayName
        directoryUsers[0].attributes.displayName = ['张三 (首席架构师)'];
        const user2 = await ldapService.authenticateAndSync('zhangsan', 'DomainPass_2026!');
        assert.equal(user2.id, user1.id);
        assert.equal(user2.displayName, '张三 (首席架构师)');
        // 4. Empty password bind MUST be rejected before touching LDAP (RFC 4513 §5.1.2)
        await assert.rejects(() => ldapService.authenticateAndSync('zhangsan', ''), (err) => err instanceof LdapAuthError && err.code === 'LDAP_INVALID_CREDENTIALS');
        await assert.rejects(() => ldapService.authenticateAndSync('zhangsan', '   '), (err) => err instanceof LdapAuthError && err.code === 'LDAP_INVALID_CREDENTIALS');
        // 5. Wrong password rejected with 401
        await assert.rejects(() => ldapService.authenticateAndSync('zhangsan', 'WrongPassword!'), (err) => err instanceof LdapAuthError && err.status === 401);
        // 6. User outside `allowedGroups` rejected with 403 LDAP_GROUP_FORBIDDEN
        await assert.rejects(() => ldapService.authenticateAndSync('outsider', 'OutsiderPass_2026!'), (err) => err instanceof LdapAuthError && err.code === 'LDAP_GROUP_FORBIDDEN' && err.status === 403);
        // 7. LDAP user named `admin` CANNOT hijack local break-glass `admin` account!
        await assert.rejects(() => ldapService.authenticateAndSync('admin', 'LdapAdminHijackAttempt!'), (err) => err instanceof LdapAuthError && err.code === 'LDAP_LOCAL_COLLISION' && err.status === 403);
    }
    finally {
        repo.close();
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});
//# sourceMappingURL=ldap.test.js.map