import { apiJson, el, makeBadge, makeBtn } from '../../ui/theme.js';
export async function renderLdapTab(container, ctx) {
    const [ldap, groups] = await Promise.all([ctx.loadLdapConfig(), ctx.loadGroups()]);
    container.replaceChildren();
    let workingMappings = ldap.groupMappings.map((m) => ({ ...m }));
    const field = (lbl, node, hint) => {
        const w = el('div', { style: 'display:flex;flex-direction:column;gap:4px;' });
        w.append(el('label', { style: 'font-size:12px;font-weight:600;color:var(--mu-muted);', text: lbl }), node);
        if (hint) {
            w.appendChild(el('span', { style: 'font-size:11px;color:var(--mu-muted);', text: hint }));
        }
        return w;
    };
    // ---- 1. Connection & Transport Card ----
    const connCard = el('div', { className: 'dsh-mu-card', style: 'display:flex;flex-direction:column;gap:12px;margin-bottom:14px;' });
    const cTop = el('div', { style: 'display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;' });
    const enableWrap = el('label', { style: 'display:inline-flex;align-items:center;gap:8px;font-size:15px;font-weight:700;cursor:pointer;' });
    const cbEnabled = document.createElement('input');
    cbEnabled.type = 'checkbox';
    cbEnabled.checked = ldap.enabled;
    cbEnabled.style.width = '17px';
    cbEnabled.style.height = '17px';
    enableWrap.append(cbEnabled, el('span', { text: '启用企业 LDAP / Active Directory 统一认证' }));
    cTop.append(enableWrap, makeBadge(ldap.enabled ? '当前已激活' : '当前未启用', ldap.enabled ? 'success' : 'neutral'));
    connCard.appendChild(cTop);
    const gConn = el('div', { style: 'display:grid;grid-template-columns:2fr 1fr 1fr;gap:10px;' });
    const inUrl = el('input', { className: 'dsh-mu-input' });
    inUrl.value = ldap.url;
    inUrl.placeholder = 'ldap://ldap.corp.local:389 或 ldaps://ad.corp.local:636';
    const selStrategy = el('select', { className: 'dsh-mu-select' });
    selStrategy.append(new Option('服务账号查询后绑定 (Search-then-Bind)', 'search_bind'), new Option('DN 模板直接绑定 (Direct DN / AD UPN)', 'direct_dn'));
    selStrategy.value = ldap.bindStrategy;
    const inTimeout = el('input', { className: 'dsh-mu-input' });
    inTimeout.type = 'number';
    inTimeout.min = '1000';
    inTimeout.value = String(ldap.timeoutMs);
    gConn.append(field('LDAP 服务器地址 (URL)', inUrl), field('绑定验证策略', selStrategy), field('连接超时 (ms)', inTimeout));
    const tlsRow = el('div', { style: 'display:flex;flex-wrap:wrap;gap:18px;font-size:12.5px;' });
    const mkCheck = (label, init) => {
        const l = el('label', { style: 'display:inline-flex;align-items:center;gap:6px;cursor:pointer;' });
        const c = document.createElement('input');
        c.type = 'checkbox';
        c.checked = init;
        l.append(c, el('span', { text: label }));
        return { label: l, input: c };
    };
    const cbStartTls = mkCheck('使用 StartTLS 升级明文连接 (ldap:// 389)', ldap.startTls);
    const cbVerifyTls = mkCheck('严格校验证书链 (Reject Unauthorized)', ldap.tlsRejectUnauthorized);
    const cbAutoCreate = mkCheck('首次登录自动建号并初始化沙箱 (JIT)', ldap.autoCreateUser);
    const cbSyncLogin = mkCheck('每次登录同步姓名/邮箱/LDAP 组映射', ldap.syncAttributesOnLogin);
    const cbLocalFallback = mkCheck('允许本地账号并存登录（推荐保留）', ldap.allowLocalFallback);
    tlsRow.append(cbStartTls.label, cbVerifyTls.label, cbAutoCreate.label, cbSyncLogin.label, cbLocalFallback.label);
    // Bind Credentials / DN Template
    const gBind = el('div', { style: 'display:grid;grid-template-columns:1fr 1fr;gap:10px;' });
    const inBindDn = el('input', { className: 'dsh-mu-input' });
    inBindDn.value = ldap.bindDn;
    inBindDn.placeholder = 'cn=readonly,dc=example,dc=com（留空为匿名查询）';
    const inBindPass = el('input', { className: 'dsh-mu-input' });
    inBindPass.type = 'password';
    inBindPass.placeholder = ldap.hasBindPassword ? '••••••••（已加密保存，留空保持不变）' : '输入服务账号密码';
    const inDnTpl = el('input', { className: 'dsh-mu-input' });
    inDnTpl.value = ldap.userDnTemplate;
    inDnTpl.placeholder = 'uid={{username}},ou=People,dc=example,dc=com 或 {{username}}@corp.local';
    const inBaseDn = el('input', { className: 'dsh-mu-input' });
    inBaseDn.value = ldap.baseDn;
    inBaseDn.placeholder = 'dc=example,dc=com';
    gBind.append(field('服务账号 Bind DN (search_bind 用)', inBindDn), field('服务账号密码 (AES-256-GCM 加密存储)', inBindPass), field('搜索根 Base DN', inBaseDn), field('用户直接绑定模板 (direct_dn 用)', inDnTpl));
    // Directory Filter & Attribute Schema
    const gSchema = el('div', { style: 'display:grid;grid-template-columns:2fr 1fr 1fr 1fr 1fr;gap:8px;' });
    const inUserFilter = el('input', { className: 'dsh-mu-input' });
    inUserFilter.value = ldap.userFilter;
    const inAttrUser = el('input', { className: 'dsh-mu-input' });
    inAttrUser.value = ldap.usernameAttr;
    const inAttrName = el('input', { className: 'dsh-mu-input' });
    inAttrName.value = ldap.displayNameAttr;
    const inAttrMail = el('input', { className: 'dsh-mu-input' });
    inAttrMail.value = ldap.emailAttr;
    const inAttrGrp = el('input', { className: 'dsh-mu-input' });
    inAttrGrp.value = ldap.memberOfAttr;
    gSchema.append(field('用户检索 Filter ({{username}} 自动防注入转义)', inUserFilter), field('账号属性', inAttrUser), field('姓名属性', inAttrName), field('邮箱属性', inAttrMail), field('组属性', inAttrGrp));
    const gGrpSearch = el('div', { style: 'display:grid;grid-template-columns:1fr 2fr;gap:10px;' });
    const inGroupBase = el('input', { className: 'dsh-mu-input' });
    inGroupBase.value = ldap.groupBaseDn;
    inGroupBase.placeholder = '可选：ou=Groups,dc=example,dc=com（留空复用 Base DN）';
    const inGroupFilter = el('input', { className: 'dsh-mu-input' });
    inGroupFilter.value = ldap.groupFilter;
    inGroupFilter.placeholder = '可选：(&(objectClass=groupOfNames)(member={{dn}}))';
    gGrpSearch.append(field('附加组搜索 Base DN（针对无 memberOf 的 OpenLDAP）', inGroupBase), field('附加组搜索 Filter（支持 {{dn}} 与 {{username}}）', inGroupFilter));
    connCard.append(gConn, tlsRow, gBind, gSchema, gGrpSearch);
    container.appendChild(connCard);
    // ---- 2. Group Access Control & Role Group Mapping Rules Card ----
    const mapCard = el('div', { className: 'dsh-mu-card', style: 'display:flex;flex-direction:column;gap:12px;margin-bottom:14px;' });
    mapCard.appendChild(el('div', { style: 'font-size:14px;font-weight:700;', text: 'LDAP 组准入控制与 DSH 角色权限组自动映射' }));
    const gAccess = el('div', { style: 'display:grid;grid-template-columns:1fr 1fr 220px;gap:10px;' });
    const inAllowedGrps = el('input', { className: 'dsh-mu-input' });
    inAllowedGrps.value = ldap.allowedGroups.join('; ');
    inAllowedGrps.placeholder = '留空允许全部域用户；多个组用分号 ; 分隔（支持组 CN 或完整 DN）';
    const inAdminGrps = el('input', { className: 'dsh-mu-input' });
    inAdminGrps.value = ldap.adminGroups.join('; ');
    inAdminGrps.placeholder = '如 dsh-admins; CN=PlatformAdmins,OU=Groups,DC=corp';
    const selDefGroup = el('select', { className: 'dsh-mu-select' });
    for (const g of groups) {
        selDefGroup.appendChild(new Option(g.name, g.id));
    }
    selDefGroup.value = ldap.defaultGroupId || groups[0]?.id || 'grp_standard';
    gAccess.append(field('允许登录的 LDAP 组白名单（分号分隔）', inAllowedGrps), field('自动授予超级管理员的 LDAP 组（谨慎配置）', inAdminGrps), field('默认落入的 DSH 权限组', selDefGroup));
    mapCard.appendChild(gAccess);
    const rulesWrap = el('div', { style: 'display:flex;flex-direction:column;gap:6px;' });
    const renderRules = () => {
        rulesWrap.replaceChildren();
        rulesWrap.appendChild(el('div', { style: 'font-size:12px;font-weight:600;color:var(--mu-muted);', text: '细分 LDAP 用户组 -> DSH 权限组映射规则：' }));
        workingMappings.forEach((rule, idx) => {
            const rRow = el('div', { style: 'display:grid;grid-template-columns:1.4fr 150px 1fr auto;gap:8px;align-items:center;' });
            const rLdap = el('input', { className: 'dsh-mu-input' });
            rLdap.placeholder = 'LDAP 组名 (CN) 或完整 DN，如 ai-developers';
            rLdap.value = rule.ldapGroup;
            rLdap.addEventListener('input', () => {
                workingMappings[idx] = { ...workingMappings[idx], ldapGroup: rLdap.value };
            });
            const rRole = el('select', { className: 'dsh-mu-select' });
            rRole.append(new Option('普通成员 (user)', 'user'), new Option('管理员 (admin)', 'admin'));
            rRole.value = rule.targetRole ?? 'user';
            rRole.addEventListener('change', () => {
                workingMappings[idx] = { ...workingMappings[idx], targetRole: rRole.value };
            });
            const rGrp = el('select', { className: 'dsh-mu-select' });
            for (const g of groups) {
                rGrp.appendChild(new Option(`映射至: ${g.name}`, g.id));
            }
            rGrp.value = rule.targetGroupId ?? selDefGroup.value;
            rGrp.addEventListener('change', () => {
                workingMappings[idx] = { ...workingMappings[idx], targetGroupId: rGrp.value };
            });
            const rmBtn = makeBtn('移除', 'danger', true);
            rmBtn.addEventListener('click', () => {
                workingMappings.splice(idx, 1);
                renderRules();
            });
            rRow.append(rLdap, rRole, rGrp, rmBtn);
            rulesWrap.appendChild(rRow);
        });
        const addRuleBtn = makeBtn('+ 添加组映射规则', 'default', true);
        addRuleBtn.style.alignSelf = 'flex-start';
        addRuleBtn.addEventListener('click', () => {
            workingMappings.push({
                ldapGroup: '',
                targetRole: 'user',
                targetGroupId: selDefGroup.value,
            });
            renderRules();
        });
        rulesWrap.appendChild(addRuleBtn);
    };
    renderRules();
    mapCard.appendChild(rulesWrap);
    const collectFormConfig = () => {
        const parseSemi = (s) => s.split(/[;\n]+/).map((x) => x.trim()).filter(Boolean);
        return {
            enabled: cbEnabled.checked,
            url: inUrl.value.trim(),
            bindStrategy: selStrategy.value,
            timeoutMs: Number.parseInt(inTimeout.value || '8000', 10) || 8000,
            startTls: cbStartTls.input.checked,
            tlsRejectUnauthorized: cbVerifyTls.input.checked,
            autoCreateUser: cbAutoCreate.input.checked,
            syncAttributesOnLogin: cbSyncLogin.input.checked,
            allowLocalFallback: cbLocalFallback.input.checked,
            bindDn: inBindDn.value.trim(),
            bindPassword: inBindPass.value ? inBindPass.value : undefined,
            baseDn: inBaseDn.value.trim(),
            userDnTemplate: inDnTpl.value.trim(),
            userFilter: inUserFilter.value.trim(),
            usernameAttr: inAttrUser.value.trim() || 'uid',
            displayNameAttr: inAttrName.value.trim() || 'displayName',
            emailAttr: inAttrMail.value.trim() || 'mail',
            memberOfAttr: inAttrGrp.value.trim() || 'memberOf',
            groupBaseDn: inGroupBase.value.trim(),
            groupFilter: inGroupFilter.value.trim(),
            allowedGroups: parseSemi(inAllowedGrps.value),
            adminGroups: parseSemi(inAdminGrps.value),
            defaultGroupId: selDefGroup.value,
            groupMappings: workingMappings.filter((m) => m.ldapGroup.trim().length > 0),
        };
    };
    const saveRow = el('div', { style: 'display:flex;justify-content:flex-end;gap:8px;' });
    const saveBtn = makeBtn('保存 LDAP 配置', 'primary');
    saveBtn.addEventListener('click', async () => {
        try {
            await apiJson('/admin/api/ldap/config', {
                method: 'PUT',
                body: JSON.stringify(collectFormConfig()),
            });
            ctx.notify('LDAP 配置已加密保存并即时生效');
            await renderLdapTab(container, ctx);
        }
        catch (err) {
            ctx.notify(err.message, true);
        }
    });
    saveRow.appendChild(saveBtn);
    mapCard.appendChild(saveRow);
    container.appendChild(mapCard);
    // ---- 3. Interactive Live Connection & User Login Diagnostic Tester ----
    const testCard = el('div', { className: 'dsh-mu-card', style: 'display:flex;flex-direction:column;gap:10px;' });
    testCard.appendChild(el('div', { style: 'font-size:14px;font-weight:700;', text: '在线连通性与域账号映射诊断测试' }));
    testCard.appendChild(el('div', {
        style: 'font-size:12px;color:var(--mu-muted);',
        text: '可使用当前表单参数直接发起实时探测（仅做协议握手与模拟解析，不会创建或修改本地数据库用户）。',
    }));
    const tRow = el('div', { style: 'display:flex;flex-wrap:wrap;gap:8px;align-items:center;' });
    const tUser = el('input', { className: 'dsh-mu-input', style: 'width:200px;' });
    tUser.placeholder = '可选：测试域账号用户名';
    const tPass = el('input', { className: 'dsh-mu-input', style: 'width:200px;' });
    tPass.type = 'password';
    tPass.placeholder = '可选：测试该域账号密码绑定';
    const runTestBtn = makeBtn('执行诊断测试', 'default');
    tRow.append(tUser, tPass, runTestBtn);
    testCard.appendChild(tRow);
    const testOut = el('div', {
        style: 'display:none;padding:12px;border-radius:10px;font-size:12.5px;line-height:1.6;',
    });
    testCard.appendChild(testOut);
    runTestBtn.addEventListener('click', async () => {
        runTestBtn.disabled = true;
        runTestBtn.textContent = '探测中...';
        testOut.style.display = 'none';
        try {
            const res = await apiJson('/admin/api/ldap/test', {
                method: 'POST',
                body: JSON.stringify({
                    config: collectFormConfig(),
                    testUsername: tUser.value.trim() || undefined,
                    testPassword: tPass.value || undefined,
                }),
            });
            const r = res.result;
            testOut.style.display = 'block';
            testOut.style.background = r.ok ? 'var(--mu-success-soft)' : 'var(--mu-danger-soft)';
            testOut.style.color = r.ok ? 'var(--mu-success)' : 'var(--mu-danger)';
            testOut.replaceChildren();
            testOut.appendChild(el('div', {
                style: 'font-weight:700;',
                text: `${r.ok ? '✓ 诊断通过' : '✕ 诊断未通过'} [阶段: ${r.stage} · 耗时: ${r.latencyMs}ms] — ${r.message}`,
            }));
            if (r.resolvedIdentity) {
                const id = r.resolvedIdentity;
                testOut.appendChild(el('div', {
                    style: 'color:var(--mu-text);margin-top:6px;font-family:var(--mu-mono);font-size:11.5px;',
                    text: `DN: ${id.dn}\n解析用户名: ${id.username} ｜ 显示名: ${id.displayName} ｜ 邮箱: ${id.email || '-'}\nLDAP 组 (${id.groups.length}): ${id.groups.join('; ') || '无'}\n映射 DSH 角色: ${id.mappedRole} ｜ 映射权限组: ${id.mappedGroupIds.join(', ') || '-'}`,
                }));
                testOut.lastElementChild.style.whiteSpace = 'pre-wrap';
            }
        }
        catch (err) {
            testOut.style.display = 'block';
            testOut.style.background = 'var(--mu-danger-soft)';
            testOut.style.color = 'var(--mu-danger)';
            testOut.textContent = `测试失败：${err.message}`;
        }
        finally {
            runTestBtn.disabled = false;
            runTestBtn.textContent = '执行诊断测试';
        }
    });
    container.appendChild(testCard);
}
//# sourceMappingURL=ldap-tab.js.map