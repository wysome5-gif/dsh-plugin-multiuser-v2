import { apiJson, el, formatBytes, formatDateTime, formatTokens, makeBadge, makeBtn, } from '../../ui/theme.js';
export async function renderUsersTab(container, ctx) {
    const [users, groups] = await Promise.all([ctx.loadUsers(), ctx.loadGroups()]);
    container.replaceChildren();
    let searchQuery = '';
    let filterSource = 'all';
    let filterGroup = 'all';
    let filterStatus = 'all';
    const checkedIds = new Set();
    // ---- Top Toolbar: Filters + Create User Button ----
    const toolbar = el('div', {
        style: 'display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;margin-bottom:12px;',
    });
    const filterLeft = el('div', { style: 'display:flex;flex-wrap:wrap;gap:8px;align-items:center;' });
    const searchIn = el('input', {
        className: 'dsh-mu-input',
        style: 'width:210px;',
    });
    searchIn.placeholder = '搜索用户名 / 姓名 / 邮箱...';
    const sourceSel = el('select', { className: 'dsh-mu-select' });
    sourceSel.append(new Option('全部来源', 'all'), new Option('本地账号', 'local'), new Option('LDAP 域账号', 'ldap'));
    const groupSel = el('select', { className: 'dsh-mu-select' });
    groupSel.appendChild(new Option('全部权限组', 'all'));
    for (const g of groups) {
        groupSel.appendChild(new Option(g.name, g.id));
    }
    const statusSel = el('select', { className: 'dsh-mu-select' });
    statusSel.append(new Option('全部状态', 'all'), new Option('正常活跃', 'active'), new Option('已禁用 / 已过期', 'inactive'));
    filterLeft.append(searchIn, sourceSel, groupSel, statusSel);
    const newBtn = makeBtn('+ 新建本地账号', 'primary');
    toolbar.append(filterLeft, newBtn);
    container.appendChild(toolbar);
    // ---- Collapsible Create User Card ----
    const createCard = el('form', {
        className: 'dsh-mu-card',
        style: 'display:none;flex-direction:column;gap:12px;margin-bottom:14px;border-color:var(--mu-primary);',
    });
    createCard.appendChild(el('div', { style: 'font-size:14px;font-weight:700;', text: '新建本地工作台账号' }));
    const cGrid = el('div', {
        style: 'display:grid;grid-template-columns:repeat(auto-fit,minmax(175px,1fr));gap:10px;',
    });
    const makeLabeled = (label, node) => {
        const w = el('div', { style: 'display:flex;flex-direction:column;gap:4px;' });
        w.append(el('label', { style: 'font-size:11.5px;font-weight:600;color:var(--mu-muted);', text: label }), node);
        return w;
    };
    const inUsername = el('input', { className: 'dsh-mu-input' });
    inUsername.placeholder = '如 alice';
    inUsername.required = true;
    const inDisplay = el('input', { className: 'dsh-mu-input' });
    inDisplay.placeholder = '如 张三';
    const inEmail = el('input', { className: 'dsh-mu-input' });
    inEmail.type = 'email';
    inEmail.placeholder = 'alice@company.com';
    const inPass = el('input', { className: 'dsh-mu-input' });
    inPass.type = 'password';
    inPass.placeholder = '至少 8 位强密码';
    inPass.required = true;
    const inRole = el('select', { className: 'dsh-mu-select' });
    inRole.append(new Option('普通成员 (user)', 'user'), new Option('超级管理员 (admin)', 'admin'));
    const inGroup = el('select', { className: 'dsh-mu-select' });
    const defGrp = groups.find((g) => g.isDefault) ?? groups[0];
    for (const g of groups) {
        const opt = new Option(`${g.name}${g.isDefault ? ' (默认)' : ''}`, g.id);
        if (defGrp && g.id === defGrp.id)
            opt.selected = true;
        inGroup.appendChild(opt);
    }
    const inQuota = el('input', { className: 'dsh-mu-input' });
    inQuota.type = 'number';
    inQuota.min = '0';
    inQuota.placeholder = '0 = 继承权限组或不限';
    const inExpiry = el('input', { className: 'dsh-mu-input' });
    inExpiry.type = 'date';
    inRole.addEventListener('change', () => {
        inGroup.disabled = inRole.value === 'admin';
    });
    cGrid.append(makeLabeled('登录用户名 *', inUsername), makeLabeled('显示名称', inDisplay), makeLabeled('邮箱', inEmail), makeLabeled('初始密码 *', inPass), makeLabeled('系统角色', inRole), makeLabeled('所属权限组', inGroup), makeLabeled('个人日 Token 配额', inQuota), makeLabeled('账号到期日 (可选)', inExpiry));
    const cFoot = el('div', { style: 'display:flex;justify-content:flex-end;gap:8px;' });
    const cCancel = makeBtn('收起', 'default');
    cCancel.addEventListener('click', () => {
        createCard.style.display = 'none';
    });
    const cSubmit = makeBtn('创建账号', 'primary');
    cSubmit.type = 'submit';
    cFoot.append(cCancel, cSubmit);
    createCard.append(cGrid, cFoot);
    newBtn.addEventListener('click', () => {
        createCard.style.display = createCard.style.display === 'none' ? 'flex' : 'none';
    });
    createCard.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        try {
            const expiresAt = inExpiry.value ? new Date(`${inExpiry.value}T23:59:59`).getTime() : null;
            await apiJson('/admin/api/users', {
                method: 'POST',
                body: JSON.stringify({
                    username: inUsername.value.trim(),
                    displayName: inDisplay.value.trim() || undefined,
                    email: inEmail.value.trim() || undefined,
                    password: inPass.value,
                    role: inRole.value,
                    groupId: inRole.value === 'user' ? inGroup.value : null,
                    dailyTokenLimit: Number.parseInt(inQuota.value || '0', 10) || 0,
                    expiresAt,
                }),
            });
            ctx.notify(`账号 ${inUsername.value.trim()} 创建成功`);
            await renderUsersTab(container, ctx);
        }
        catch (err) {
            ctx.notify(err.message, true);
        }
    });
    container.appendChild(createCard);
    // ---- Batch Operations Bar ----
    const batchBar = el('div', {
        className: 'dsh-mu-card',
        style: 'display:none;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;padding:10px 14px;margin-bottom:12px;background:var(--mu-primary-soft);border-color:var(--mu-primary);',
    });
    const batchCount = el('span', { style: 'font-size:12.5px;font-weight:600;color:var(--mu-primary);' });
    const batchOps = el('div', { style: 'display:flex;flex-wrap:wrap;gap:6px;align-items:center;' });
    const batchGroupSel = el('select', { className: 'dsh-mu-select', style: 'padding:4px 8px;font-size:12px;' });
    for (const g of groups) {
        batchGroupSel.appendChild(new Option(`设为: ${g.name}`, g.id));
    }
    const runBatch = async (operation, groupId) => {
        if (checkedIds.size === 0)
            return;
        try {
            const res = await apiJson('/admin/api/users/batch', {
                method: 'POST',
                body: JSON.stringify({ userIds: [...checkedIds], operation, groupId }),
            });
            ctx.notify(`批量操作已完成（影响 ${res.affected} 个账号）`);
            await renderUsersTab(container, ctx);
        }
        catch (err) {
            ctx.notify(err.message, true);
        }
    };
    const bAssignBtn = makeBtn('应用权限组', 'primary', true);
    bAssignBtn.addEventListener('click', () => { void runBatch('assign-group', batchGroupSel.value); });
    const bEnableBtn = makeBtn('批量启用', 'default', true);
    bEnableBtn.addEventListener('click', () => { void runBatch('enable'); });
    const bDisableBtn = makeBtn('批量禁用', 'default', true);
    bDisableBtn.addEventListener('click', () => { void runBatch('disable'); });
    const bKickBtn = makeBtn('批量踢下线', 'default', true);
    bKickBtn.addEventListener('click', () => { void runBatch('kick'); });
    const bResetSbx = makeBtn('批量重置沙箱', 'danger', true);
    bResetSbx.addEventListener('click', () => {
        if (confirm(`确定重置所选 ${checkedIds.size} 个用户的沙箱缓存与进程？（工作区文件将保留）`)) {
            void runBatch('reset-sandbox');
        }
    });
    batchOps.append(batchGroupSel, bAssignBtn, bEnableBtn, bDisableBtn, bKickBtn, bResetSbx);
    batchBar.append(batchCount, batchOps);
    container.appendChild(batchBar);
    // ---- Users Table Container ----
    const tableCard = el('div', { className: 'dsh-mu-card', style: 'padding:0;overflow:auto;' });
    container.appendChild(tableCard);
    const updateBatchBar = () => {
        batchBar.style.display = checkedIds.size > 0 ? 'flex' : 'none';
        batchCount.textContent = `已勾选 ${checkedIds.size} 个账号`;
    };
    const openUserInspector = async (userId) => {
        const prevInspector = document.getElementById('dsh-mu-user-inspector');
        if (prevInspector)
            prevInspector.remove();
        const backdrop = el('div', { className: 'dsh-mu-root dsh-mu-drawer-backdrop', style: 'z-index:2147482920;' });
        backdrop.id = 'dsh-mu-user-inspector';
        const drawer = el('div', { className: 'dsh-mu-drawer', style: 'width:min(520px,95vw);' });
        const dHead = el('div', {
            style: 'display:flex;align-items:center;justify-content:space-between;padding:15px 20px;border-bottom:1px solid var(--mu-border);',
        });
        dHead.appendChild(el('div', { style: 'font-size:15px;font-weight:700;', text: '账号治理与有效权限详情' }));
        const closeB = makeBtn('关闭', 'default', true);
        closeB.addEventListener('click', () => backdrop.remove());
        dHead.appendChild(closeB);
        const dBody = el('div', { style: 'flex:1;overflow:auto;padding:16px 20px;display:flex;flex-direction:column;gap:14px;' });
        drawer.append(dHead, dBody);
        backdrop.appendChild(drawer);
        backdrop.addEventListener('click', (e) => {
            if (e.target === backdrop)
                backdrop.remove();
        });
        document.body.appendChild(backdrop);
        const loadDetail = async () => {
            dBody.replaceChildren(el('div', { style: 'font-size:13px;color:var(--mu-muted);', text: '加载详情中...' }));
            try {
                const detail = await apiJson(`/admin/api/users/${userId}/detail`);
                const u = detail.user;
                dBody.replaceChildren();
                // 1. Profile & Group Edit Card
                const editCard = el('div', { className: 'dsh-mu-card', style: 'display:flex;flex-direction:column;gap:10px;' });
                const headLine = el('div', { style: 'display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:6px;' });
                headLine.append(el('span', { style: 'font-size:14px;font-weight:700;', text: `${u.username}` }), makeBadge(u.authSource === 'ldap' ? 'LDAP 域账号' : '本地账号', u.authSource === 'ldap' ? 'primary' : 'neutral'));
                editCard.appendChild(headLine);
                if (u.externalDn) {
                    editCard.appendChild(el('code', { className: 'dsh-mu-code', style: 'word-break:break-all;', text: `DN: ${u.externalDn}` }));
                }
                const fGrid = el('div', { style: 'display:grid;grid-template-columns:1fr 1fr;gap:8px;' });
                const eDisplay = el('input', { className: 'dsh-mu-input' });
                eDisplay.value = u.displayName;
                const eEmail = el('input', { className: 'dsh-mu-input' });
                eEmail.value = u.email;
                const eRole = el('select', { className: 'dsh-mu-select' });
                eRole.append(new Option('普通成员', 'user'), new Option('超级管理员', 'admin'));
                eRole.value = u.role;
                const eGroup = el('select', { className: 'dsh-mu-select' });
                eGroup.appendChild(new Option('（无主权限组）', ''));
                for (const g of groups) {
                    eGroup.appendChild(new Option(g.name, g.id));
                }
                eGroup.value = u.groupId ?? '';
                const eQuota = el('input', { className: 'dsh-mu-input' });
                eQuota.type = 'number';
                eQuota.min = '0';
                eQuota.value = String(u.dailyTokenLimit);
                const eMaxSess = el('input', { className: 'dsh-mu-input' });
                eMaxSess.type = 'number';
                eMaxSess.min = '0';
                eMaxSess.value = String(u.maxSessions);
                const eExpiry = el('input', { className: 'dsh-mu-input' });
                eExpiry.type = 'date';
                if (u.expiresAt) {
                    eExpiry.value = new Date(u.expiresAt).toISOString().slice(0, 10);
                }
                const eNewPass = el('input', { className: 'dsh-mu-input' });
                eNewPass.type = 'password';
                eNewPass.placeholder = u.authSource === 'ldap' ? 'LDAP 托管不可重置' : '留空不修改';
                eNewPass.disabled = u.authSource === 'ldap';
                fGrid.append(makeLabeled('显示名称', eDisplay), makeLabeled('邮箱', eEmail), makeLabeled('系统角色', eRole), makeLabeled('主权限组', eGroup), makeLabeled('个人日配额 (0=继承组)', eQuota), makeLabeled('最大并发会话 (0=继承)', eMaxSess), makeLabeled('账号到期日期', eExpiry), makeLabeled('重置本地密码', eNewPass));
                // Per-User Sandbox Policy Override
                const sbxTitle = el('div', {
                    style: 'font-size:12px;font-weight:700;color:var(--mu-muted);padding-top:6px;border-top:1px solid var(--mu-border);',
                    text: '个人沙箱策略覆盖（留为“继承”则自动采用权限组配置）',
                });
                const sGrid = el('div', { style: 'display:grid;grid-template-columns:1fr 1fr;gap:8px;' });
                const sMode = el('select', { className: 'dsh-mu-select' });
                sMode.append(new Option('继承权限组', 'inherited'), new Option('启用读写沙箱 (enabled)', 'enabled'), new Option('只读沙箱 (readonly)', 'readonly'), new Option('禁用沙箱执行 (disabled)', 'disabled'));
                sMode.value = u.sandboxPolicy.executionMode ?? 'inherited';
                const sNet = el('select', { className: 'dsh-mu-select' });
                sNet.append(new Option('继承权限组', 'inherited'), new Option('完全断网 (isolated)', 'isolated'), new Option('受控出口代理 (restricted-proxy)', 'restricted-proxy'), new Option('允许联网 (allow)', 'allow'));
                sNet.value = u.sandboxPolicy.networkPolicy ?? 'inherited';
                const sDisk = el('input', { className: 'dsh-mu-input' });
                sDisk.type = 'number';
                sDisk.placeholder = '继承 (MB)';
                sDisk.value = u.sandboxPolicy.maxDiskMb ? String(u.sandboxPolicy.maxDiskMb) : '';
                const sMem = el('input', { className: 'dsh-mu-input' });
                sMem.type = 'number';
                sMem.placeholder = '继承 (MB)';
                sMem.value = u.sandboxPolicy.memoryLimitMb ? String(u.sandboxPolicy.memoryLimitMb) : '';
                sGrid.append(makeLabeled('沙箱执行模式', sMode), makeLabeled('沙箱网络策略', sNet), makeLabeled('磁盘配额上限 (MB)', sDisk), makeLabeled('内存上限 (MB)', sMem));
                const saveBtn = makeBtn('保存账号与沙箱策略', 'primary');
                saveBtn.addEventListener('click', async () => {
                    try {
                        const sandboxPolicy = {
                            executionMode: sMode.value,
                            networkPolicy: sNet.value,
                        };
                        if (Number.parseInt(sDisk.value, 10) > 0)
                            sandboxPolicy.maxDiskMb = Number.parseInt(sDisk.value, 10);
                        if (Number.parseInt(sMem.value, 10) > 0)
                            sandboxPolicy.memoryLimitMb = Number.parseInt(sMem.value, 10);
                        await apiJson(`/admin/api/users/${u.id}`, {
                            method: 'PATCH',
                            body: JSON.stringify({
                                displayName: eDisplay.value.trim(),
                                email: eEmail.value.trim(),
                                role: eRole.value,
                                groupId: eGroup.value || null,
                                dailyTokenLimit: Number.parseInt(eQuota.value || '0', 10) || 0,
                                maxSessions: Number.parseInt(eMaxSess.value || '0', 10) || 0,
                                expiresAt: eExpiry.value ? new Date(`${eExpiry.value}T23:59:59`).getTime() : null,
                                resetPassword: eNewPass.value || undefined,
                                sandboxPolicy,
                            }),
                        });
                        ctx.notify('账号配置已更新');
                        await loadDetail();
                        await renderUsersTab(container, ctx);
                    }
                    catch (err) {
                        ctx.notify(err.message, true);
                    }
                });
                editCard.append(fGrid, sbxTitle, sGrid, saveBtn);
                dBody.appendChild(editCard);
                // 2. Effective Permissions Summary Card + Quick Jump
                const eff = detail.effective;
                const effCard = el('div', { className: 'dsh-mu-card', style: 'display:flex;flex-direction:column;gap:8px;' });
                effCard.appendChild(el('div', { style: 'font-size:13.5px;font-weight:700;', text: '合并生效权限预览 (权限组 ∪ 个人覆盖)' }));
                effCard.appendChild(el('div', {
                    style: 'font-size:12px;color:var(--mu-muted);line-height:1.55;',
                    text: u.role === 'admin'
                        ? '管理员拥有全部模型、插件与宿主机控制权限。'
                        : `生效模型：${eff.modelGrants.length} 个 ｜ 生效业务插件：${eff.pluginGrants.length} 项 ｜ 生效日配额：${eff.dailyTokenLimit > 0 ? formatTokens(eff.dailyTokenLimit) : '不限额'} ｜ 沙箱：${eff.sandboxPolicy.executionMode} (${eff.sandboxPolicy.networkPolicy}, 磁盘 ${formatBytes(eff.sandboxPolicy.maxDiskBytes)})`,
                }));
                if (u.role === 'user') {
                    const jumpRow = el('div', { style: 'display:flex;gap:8px;flex-wrap:wrap;' });
                    const jPlug = makeBtn('微调该用户插件', 'default', true);
                    jPlug.addEventListener('click', () => {
                        backdrop.remove();
                        ctx.setSelectedUser(u.id);
                        ctx.navigate('plugins');
                    });
                    const jMod = makeBtn('微调该用户模型', 'default', true);
                    jMod.addEventListener('click', () => {
                        backdrop.remove();
                        ctx.setSelectedUser(u.id);
                        ctx.navigate('models');
                    });
                    jumpRow.append(jPlug, jMod);
                    effCard.appendChild(jumpRow);
                }
                dBody.appendChild(effCard);
                // 3. Sandbox Operations & Storage Card
                if (detail.sandbox) {
                    const sbx = detail.sandbox;
                    const sCard = el('div', { className: 'dsh-mu-card', style: 'display:flex;flex-direction:column;gap:8px;' });
                    sCard.appendChild(el('div', {
                        style: 'font-size:13.5px;font-weight:700;',
                        text: `沙箱运维 (${sbx.provider} · 活跃进程 ${sbx.activeExecutions} · 磁盘 ${formatBytes(sbx.storage.totalBytes)})`,
                    }));
                    const sOps = el('div', { style: 'display:flex;flex-wrap:wrap;gap:6px;' });
                    const runReset = async (mode, confirmMsg) => {
                        if (!confirm(confirmMsg))
                            return;
                        try {
                            await apiJson(`/admin/api/users/${u.id}/reset-sandbox`, {
                                method: 'POST',
                                body: JSON.stringify({ mode }),
                            });
                            ctx.notify('沙箱运维操作已执行');
                            await loadDetail();
                            await renderUsersTab(container, ctx);
                        }
                        catch (err) {
                            ctx.notify(err.message, true);
                        }
                    };
                    const kBtn = makeBtn('强杀运行进程', 'default', true);
                    kBtn.addEventListener('click', () => { void runReset('kill', `确定终止 ${u.username} 当前正在运行的所有沙箱进程？`); });
                    const vBtn = makeBtn('重置 Venv 与缓存', 'default', true);
                    vBtn.addEventListener('click', () => { void runReset('tmp_venv', `确定清理 ${u.username} 的 Python 虚拟环境与临时目录？（保留工作区文件）`); });
                    const wBtn = makeBtn('彻底清空工作区', 'danger', true);
                    wBtn.addEventListener('click', () => { void runReset('full_wipe', `高危操作：确定永久清空 ${u.username} 的工作区所有文件与虚拟环境？`); });
                    sOps.append(kBtn, vBtn, wBtn);
                    sCard.appendChild(sOps);
                    dBody.appendChild(sCard);
                }
            }
            catch (err) {
                dBody.replaceChildren(el('div', { style: 'color:var(--mu-danger);font-size:13px;', text: err.message }));
            }
        };
        await loadDetail();
    };
    const renderTable = () => {
        tableCard.replaceChildren();
        const q = searchQuery.trim().toLowerCase();
        const filtered = users.filter((u) => {
            if (filterSource !== 'all' && u.authSource !== filterSource)
                return false;
            if (filterGroup !== 'all' && u.groupId !== filterGroup && !u.extraGroupIds.includes(filterGroup)) {
                return false;
            }
            const isAct = u.effective ? u.effective.isAccountActive : u.status === 'active';
            if (filterStatus === 'active' && !isAct)
                return false;
            if (filterStatus === 'inactive' && isAct)
                return false;
            if (!q)
                return true;
            return `${u.username} ${u.displayName} ${u.email} ${u.note}`.toLowerCase().includes(q);
        });
        const tbl = el('table', { className: 'dsh-mu-table' });
        const thead = el('thead');
        const hr = el('tr');
        const allCb = document.createElement('input');
        allCb.type = 'checkbox';
        allCb.checked = filtered.length > 0 && filtered.every((u) => checkedIds.has(u.id));
        allCb.addEventListener('change', () => {
            if (allCb.checked)
                filtered.forEach((u) => checkedIds.add(u.id));
            else
                filtered.forEach((u) => checkedIds.delete(u.id));
            updateBatchBar();
            renderTable();
        });
        const thCheck = el('th', { style: 'width:32px;' });
        thCheck.appendChild(allCb);
        hr.appendChild(thCheck);
        for (const h of ['账号 / 来源', '角色与权限组', '状态', '生效授权', '今日用量 / 配额', '沙箱与磁盘', '操作']) {
            hr.appendChild(el('th', { text: h }));
        }
        thead.appendChild(hr);
        const tbody = el('tbody');
        if (filtered.length === 0) {
            const tr = el('tr');
            const td = el('td', { style: 'text-align:center;color:var(--mu-muted);padding:24px;', text: '没有符合筛选条件的账号' });
            td.colSpan = 8;
            tr.appendChild(td);
            tbody.appendChild(tr);
        }
        for (const u of filtered) {
            const tr = el('tr');
            const tdCb = el('td');
            const cb = document.createElement('input');
            cb.type = 'checkbox';
            cb.checked = checkedIds.has(u.id);
            cb.addEventListener('change', () => {
                if (cb.checked)
                    checkedIds.add(u.id);
                else
                    checkedIds.delete(u.id);
                updateBatchBar();
            });
            tdCb.appendChild(cb);
            tr.appendChild(tdCb);
            // Account / Source
            const tdUser = el('td');
            const uLine = el('div', { style: 'display:flex;align-items:center;gap:6px;font-weight:600;' });
            uLine.append(el('span', { text: u.displayName && u.displayName !== u.username ? `${u.displayName} (${u.username})` : u.username }), makeBadge(u.authSource === 'ldap' ? 'LDAP' : '本地', u.authSource === 'ldap' ? 'primary' : 'neutral'));
            tdUser.appendChild(uLine);
            if (u.email || u.lastLoginAt) {
                tdUser.appendChild(el('div', {
                    style: 'font-size:11px;color:var(--mu-muted);margin-top:2px;',
                    text: [u.email, u.lastLoginAt ? `最近登录 ${formatDateTime(u.lastLoginAt)}` : ''].filter(Boolean).join(' · '),
                }));
            }
            tr.appendChild(tdUser);
            // Role & Groups
            const tdRole = el('td');
            if (u.role === 'admin') {
                tdRole.appendChild(makeBadge('超级管理员', 'primary'));
            }
            else {
                const gNames = u.effective?.groupNames ?? [];
                if (gNames.length > 0) {
                    const wrap = el('div', { style: 'display:flex;flex-wrap:wrap;gap:4px;' });
                    gNames.forEach((gn) => wrap.appendChild(makeBadge(gn, 'neutral')));
                    tdRole.appendChild(wrap);
                }
                else {
                    tdRole.appendChild(el('span', { style: 'color:var(--mu-muted);font-size:12px;', text: '单独授权' }));
                }
            }
            tr.appendChild(tdRole);
            // Status
            const tdStat = el('td');
            const isAct = u.effective ? u.effective.isAccountActive : u.status === 'active';
            if (isAct) {
                tdStat.appendChild(makeBadge(u.activeSessionCount ? `在线 (${u.activeSessionCount})` : '正常', 'success'));
            }
            else if (u.effective?.inactiveReason === 'expired') {
                tdStat.appendChild(makeBadge('已过期', 'warning'));
            }
            else {
                tdStat.appendChild(makeBadge('已禁用', 'danger'));
            }
            tr.appendChild(tdStat);
            // Effective Grants
            const tdGrants = el('td');
            if (u.role === 'admin') {
                tdGrants.appendChild(el('span', { style: 'font-size:12px;color:var(--mu-muted);', text: '全部权限' }));
            }
            else {
                const mCnt = u.effective?.modelCount ?? u.modelGrants.length;
                const pCnt = u.effective?.pluginCount ?? u.pluginGrants.length;
                tdGrants.appendChild(el('span', {
                    style: `font-size:12px;font-weight:500;color:${mCnt === 0 ? 'var(--mu-warning)' : 'var(--mu-text-2)'};`,
                    text: `插件 ${pCnt} · 模型 ${mCnt}${mCnt === 0 ? ' ⚠' : ''}`,
                }));
            }
            tr.appendChild(tdGrants);
            // Quota
            const effLim = u.effective?.dailyTokenLimit ?? u.dailyTokenLimit;
            tr.appendChild(el('td', {
                style: 'font-variant-numeric:tabular-nums;',
                text: `${formatTokens(u.usageToday.totalTokens)} / ${effLim > 0 ? formatTokens(effLim) : '∞'}`,
            }));
            // Sandbox & Disk
            const tdSbx = el('td');
            if (u.sandbox && 'storage' in u.sandbox) {
                const s = u.sandbox;
                tdSbx.append(el('div', { style: 'font-size:12px;font-weight:500;', text: `${s.provider} (${s.policy.executionMode})` }), el('div', {
                    style: 'font-size:11px;color:var(--mu-muted);',
                    text: `${formatBytes(s.storage.totalBytes)} / ${formatBytes(s.policy.maxDiskBytes)}`,
                }));
            }
            else {
                tdSbx.appendChild(el('span', { style: 'font-size:12px;color:var(--mu-muted);', text: u.sandbox?.state ?? '主机直连' }));
            }
            tr.appendChild(tdSbx);
            // Actions
            const tdOps = el('td');
            const opsWrap = el('div', { style: 'display:flex;gap:5px;flex-wrap:wrap;' });
            const detailBtn = makeBtn('治理', 'primary', true);
            detailBtn.addEventListener('click', () => { void openUserInspector(u.id); });
            const toggleBtn = makeBtn(u.status === 'active' ? '禁用' : '启用', 'default', true);
            toggleBtn.addEventListener('click', async () => {
                try {
                    await apiJson(`/admin/api/users/${u.id}`, {
                        method: 'PATCH',
                        body: JSON.stringify({ status: u.status === 'active' ? 'disabled' : 'active' }),
                    });
                    ctx.notify('账号状态已更新');
                    await renderUsersTab(container, ctx);
                }
                catch (err) {
                    ctx.notify(err.message, true);
                }
            });
            const kickBtn = makeBtn('踢下线', 'default', true);
            kickBtn.addEventListener('click', async () => {
                try {
                    await apiJson(`/admin/api/users/${u.id}/kick`, { method: 'POST' });
                    ctx.notify(`已强制下线 ${u.username} 并终止活跃沙箱任务`);
                    await renderUsersTab(container, ctx);
                }
                catch (err) {
                    ctx.notify(err.message, true);
                }
            });
            const delBtn = makeBtn('删除', 'danger', true);
            delBtn.addEventListener('click', async () => {
                if (!confirm(`确定永久删除账号 "${u.username}"？（关联会话与授权将立即吊销）`))
                    return;
                try {
                    await apiJson(`/admin/api/users/${u.id}`, { method: 'DELETE' });
                    ctx.notify(`已删除账号 ${u.username}`);
                    await renderUsersTab(container, ctx);
                }
                catch (err) {
                    ctx.notify(err.message, true);
                }
            });
            opsWrap.append(detailBtn, toggleBtn, kickBtn, delBtn);
            tdOps.appendChild(opsWrap);
            tr.appendChild(tdOps);
            tbody.appendChild(tr);
        }
        tbl.append(thead, tbody);
        tableCard.appendChild(tbl);
    };
    searchIn.addEventListener('input', () => {
        searchQuery = searchIn.value;
        renderTable();
    });
    sourceSel.addEventListener('change', () => {
        filterSource = sourceSel.value;
        renderTable();
    });
    groupSel.addEventListener('change', () => {
        filterGroup = groupSel.value;
        renderTable();
    });
    statusSel.addEventListener('change', () => {
        filterStatus = statusSel.value;
        renderTable();
    });
    renderTable();
}
//# sourceMappingURL=users-tab.js.map