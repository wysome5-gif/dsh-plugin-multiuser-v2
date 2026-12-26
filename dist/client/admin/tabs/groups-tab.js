import { apiJson, el, makeBadge, makeBtn } from '../../ui/theme.js';
export async function renderGroupsTab(container, ctx) {
    const groups = await ctx.loadGroups();
    container.replaceChildren();
    if (!ctx.selectedGroupId || !groups.some((g) => g.id === ctx.selectedGroupId)) {
        ctx.setSelectedGroup(groups[0]?.id ?? '');
    }
    const layout = el('div', {
        style: 'display:grid;grid-template-columns:250px 1fr;gap:16px;align-items:start;',
    });
    // ---- Left Column: Group List + Create New ----
    const leftCol = el('div', { style: 'display:flex;flex-direction:column;gap:8px;' });
    const newGrpBtn = makeBtn('+ 新建自定义权限组', 'primary');
    newGrpBtn.style.width = '100%';
    newGrpBtn.addEventListener('click', async () => {
        const name = prompt('请输入新权限组名称（如：数据分析组）：')?.trim();
        if (!name)
            return;
        try {
            const res = await apiJson('/admin/api/groups', {
                method: 'POST',
                body: JSON.stringify({
                    name,
                    description: '自定义角色与沙箱授权组',
                    pluginGrants: [
                        { pluginId: 'tool-todo', allowedTools: '*' },
                        { pluginId: 'tool-goal', allowedTools: '*' },
                        { pluginId: 'user-questions', allowedTools: '*' },
                    ],
                }),
            });
            ctx.setSelectedGroup(res.group.id);
            ctx.notify(`已创建权限组「${name}」`);
            await renderGroupsTab(container, ctx);
        }
        catch (err) {
            ctx.notify(err.message, true);
        }
    });
    leftCol.appendChild(newGrpBtn);
    for (const g of groups) {
        const isSel = g.id === ctx.selectedGroupId;
        const item = el('button', {
            className: 'dsh-mu-card',
            style: `width:100%;text-align:left;padding:12px 14px;cursor:pointer;display:flex;flex-direction:column;gap:5px;border-color:${isSel ? 'var(--mu-primary)' : 'var(--mu-border)'};background:${isSel ? 'var(--mu-primary-soft)' : 'var(--mu-surface)'};`,
        });
        item.type = 'button';
        const top = el('div', { style: 'display:flex;align-items:center;justify-content:space-between;gap:6px;' });
        top.appendChild(el('span', { style: 'font-size:13.5px;font-weight:700;color:var(--mu-text);', text: g.name }));
        if (g.isDefault)
            top.appendChild(makeBadge('默认组', 'primary'));
        else if (g.isSystem)
            top.appendChild(makeBadge('内置', 'neutral'));
        const meta = el('div', {
            style: 'font-size:11.5px;color:var(--mu-muted);',
            text: `${g.memberCount} 名成员 · ${g.pluginGrants.length} 插件 · ${g.modelGrants.length} 模型`,
        });
        item.append(top, meta);
        item.addEventListener('click', () => {
            ctx.setSelectedGroup(g.id);
            void renderGroupsTab(container, ctx);
        });
        leftCol.appendChild(item);
    }
    layout.appendChild(leftCol);
    // ---- Right Column: Selected Group Editor ----
    const selected = groups.find((g) => g.id === ctx.selectedGroupId);
    const rightCol = el('div', { style: 'display:flex;flex-direction:column;gap:14px;' });
    if (selected) {
        const mainCard = el('div', { className: 'dsh-mu-card', style: 'display:flex;flex-direction:column;gap:14px;' });
        const head = el('div', { style: 'display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;' });
        const hLeft = el('div', { style: 'display:flex;align-items:center;gap:8px;' });
        hLeft.append(el('span', { style: 'font-size:16px;font-weight:700;', text: selected.name }), el('code', { className: 'dsh-mu-code', text: selected.id }));
        head.appendChild(hLeft);
        const hActions = el('div', { style: 'display:flex;gap:6px;flex-wrap:wrap;' });
        const jumpPlug = makeBtn(`配置组插件 (${selected.pluginGrants.length})`, 'default', true);
        jumpPlug.addEventListener('click', () => ctx.navigate('plugins'));
        const jumpMod = makeBtn(`配置组模型 (${selected.modelGrants.length})`, 'default', true);
        jumpMod.addEventListener('click', () => ctx.navigate('models'));
        hActions.append(jumpPlug, jumpMod);
        if (!selected.isSystem) {
            const delBtn = makeBtn('删除该组', 'danger', true);
            delBtn.addEventListener('click', async () => {
                if (!confirm(`确定删除权限组「${selected.name}」？（组内成员将自动回退至标准成员组）`))
                    return;
                try {
                    await apiJson(`/admin/api/groups/${selected.id}`, { method: 'DELETE' });
                    ctx.setSelectedGroup('grp_standard');
                    ctx.notify('权限组已删除');
                    await renderGroupsTab(container, ctx);
                }
                catch (err) {
                    ctx.notify(err.message, true);
                }
            });
            hActions.appendChild(delBtn);
        }
        head.appendChild(hActions);
        mainCard.appendChild(head);
        const field = (lbl, node) => {
            const w = el('div', { style: 'display:flex;flex-direction:column;gap:4px;' });
            w.append(el('label', { style: 'font-size:12px;font-weight:600;color:var(--mu-muted);', text: lbl }), node);
            return w;
        };
        const g1 = el('div', { style: 'display:grid;grid-template-columns:1fr 1fr;gap:10px;' });
        const inName = el('input', { className: 'dsh-mu-input' });
        inName.value = selected.name;
        const inDesc = el('input', { className: 'dsh-mu-input' });
        inDesc.value = selected.description;
        const inQuota = el('input', { className: 'dsh-mu-input' });
        inQuota.type = 'number';
        inQuota.min = '0';
        inQuota.value = String(selected.dailyTokenLimit);
        const inSess = el('input', { className: 'dsh-mu-input' });
        inSess.type = 'number';
        inSess.min = '0';
        inSess.value = String(selected.maxSessions);
        g1.append(field('权限组名称', inName), field('职责说明', inDesc), field('组默认日 Token 配额 (0 = 不限)', inQuota), field('单账号最大并发登录会话数', inSess));
        const defRow = el('label', {
            style: 'display:inline-flex;align-items:center;gap:7px;font-size:12.5px;font-weight:500;cursor:pointer;',
        });
        const defCb = document.createElement('input');
        defCb.type = 'checkbox';
        defCb.checked = selected.isDefault;
        defRow.append(defCb, el('span', { text: '设为新建本地账号与未匹配规则 LDAP 域账号的默认权限组' }));
        // Sandbox Policy Template Section
        const sbxHeader = el('div', {
            style: 'font-size:13.5px;font-weight:700;padding-top:10px;border-top:1px solid var(--mu-border);',
            text: '组级差异化沙箱与资源配额策略',
        });
        const sp = selected.sandboxPolicy;
        const g2 = el('div', {
            style: 'display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:10px;',
        });
        const selMode = el('select', { className: 'dsh-mu-select' });
        selMode.append(new Option('继承宿主机全局开关', 'inherited'), new Option('启用读写沙箱 (enabled)', 'enabled'), new Option('只读工作区沙箱 (readonly)', 'readonly'), new Option('禁用一切脚本与文件执行 (disabled)', 'disabled'));
        selMode.value = sp.executionMode ?? 'inherited';
        const selNet = el('select', { className: 'dsh-mu-select' });
        selNet.append(new Option('继承宿主机网络配置', 'inherited'), new Option('断网硬隔离 (isolated)', 'isolated'), new Option('受控出口代理 (restricted-proxy)', 'restricted-proxy'), new Option('允许沙箱直接联网 (allow)', 'allow'));
        selNet.value = sp.networkPolicy ?? 'inherited';
        const inMem = el('input', { className: 'dsh-mu-input' });
        inMem.type = 'number';
        inMem.min = '64';
        inMem.value = String(sp.memoryLimitMb ?? 1024);
        const inCpu = el('input', { className: 'dsh-mu-input' });
        inCpu.type = 'number';
        inCpu.min = '1';
        inCpu.value = String(sp.cpuLimitSec ?? 30);
        const inProcs = el('input', { className: 'dsh-mu-input' });
        inProcs.type = 'number';
        inProcs.min = '8';
        inProcs.value = String(sp.maxProcs ?? 64);
        const inTimeout = el('input', { className: 'dsh-mu-input' });
        inTimeout.type = 'number';
        inTimeout.min = '1';
        inTimeout.value = String(Math.round((sp.timeoutMs ?? 30_000) / 1000));
        const inDisk = el('input', { className: 'dsh-mu-input' });
        inDisk.type = 'number';
        inDisk.min = '32';
        inDisk.value = String(sp.maxDiskMb ?? 2048);
        const inConc = el('input', { className: 'dsh-mu-input' });
        inConc.type = 'number';
        inConc.min = '1';
        inConc.max = '32';
        inConc.value = String(sp.maxConcurrentExecs ?? 4);
        g2.append(field('沙箱执行权限', selMode), field('沙箱网络隔离', selNet), field('单进程内存硬上限 (MB)', inMem), field('工作区磁盘配额 (MB)', inDisk), field('单命令超时时间 (秒)', inTimeout), field('CPU 时间上限 (秒)', inCpu), field('最大子进程数 (nproc)', inProcs), field('单用户最大并发任务数', inConc));
        const foot = el('div', { style: 'display:flex;justify-content:flex-end;gap:8px;padding-top:6px;' });
        const saveBtn = makeBtn('保存权限组策略', 'primary');
        saveBtn.addEventListener('click', async () => {
            try {
                await apiJson(`/admin/api/groups/${selected.id}`, {
                    method: 'PATCH',
                    body: JSON.stringify({
                        name: inName.value.trim(),
                        description: inDesc.value.trim(),
                        isDefault: defCb.checked,
                        dailyTokenLimit: Number.parseInt(inQuota.value || '0', 10) || 0,
                        maxSessions: Number.parseInt(inSess.value || '5', 10) || 5,
                        sandboxPolicy: {
                            executionMode: selMode.value,
                            networkPolicy: selNet.value,
                            memoryLimitMb: Number.parseInt(inMem.value || '1024', 10) || 1024,
                            cpuLimitSec: Number.parseInt(inCpu.value || '30', 10) || 30,
                            maxProcs: Number.parseInt(inProcs.value || '64', 10) || 64,
                            timeoutMs: (Number.parseInt(inTimeout.value || '30', 10) || 30) * 1000,
                            maxDiskMb: Number.parseInt(inDisk.value || '2048', 10) || 2048,
                            maxConcurrentExecs: Number.parseInt(inConc.value || '4', 10) || 4,
                        },
                    }),
                });
                ctx.notify(`权限组「${inName.value.trim()}」策略已保存并即时生效`);
                await renderGroupsTab(container, ctx);
            }
            catch (err) {
                ctx.notify(err.message, true);
            }
        });
        foot.appendChild(saveBtn);
        mainCard.append(g1, defRow, sbxHeader, g2, foot);
        rightCol.appendChild(mainCard);
    }
    layout.appendChild(rightCol);
    container.appendChild(layout);
}
//# sourceMappingURL=groups-tab.js.map