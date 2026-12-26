import { apiJson, el, makeBadge, makeBtn } from '../../ui/theme.js';
let lastModelTargetMode = 'group';
export async function renderModelsTab(container, ctx) {
    const [users, groups, catalogModels] = await Promise.all([
        ctx.loadUsers(),
        ctx.loadGroups(),
        ctx.loadModels(),
    ]);
    container.replaceChildren();
    const regularUsers = users.filter((u) => u.role === 'user');
    if (!ctx.selectedGroupId || !groups.some((g) => g.id === ctx.selectedGroupId)) {
        ctx.setSelectedGroup(groups[0]?.id ?? '');
    }
    if (!ctx.selectedUserId || !users.some((u) => u.id === ctx.selectedUserId)) {
        ctx.setSelectedUser(regularUsers[0]?.id ?? users[0]?.id ?? '');
    }
    let targetMode = lastModelTargetMode;
    if (targetMode === 'user' && users.length === 0)
        targetMode = 'group';
    const targetGroup = groups.find((g) => g.id === ctx.selectedGroupId);
    const targetUser = users.find((u) => u.id === ctx.selectedUserId);
    // ---- Target Switcher ----
    const targetBar = el('div', {
        className: 'dsh-mu-card',
        style: 'display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;padding:12px 16px;margin-bottom:14px;',
    });
    const left = el('div', { style: 'display:flex;align-items:center;gap:10px;flex-wrap:wrap;' });
    const seg = el('div', { style: 'display:inline-flex;padding:3px;border-radius:9px;background:var(--mu-surface-2);gap:3px;' });
    const bGrp = makeBtn('按角色权限组授权（推荐）', targetMode === 'group' ? 'primary' : 'default', true);
    const bUsr = makeBtn('按单用户额外授权', targetMode === 'user' ? 'primary' : 'default', true);
    bGrp.addEventListener('click', () => {
        lastModelTargetMode = 'group';
        void renderModelsTab(container, ctx);
    });
    bUsr.addEventListener('click', () => {
        lastModelTargetMode = 'user';
        void renderModelsTab(container, ctx);
    });
    seg.append(bGrp, bUsr);
    const picker = el('select', { className: 'dsh-mu-select' });
    if (targetMode === 'group') {
        for (const g of groups) {
            const opt = new Option(`${g.name} (${g.memberCount} 人)`, g.id);
            opt.selected = g.id === ctx.selectedGroupId;
            picker.appendChild(opt);
        }
        picker.addEventListener('change', () => {
            ctx.setSelectedGroup(picker.value);
            void renderModelsTab(container, ctx);
        });
    }
    else {
        for (const u of users) {
            const opt = new Option(`${u.displayName || u.username} (@${u.username})`, u.id);
            opt.selected = u.id === ctx.selectedUserId;
            picker.appendChild(opt);
        }
        picker.addEventListener('change', () => {
            ctx.setSelectedUser(picker.value);
            void renderModelsTab(container, ctx);
        });
    }
    left.append(seg, picker);
    const countBadge = makeBadge('', 'primary');
    targetBar.append(left, countBadge);
    container.appendChild(targetBar);
    if (targetMode === 'user' && targetUser?.role === 'admin') {
        const card = el('div', {
            className: 'dsh-mu-card',
            style: 'padding:20px;border-color:var(--mu-primary);background:var(--mu-primary-soft);',
            text: `管理员「${targetUser.username}」默认允许使用宿主机配置的全部 Provider 与模型。`,
        });
        container.appendChild(card);
        countBadge.textContent = '全部模型';
        return;
    }
    // Merge live catalog models + currently saved grants (so custom/wildcard grants always appear!)
    const initialGrants = targetMode === 'group' ? (targetGroup?.modelGrants ?? []) : (targetUser?.modelGrants ?? []);
    const selectedKeys = new Set(initialGrants.map((g) => `${g.providerId}::${g.modelId}`));
    const defInit = initialGrants.find((g) => g.isDefault);
    let defaultKey = defInit ? `${defInit.providerId}::${defInit.modelId}` : '';
    const modelPoolMap = new Map();
    // Always offer global wildcard `*/*` option at top for quick team onboarding
    modelPoolMap.set('*::*', { providerId: '*', modelId: '*', displayName: '允许宿主机已配置的全部模型 (*/*)' });
    for (const m of catalogModels) {
        modelPoolMap.set(`${m.providerId}::${m.modelId}`, m);
    }
    for (const g of initialGrants) {
        const k = `${g.providerId}::${g.modelId}`;
        if (!modelPoolMap.has(k)) {
            modelPoolMap.set(k, { providerId: g.providerId, modelId: g.modelId, displayName: g.modelId });
        }
    }
    // Manual Custom Model Entry Row
    const customCard = el('div', {
        className: 'dsh-mu-card',
        style: 'display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin-bottom:14px;padding:10px 14px;',
    });
    customCard.appendChild(el('span', { style: 'font-size:12.5px;font-weight:600;', text: '手动添加模型规则：' }));
    const inProv = el('input', { className: 'dsh-mu-input', style: 'width:170px;' });
    inProv.placeholder = 'providerId（如 deepseek-official 或 *）';
    const inMod = el('input', { className: 'dsh-mu-input', style: 'width:190px;' });
    inMod.placeholder = 'modelId（如 deepseek-chat 或 *）';
    const addCustomBtn = makeBtn('+ 添加并勾选', 'default', true);
    addCustomBtn.addEventListener('click', () => {
        const p = inProv.value.trim();
        const m = inMod.value.trim();
        if (!p || !m)
            return;
        const k = `${p}::${m}`;
        modelPoolMap.set(k, { providerId: p, modelId: m, displayName: m });
        selectedKeys.add(k);
        if (!defaultKey && p !== '*' && m !== '*')
            defaultKey = k;
        inProv.value = '';
        inMod.value = '';
        renderList();
    });
    customCard.append(inProv, inMod, addCustomBtn);
    container.appendChild(customCard);
    const listWrap = el('div', { style: 'display:flex;flex-direction:column;gap:12px;' });
    container.appendChild(listWrap);
    const saveBar = el('div', {
        style: 'position:sticky;bottom:0;margin-top:16px;padding:12px 16px;border-radius:12px;background:var(--mu-surface);border:1px solid var(--mu-border);display:flex;align-items:center;justify-content:space-between;',
    });
    const saveInfo = el('span', { style: 'font-size:12.5px;color:var(--mu-text-2);' });
    const saveBtn = makeBtn('保存模型授权', 'primary');
    saveBtn.addEventListener('click', async () => {
        const grants = [...selectedKeys].map((k) => {
            const idx = k.indexOf('::');
            const providerId = k.slice(0, idx);
            const modelId = k.slice(idx + 2);
            return { providerId, modelId, isDefault: defaultKey === k };
        });
        try {
            if (targetMode === 'group' && targetGroup) {
                await apiJson(`/admin/api/groups/${targetGroup.id}`, {
                    method: 'PATCH',
                    body: JSON.stringify({ modelGrants: grants }),
                });
                ctx.notify(`已保存权限组「${targetGroup.name}」的 ${grants.length} 条模型授权`);
            }
            else if (targetMode === 'user' && targetUser) {
                await apiJson(`/admin/api/users/${targetUser.id}/models`, {
                    method: 'PUT',
                    body: JSON.stringify({ grants }),
                });
                ctx.notify(`已保存用户「${targetUser.username}」的 ${grants.length} 条模型授权`);
            }
            await renderModelsTab(container, ctx);
        }
        catch (err) {
            ctx.notify(err.message, true);
        }
    });
    saveBar.append(saveInfo, saveBtn);
    container.appendChild(saveBar);
    const renderList = () => {
        countBadge.textContent = `已选 ${selectedKeys.size} 项`;
        saveInfo.textContent = `当前目标：${targetMode === 'group' ? targetGroup?.name : targetUser?.username} ｜ 已授权 ${selectedKeys.size} 条模型规则`;
        listWrap.replaceChildren();
        // Group by providerId
        const byProvider = new Map();
        for (const item of modelPoolMap.values()) {
            let arr = byProvider.get(item.providerId);
            if (!arr) {
                arr = [];
                byProvider.set(item.providerId, arr);
            }
            arr.push(item);
        }
        for (const [providerId, items] of byProvider.entries()) {
            const pCard = el('div', { className: 'dsh-mu-card', style: 'display:flex;flex-direction:column;gap:8px;' });
            const pHead = el('div', { style: 'display:flex;align-items:center;justify-content:space-between;' });
            pHead.appendChild(el('span', {
                style: 'font-size:13.5px;font-weight:700;',
                text: providerId === '*' ? '全局通配策略 (Wildcard)' : `Provider: ${providerId}`,
            }));
            if (providerId !== '*') {
                const allBtn = makeBtn('全选该 Provider', 'default', true);
                allBtn.addEventListener('click', () => {
                    items.forEach((m) => selectedKeys.add(`${m.providerId}::${m.modelId}`));
                    renderList();
                });
                pHead.appendChild(allBtn);
            }
            pCard.appendChild(pHead);
            for (const m of items) {
                const key = `${m.providerId}::${m.modelId}`;
                const checked = selectedKeys.has(key);
                const row = el('div', {
                    style: 'display:flex;align-items:center;justify-content:space-between;padding:8px 10px;border-radius:8px;background:var(--mu-bg);border:1px solid var(--mu-border);',
                });
                const l = el('label', { style: 'display:flex;align-items:center;gap:8px;cursor:pointer;font-size:13px;' });
                const cb = document.createElement('input');
                cb.type = 'checkbox';
                cb.checked = checked;
                cb.addEventListener('change', () => {
                    if (cb.checked)
                        selectedKeys.add(key);
                    else {
                        selectedKeys.delete(key);
                        if (defaultKey === key)
                            defaultKey = '';
                    }
                    renderList();
                });
                l.append(cb, el('span', { style: 'font-weight:500;', text: m.displayName || m.modelId }), el('code', { className: 'dsh-mu-code', text: `${m.providerId}/${m.modelId}` }));
                row.appendChild(l);
                if (m.providerId !== '*' && m.modelId !== '*') {
                    const defLbl = el('label', { style: 'display:flex;align-items:center;gap:5px;font-size:12px;color:var(--mu-muted);cursor:pointer;' });
                    const rad = document.createElement('input');
                    rad.type = 'radio';
                    rad.name = 'dsh-mu-def-model-radio';
                    rad.checked = defaultKey === key;
                    rad.addEventListener('change', () => {
                        defaultKey = key;
                        selectedKeys.add(key);
                        renderList();
                    });
                    defLbl.append(rad, el('span', { text: '默认模型' }));
                    row.appendChild(defLbl);
                }
                pCard.appendChild(row);
            }
            listWrap.appendChild(pCard);
        }
    };
    renderList();
}
//# sourceMappingURL=models-tab.js.map