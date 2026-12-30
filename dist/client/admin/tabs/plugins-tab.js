import { humanizePluginId, resolveLocalizedText, stripIncludePrefix } from '../../../shared/localize.js';
import { apiJson, el, makeBadge, makeBtn } from '../../ui/theme.js';
let lastTargetMode = 'group';
export async function renderPluginsTab(container, ctx) {
    const [users, groups, plugins] = await Promise.all([
        ctx.loadUsers(),
        ctx.loadGroups(),
        ctx.loadPlugins(),
    ]);
    container.replaceChildren();
    const regularUsers = users.filter((u) => u.role === 'user');
    if (!ctx.selectedGroupId || !groups.some((g) => g.id === ctx.selectedGroupId)) {
        ctx.setSelectedGroup(groups[0]?.id ?? '');
    }
    if (!ctx.selectedUserId || !users.some((u) => u.id === ctx.selectedUserId)) {
        ctx.setSelectedUser(regularUsers[0]?.id ?? users[0]?.id ?? '');
    }
    let targetMode = lastTargetMode;
    if (targetMode === 'user' && users.length === 0)
        targetMode = 'group';
    const safeText = (v, fb = '') => resolveLocalizedText(v, fb);
    const riskBadge = (risk) => {
        const map = {
            safe: { text: '低风险', tone: 'success' },
            network: { text: '联网风险', tone: 'warning' },
            unverified: { text: '待确认', tone: 'warning' },
            forbidden: { text: '高危禁授', tone: 'danger' },
        };
        const m = map[risk];
        return makeBadge(m.text, m.tone);
    };
    // ---- Target Switcher Bar (Role Group vs Individual User) ----
    const targetBar = el('div', {
        className: 'dsh-mu-card',
        style: 'display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;padding:12px 16px;margin-bottom:14px;',
    });
    const modeLeft = el('div', { style: 'display:flex;align-items:center;gap:10px;flex-wrap:wrap;' });
    const segWrap = el('div', {
        style: 'display:inline-flex;padding:3px;border-radius:9px;background:var(--mu-surface-2);gap:3px;',
    });
    const btnModeGrp = makeBtn('按角色权限组授权（推荐）', targetMode === 'group' ? 'primary' : 'default', true);
    const btnModeUsr = makeBtn('按单用户个性化覆盖', targetMode === 'user' ? 'primary' : 'default', true);
    btnModeGrp.addEventListener('click', () => {
        lastTargetMode = 'group';
        void renderPluginsTab(container, ctx);
    });
    btnModeUsr.addEventListener('click', () => {
        lastTargetMode = 'user';
        void renderPluginsTab(container, ctx);
    });
    segWrap.append(btnModeGrp, btnModeUsr);
    modeLeft.appendChild(segWrap);
    const pickerSel = el('select', { className: 'dsh-mu-select' });
    if (targetMode === 'group') {
        for (const g of groups) {
            const opt = new Option(`${g.name} (${g.memberCount} 名成员)`, g.id);
            opt.selected = g.id === ctx.selectedGroupId;
            pickerSel.appendChild(opt);
        }
        pickerSel.addEventListener('change', () => {
            ctx.setSelectedGroup(pickerSel.value);
            void renderPluginsTab(container, ctx);
        });
    }
    else {
        for (const u of users) {
            const opt = new Option(`${u.displayName || u.username} (@${u.username} · ${u.role === 'admin' ? '管理员' : '普通成员'})`, u.id);
            opt.selected = u.id === ctx.selectedUserId;
            pickerSel.appendChild(opt);
        }
        pickerSel.addEventListener('change', () => {
            ctx.setSelectedUser(pickerSel.value);
            void renderPluginsTab(container, ctx);
        });
    }
    modeLeft.appendChild(pickerSel);
    const summaryBadge = makeBadge('', 'primary');
    targetBar.append(modeLeft, summaryBadge);
    container.appendChild(targetBar);
    const targetUser = users.find((u) => u.id === ctx.selectedUserId);
    const targetGroup = groups.find((g) => g.id === ctx.selectedGroupId);
    if (targetMode === 'user' && targetUser?.role === 'admin') {
        const adminInfo = el('div', {
            className: 'dsh-mu-card',
            style: 'padding:22px;border-color:var(--mu-primary);background:var(--mu-primary-soft);',
        });
        adminInfo.append(el('div', { style: 'font-size:15px;font-weight:700;margin-bottom:6px;', text: '超级管理员默认拥有全部业务与系统控制面权限' }), el('div', {
            style: 'font-size:13px;color:var(--mu-text-2);',
            text: `账号「${targetUser.username}」为管理员角色，无需单独勾选插件授权。建议切换至「按角色权限组授权」统一管理团队成员权限。`,
        }));
        container.appendChild(adminInfo);
        summaryBadge.textContent = '管理员全权';
        return;
    }
    const businessPlugins = plugins.filter((p) => p.layer === 'business');
    const adminOnlyPlugins = plugins.filter((p) => p.layer === 'admin_only');
    const systemCorePlugins = plugins.filter((p) => p.layer === 'system_core');
    const unclassifiedPlugins = businessPlugins.filter((p) => p.group === 'unclassified');
    // Working grants map
    const workingGrants = new Map();
    const workingDenied = new Set();
    const groupInheritedSet = new Set();
    if (targetMode === 'group' && targetGroup) {
        for (const g of targetGroup.pluginGrants) {
            workingGrants.set(g.pluginId, g.allowedTools === '*' ? '*' : [...g.allowedTools]);
        }
    }
    else if (targetMode === 'user' && targetUser) {
        for (const g of targetUser.pluginGrants) {
            workingGrants.set(g.pluginId, g.allowedTools === '*' ? '*' : [...g.allowedTools]);
        }
        for (const d of targetUser.deniedPlugins ?? []) {
            workingDenied.add(stripIncludePrefix(d));
        }
        for (const gid of [targetUser.groupId, ...targetUser.extraGroupIds]) {
            const grp = groups.find((x) => x.id === gid);
            if (grp) {
                grp.pluginGrants.forEach((pg) => groupInheritedSet.add(stripIncludePrefix(pg.pluginId)));
            }
        }
    }
    let dirty = false;
    let advancedOpen = false;
    let activeFilter = 'all';
    let searchQuery = '';
    const policyNotice = el('div', {
        className: 'dsh-mu-card',
        style: 'padding:10px 14px;margin-bottom:12px;font-size:12.5px;line-height:1.5;border-color:rgba(37,99,235,0.28);background:var(--mu-primary-soft);color:var(--mu-text-2);',
        text: '默认策略：除第三方插件外，内置基础对话与沙箱隔离插件默认全部授权；联网搜索保留为独立授权模块（默认不开启）；第三方/MCP 插件默认禁授，需管理员逐项审核勾选。',
    });
    container.appendChild(policyNotice);
    const groupDefs = [
        {
            id: 'basic_chat',
            matchGroups: ['basic_chat'],
            title: '基础对话能力',
            desc: '待办追踪、长任务目标、互动追问与只读会话检索（默认全开，纯会话态）',
            tone: 'success',
            tag: '默认授权',
        },
        {
            id: 'sandbox_exec',
            matchGroups: ['sandbox_exec'],
            title: '沙箱文件与脚本执行',
            desc: '专属 Bubblewrap / Landlock 沙箱内读写文件、图片、办公文档与执行命令（默认全开）',
            tone: 'primary',
            tag: '默认授权 · 沙箱隔离',
        },
        {
            id: 'network_web',
            matchGroups: ['network_web'],
            title: '联网搜索与网页抓取（独立授权模块）',
            desc: '发起外部 HTTP/HTTPS 搜索与网页读取，独立于基础能力之外单独授权（建议配合代理防 SSRF）',
            tone: 'warning',
            tag: '独立授权',
            showPluginChips: true,
        },
        {
            id: 'third_party_mcp',
            matchGroups: ['third_party_mcp', 'unclassified'],
            title: '第三方插件与 MCP 扩展',
            desc: '外部 MCP 工具包、数据库顾问与未登记扩展，默认不授权，需管理员审核后逐项开启',
            tone: 'danger',
            tag: '默认禁授 · 需审核',
        },
    ];
    // Quick Presets Row
    const presetGrid = el('div', {
        style: 'display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:10px;margin-bottom:14px;',
    });
    const presets = [
        {
            groups: ['basic_chat', 'sandbox_exec'],
            title: '默认标准模板（全内置基础 + 沙箱）',
            desc: '除第三方与联网搜索外，一键授权全部内置基础与沙箱插件',
            highlight: true,
        },
        {
            groups: ['basic_chat', 'sandbox_exec', 'network_web'],
            title: '全内置 + 联网搜索模板',
            desc: '内置基础与沙箱能力 + 开启独立联网搜索模块',
        },
        {
            groups: ['basic_chat'],
            title: '纯对话基础模板（仅基础对话）',
            desc: '仅勾选低风险基础对话插件，禁用沙箱与联网',
        },
    ];
    for (const pr of presets) {
        const pBtn = el('button', {
            className: 'dsh-mu-card',
            style: `text-align:left;cursor:pointer;padding:11px 14px;display:flex;flex-direction:column;gap:3px;${pr.highlight ? 'border-color:var(--mu-primary);background:var(--mu-primary-soft);' : ''}`,
        });
        pBtn.type = 'button';
        pBtn.append(el('span', { style: 'font-size:13px;font-weight:700;', text: pr.title }), el('span', { style: 'font-size:11.5px;color:var(--mu-muted);', text: pr.desc }));
        pBtn.addEventListener('click', () => {
            workingGrants.clear();
            workingDenied.clear();
            for (const p of businessPlugins) {
                if (p.grantable && p.group && pr.groups.includes(p.group)) {
                    workingGrants.set(p.id, '*');
                }
            }
            dirty = true;
            renderAll();
        });
        presetGrid.appendChild(pBtn);
    }
    container.appendChild(presetGrid);
    const capsGrid = el('div', {
        style: 'display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:12px;margin-bottom:14px;',
    });
    container.appendChild(capsGrid);
    // Advanced collapsible section
    const advBtn = makeBtn('', 'default');
    advBtn.style.width = '100%';
    advBtn.style.justifyContent = 'space-between';
    container.appendChild(advBtn);
    const advWrap = el('div', { style: 'display:none;flex-direction:column;gap:10px;margin-top:12px;' });
    const advFilterBar = el('div', { style: 'display:flex;flex-wrap:wrap;justify-content:space-between;gap:8px;' });
    const pillRow = el('div', { style: 'display:flex;flex-wrap:wrap;gap:6px;' });
    const pillDefs = [
        { id: 'all', label: '全部业务插件' },
        { id: 'basic_chat', label: '基础对话' },
        { id: 'sandbox_exec', label: '沙箱执行' },
        { id: 'network_web', label: '联网访问' },
        { id: 'third_party_mcp', label: '第三方扩展' },
        { id: 'unclassified', label: `待审核 (${unclassifiedPlugins.length})` },
        { id: 'admin_only', label: `高危禁授 (${adminOnlyPlugins.length})` },
    ];
    const pillBtns = new Map();
    for (const pd of pillDefs) {
        const b = makeBtn(pd.label, 'default', true);
        b.addEventListener('click', () => {
            activeFilter = pd.id;
            renderAdvanced();
        });
        pillBtns.set(pd.id, b);
        pillRow.appendChild(b);
    }
    const advSearch = el('input', { className: 'dsh-mu-input', style: 'width:240px;' });
    advSearch.placeholder = '搜索插件中文名 / ID / Tool...';
    advSearch.addEventListener('input', () => {
        searchQuery = advSearch.value;
        renderAdvanced();
    });
    advFilterBar.append(pillRow, advSearch);
    const listBox = el('div', { style: 'display:flex;flex-direction:column;gap:8px;' });
    const sysInfo = el('div', {
        style: 'font-size:12px;color:var(--mu-muted);padding-top:6px;',
        text: `注：另有 ${systemCorePlugins.length} 个宿主自动托管底层运行时组件（system_core）已自动就绪，无需人工授权。`,
    });
    advWrap.append(advFilterBar, listBox, sysInfo);
    container.appendChild(advWrap);
    advBtn.addEventListener('click', () => {
        advancedOpen = !advancedOpen;
        advWrap.style.display = advancedOpen ? 'flex' : 'none';
        renderAll();
    });
    // Save Footer Bar
    const saveFooter = el('div', {
        style: 'position:sticky;bottom:0;margin-top:16px;padding:12px 16px;border-radius:12px;background:var(--mu-surface);border:1px solid var(--mu-border);display:flex;align-items:center;justify-content:space-between;gap:10px;',
    });
    const saveHint = el('span', { style: 'font-size:12.5px;color:var(--mu-text-2);' });
    const saveActions = el('div', { style: 'display:flex;gap:8px;' });
    const clearBtn = makeBtn('清空勾选', 'default');
    clearBtn.addEventListener('click', () => {
        workingGrants.clear();
        dirty = true;
        renderAll();
    });
    const saveBtn = makeBtn('保存插件授权', 'primary');
    saveBtn.addEventListener('click', async () => {
        const grants = [...workingGrants.entries()].map(([pluginId, allowedTools]) => ({
            pluginId,
            allowedTools,
        }));
        try {
            if (targetMode === 'group' && targetGroup) {
                await apiJson(`/admin/api/groups/${targetGroup.id}`, {
                    method: 'PATCH',
                    body: JSON.stringify({ pluginGrants: grants }),
                });
                ctx.notify(`已更新权限组「${targetGroup.name}」的 ${grants.length} 项插件策略`);
            }
            else if (targetMode === 'user' && targetUser) {
                await apiJson(`/admin/api/users/${targetUser.id}/plugins`, {
                    method: 'PUT',
                    body: JSON.stringify({
                        grants,
                        deniedPlugins: [...workingDenied],
                    }),
                });
                ctx.notify(`已更新用户「${targetUser.username}」的插件覆盖策略`);
            }
            dirty = false;
            await renderPluginsTab(container, ctx);
        }
        catch (err) {
            ctx.notify(err.message, true);
        }
    });
    saveActions.append(clearBtn, saveBtn);
    saveFooter.append(saveHint, saveActions);
    container.appendChild(saveFooter);
    const renderCaps = () => {
        capsGrid.replaceChildren();
        for (const gd of groupDefs) {
            const items = businessPlugins.filter((p) => p.grantable && p.group && gd.matchGroups.includes(p.group));
            const checkedCount = items.filter((p) => workingGrants.has(p.id)).length;
            const isAll = items.length > 0 && checkedCount === items.length;
            const isPart = checkedCount > 0 && checkedCount < items.length;
            const card = el('div', {
                className: 'dsh-mu-card',
                style: `display:flex;flex-direction:column;gap:8px;border-color:${isAll ? 'var(--mu-primary)' : isPart ? 'var(--mu-warning)' : 'var(--mu-border)'};`,
            });
            const top = el('div', { style: 'display:flex;align-items:flex-start;justify-content:space-between;gap:8px;' });
            const tLeft = el('div', { style: 'display:flex;flex-direction:column;gap:4px;' });
            const tLine = el('div', { style: 'display:flex;align-items:center;gap:6px;flex-wrap:wrap;' });
            tLine.append(el('span', { style: 'font-size:13.5px;font-weight:700;', text: gd.title }), makeBadge(gd.tag, gd.tone));
            tLeft.append(tLine, el('div', { style: 'font-size:12px;color:var(--mu-muted);line-height:1.45;', text: gd.desc }));
            const sw = el('label', { style: 'display:inline-flex;align-items:center;gap:6px;cursor:pointer;font-size:12px;font-weight:600;flex-shrink:0;' });
            const cb = document.createElement('input');
            cb.type = 'checkbox';
            cb.checked = isAll;
            cb.indeterminate = isPart;
            cb.disabled = items.length === 0;
            cb.addEventListener('change', () => {
                for (const item of items) {
                    if (cb.checked) {
                        workingGrants.set(item.id, '*');
                        workingDenied.delete(stripIncludePrefix(item.id));
                    }
                    else {
                        workingGrants.delete(item.id);
                    }
                }
                dirty = true;
                renderAll();
            });
            sw.append(cb, el('span', { text: `${checkedCount}/${items.length}` }));
            top.append(tLeft, sw);
            card.appendChild(top);
            if (gd.showPluginChips && items.length > 0) {
                const chipRow = el('div', { style: 'display:flex;flex-wrap:wrap;gap:5px;padding-top:4px;border-top:1px dashed var(--mu-border);' });
                for (const item of items) {
                    const on = workingGrants.has(item.id);
                    const chip = el('code', {
                        className: 'dsh-mu-code',
                        style: on
                            ? 'background:var(--mu-warning-soft);color:var(--mu-warning);font-weight:600;'
                            : 'opacity:0.75;',
                        text: item.id,
                    });
                    chipRow.appendChild(chip);
                }
                card.appendChild(chipRow);
            }
            capsGrid.appendChild(card);
        }
    };
    const renderAdvanced = () => {
        for (const [id, b] of pillBtns) {
            b.className = id === activeFilter ? 'dsh-mu-btn dsh-mu-btn-primary dsh-mu-btn-sm' : 'dsh-mu-btn dsh-mu-btn-sm';
        }
        listBox.replaceChildren();
        const pool = activeFilter === 'admin_only'
            ? adminOnlyPlugins
            : activeFilter === 'all'
                ? businessPlugins
                : businessPlugins.filter((p) => p.group === activeFilter);
        const q = searchQuery.trim().toLowerCase();
        const filtered = pool.filter((p) => {
            if (!q)
                return true;
            return `${p.id} ${p.name} ${p.description} ${(p.tools ?? []).join(' ')}`.toLowerCase().includes(q);
        });
        if (filtered.length === 0) {
            listBox.appendChild(el('div', { style: 'font-size:12.5px;color:var(--mu-muted);padding:10px 0;', text: '没有匹配的插件条目。' }));
            return;
        }
        for (const p of filtered) {
            const norm = stripIncludePrefix(p.id);
            const isChecked = workingGrants.has(p.id);
            const isInherited = targetMode === 'user' && groupInheritedSet.has(norm);
            const isExplicitDenied = targetMode === 'user' && workingDenied.has(norm);
            const isBlocked = !p.grantable || p.layer === 'admin_only';
            const row = el('div', {
                className: 'dsh-mu-card',
                style: `padding:10px 14px;display:flex;align-items:flex-start;justify-content:space-between;gap:12px;opacity:${isBlocked ? '0.72' : '1'};`,
            });
            const left = el('label', {
                style: `display:flex;align-items:flex-start;gap:9px;flex:1;cursor:${isBlocked ? 'not-allowed' : 'pointer'};`,
            });
            const cb = document.createElement('input');
            cb.type = 'checkbox';
            cb.checked = isChecked;
            cb.disabled = isBlocked;
            cb.style.marginTop = '3px';
            cb.addEventListener('change', () => {
                if (cb.checked) {
                    workingGrants.set(p.id, '*');
                    workingDenied.delete(norm);
                }
                else {
                    workingGrants.delete(p.id);
                }
                dirty = true;
                renderAll();
            });
            const info = el('div', { style: 'flex:1;min-width:0;' });
            const tRow = el('div', { style: 'display:flex;align-items:center;gap:6px;flex-wrap:wrap;font-size:13px;font-weight:600;' });
            tRow.append(el('span', { text: safeText(p.name, humanizePluginId(p.id) || p.id) }), el('code', { className: 'dsh-mu-code', text: p.id }), riskBadge(p.riskLevel));
            if (isInherited) {
                tRow.appendChild(makeBadge(isExplicitDenied ? '已排除组继承' : '权限组已继承', isExplicitDenied ? 'danger' : 'primary'));
            }
            info.appendChild(tRow);
            if (p.description) {
                info.appendChild(el('div', { style: 'font-size:12px;color:var(--mu-muted);margin-top:3px;', text: safeText(p.description) }));
            }
            if (p.tools.length > 0) {
                const tr = el('div', { style: 'display:flex;gap:4px;flex-wrap:wrap;margin-top:5px;' });
                p.tools.slice(0, 6).forEach((t) => tr.appendChild(el('code', { className: 'dsh-mu-code', text: t })));
                info.appendChild(tr);
            }
            left.append(cb, info);
            row.appendChild(left);
            const rightBox = el('div', { style: 'display:flex;flex-direction:column;align-items:flex-end;gap:6px;flex-shrink:0;' });
            if (isChecked && !isBlocked) {
                const curTools = workingGrants.get(p.id);
                const tIn = el('input', { className: 'dsh-mu-input', style: 'width:150px;padding:4px 8px;font-size:11.5px;font-family:var(--mu-mono);' });
                tIn.placeholder = '* 或逗号分隔 Tool';
                tIn.value = !curTools || curTools === '*' ? '*' : curTools.join(', ');
                tIn.addEventListener('change', () => {
                    const raw = tIn.value.trim();
                    if (!raw || raw === '*')
                        workingGrants.set(p.id, '*');
                    else
                        workingGrants.set(p.id, raw.split(',').map((s) => s.trim()).filter(Boolean));
                    dirty = true;
                    renderAll();
                });
                rightBox.appendChild(tIn);
            }
            if (targetMode === 'user' && isInherited && !isBlocked) {
                const denyToggle = makeBtn(isExplicitDenied ? '恢复组继承' : '对该用户禁用', isExplicitDenied ? 'default' : 'danger', true);
                denyToggle.addEventListener('click', () => {
                    if (isExplicitDenied)
                        workingDenied.delete(norm);
                    else {
                        workingDenied.add(norm);
                        workingGrants.delete(p.id);
                    }
                    dirty = true;
                    renderAll();
                });
                rightBox.appendChild(denyToggle);
            }
            if (rightBox.childElementCount > 0)
                row.appendChild(rightBox);
            listBox.appendChild(row);
        }
    };
    const renderAll = () => {
        const targetName = targetMode === 'group' ? targetGroup?.name : targetUser?.username;
        summaryBadge.textContent = `${targetMode === 'group' ? '组直接配置' : '个人直接配置'} ${workingGrants.size} 项${dirty ? ' · 未保存' : ''}`;
        saveHint.textContent = `当前目标：${targetName ?? '-'} ｜ 已勾选 ${workingGrants.size} 项业务插件${workingDenied.size > 0 ? `（排除组继承 ${workingDenied.size} 项）` : ''}${dirty ? ' [未保存修改]' : ''}`;
        advBtn.textContent = `${advancedOpen ? '▼' : '▶'} 高级明细：按具体插件与 Tool 级白名单微调（共 ${businessPlugins.length} 个业务插件）`;
        renderCaps();
        if (advancedOpen)
            renderAdvanced();
    };
    renderAll();
}
//# sourceMappingURL=plugins-tab.js.map