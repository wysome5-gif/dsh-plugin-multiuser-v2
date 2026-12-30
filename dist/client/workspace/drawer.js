import { openPasswordModal } from '../login/password-modal.js';
import { apiJson, el, ensureDesignSystemStyles, formatBytes, formatDateTime, formatTokens, makeBadge, makeBtn, } from '../ui/theme.js';
/**
 * Slide-over Personal Account, Quota, Sandbox File Manager & Device Sessions Drawer.
 */
export function openWorkspaceDrawer(options = {}) {
    ensureDesignSystemStyles();
    const prev = document.getElementById('dsh-mu-workspace-drawer');
    if (prev)
        prev.remove();
    let currentSubPath = '';
    const backdrop = el('div', { className: 'dsh-mu-root dsh-mu-drawer-backdrop dsh-mu-drawer-left' });
    backdrop.id = 'dsh-mu-workspace-drawer';
    const drawer = el('div', { className: 'dsh-mu-drawer' });
    const header = el('div', {
        style: 'display:flex;align-items:center;justify-content:space-between;padding:16px 20px;border-bottom:1px solid var(--mu-border);',
    });
    header.appendChild(el('div', { style: 'font-size:16px;font-weight:700;', text: '个人工作台与安全中心' }));
    const closeBtn = makeBtn('关闭', 'default', true);
    closeBtn.addEventListener('click', () => backdrop.remove());
    header.appendChild(closeBtn);
    const toastBar = el('div', {
        style: 'display:none;padding:8px 20px;font-size:12px;font-weight:500;',
    });
    const notify = (msg, isErr = false) => {
        toastBar.style.display = 'block';
        toastBar.style.background = isErr ? 'var(--mu-danger-soft)' : 'var(--mu-success-soft)';
        toastBar.style.color = isErr ? 'var(--mu-danger)' : 'var(--mu-success)';
        toastBar.textContent = msg;
        window.setTimeout(() => {
            toastBar.style.display = 'none';
        }, 3200);
    };
    const body = el('div', {
        style: 'flex:1;overflow:auto;padding:16px 20px;display:flex;flex-direction:column;gap:14px;',
    });
    const render = async () => {
        body.replaceChildren(el('div', { style: 'font-size:13px;color:var(--mu-muted);', text: '正在加载工作台状态...' }));
        try {
            const [me, wsData, sessData] = await Promise.all([
                apiJson('/auth/me'),
                apiJson(`/auth/workspace?path=${encodeURIComponent(currentSubPath)}`),
                apiJson('/auth/sessions'),
            ]);
            body.replaceChildren();
            // ---- 1. Profile & Token Quota Card ----
            const profileCard = el('div', { className: 'dsh-mu-card', style: 'display:flex;flex-direction:column;gap:10px;' });
            const pTop = el('div', { style: 'display:flex;align-items:center;justify-content:space-between;gap:8px;' });
            const pLeft = el('div');
            pLeft.appendChild(el('div', {
                style: 'font-size:15px;font-weight:700;',
                text: `${me.user.displayName || me.user.username} (@${me.user.username})`,
            }));
            const tagsRow = el('div', { style: 'display:flex;flex-wrap:wrap;gap:5px;margin-top:5px;' });
            tagsRow.appendChild(makeBadge(me.user.role === 'admin' ? '超级管理员' : '工作台成员', me.user.role === 'admin' ? 'primary' : 'neutral'));
            tagsRow.appendChild(makeBadge(me.user.authSource === 'ldap' ? 'LDAP 域账号' : '本地账号', me.user.authSource === 'ldap' ? 'primary' : 'neutral'));
            for (const g of me.effective?.groups ?? []) {
                tagsRow.appendChild(makeBadge(g.name, 'success'));
            }
            if (me.user.expiresAt) {
                tagsRow.appendChild(makeBadge(`有效期至 ${formatDateTime(me.user.expiresAt)}`, 'warning'));
            }
            pLeft.appendChild(tagsRow);
            pTop.appendChild(pLeft);
            if (me.user.role === 'admin' && options.onOpenAdmin) {
                const adminBtn = makeBtn('管理控制台', 'primary', true);
                adminBtn.addEventListener('click', () => {
                    backdrop.remove();
                    options.onOpenAdmin?.();
                });
                pTop.appendChild(adminBtn);
            }
            profileCard.appendChild(pTop);
            // Daily Token Quota Bar
            const effLimit = me.effective?.dailyTokenLimit ?? me.user.dailyTokenLimit;
            const usedTokens = me.usage.totalTokens;
            const pct = effLimit > 0 ? Math.min(100, Math.round((usedTokens / effLimit) * 100)) : 0;
            const quotaBox = el('div', { style: 'padding-top:6px;border-top:1px solid var(--mu-border);' });
            const qHead = el('div', { style: 'display:flex;justify-content:space-between;font-size:12px;margin-bottom:5px;' });
            qHead.append(el('span', { style: 'color:var(--mu-muted);', text: `今日 Token 用量 (${me.usage.usageDate})` }), el('span', {
                style: 'font-weight:600;',
                text: `${formatTokens(usedTokens)} / ${effLimit > 0 ? formatTokens(effLimit) : '不限额'}`,
            }));
            quotaBox.appendChild(qHead);
            if (effLimit > 0) {
                const prog = el('div', { className: 'dsh-mu-progress' });
                const bar = el('div', {
                    className: 'dsh-mu-progress-bar',
                    style: `width:${pct}%;background:${pct >= 90 ? 'var(--mu-danger)' : pct >= 75 ? 'var(--mu-warning)' : 'var(--mu-primary)'};`,
                });
                prog.appendChild(bar);
                quotaBox.appendChild(prog);
            }
            profileCard.appendChild(quotaBox);
            body.appendChild(profileCard);
            // ---- 2. Sandbox Isolation & Disk Quota Card ----
            const sbx = wsData.sandbox ?? me.sandbox;
            if (sbx) {
                const sbxCard = el('div', { className: 'dsh-mu-card', style: 'display:flex;flex-direction:column;gap:8px;' });
                const sHead = el('div', { style: 'display:flex;align-items:center;justify-content:space-between;' });
                sHead.append(el('span', { style: 'font-size:13.5px;font-weight:700;', text: '专属沙箱环境状态' }), makeBadge(sbx.policy.executionMode === 'disabled'
                    ? '已禁用执行'
                    : sbx.policy.executionMode === 'readonly'
                        ? `${sbx.provider} · 只读`
                        : `${sbx.provider} · 隔离就绪`, sbx.policy.executionMode === 'disabled' ? 'warning' : 'success'));
                sbxCard.appendChild(sHead);
                const netText = sbx.policy.networkPolicy === 'allow'
                    ? '允许公网访问'
                    : sbx.policy.networkPolicy === 'restricted-proxy'
                        ? '受控出口代理'
                        : '断网隔离 (--unshare-net)';
                sbxCard.appendChild(el('div', {
                    style: 'font-size:12px;color:var(--mu-muted);line-height:1.5;',
                    text: `网络策略：${netText} ｜ 内存上限：${formatBytes(sbx.policy.memoryLimitBytes)} ｜ 超时：${Math.round(sbx.policy.timeoutMs / 1000)}s`,
                }));
                const diskLimit = sbx.policy.maxDiskBytes;
                const diskUsed = sbx.storage.totalBytes;
                const diskPct = diskLimit > 0 ? Math.min(100, Math.round((diskUsed / diskLimit) * 100)) : 0;
                const dRow = el('div', { style: 'display:flex;justify-content:space-between;font-size:12px;' });
                dRow.append(el('span', { style: 'color:var(--mu-muted);', text: `工作区磁盘 (${sbx.storage.fileCount} 个文件)` }), el('span', {
                    style: 'font-weight:600;',
                    text: `${formatBytes(diskUsed)} / ${diskLimit > 0 ? formatBytes(diskLimit) : '∞'}`,
                }));
                const dProg = el('div', { className: 'dsh-mu-progress' });
                dProg.appendChild(el('div', {
                    className: 'dsh-mu-progress-bar',
                    style: `width:${diskPct}%;background:${diskPct >= 90 ? 'var(--mu-danger)' : 'var(--mu-success)'};`,
                }));
                sbxCard.append(dRow, dProg);
                body.appendChild(sbxCard);
            }
            // ---- 3. Sandbox Workspace File Explorer & Upload ----
            const filesCard = el('div', { className: 'dsh-mu-card', style: 'display:flex;flex-direction:column;gap:10px;' });
            const fHead = el('div', { style: 'display:flex;align-items:center;justify-content:space-between;gap:8px;' });
            fHead.appendChild(el('div', {
                style: 'font-size:13.5px;font-weight:700;',
                text: `沙箱工作区文件 (/workspace${currentSubPath ? `/${currentSubPath}` : ''})`,
            }));
            const fBtns = el('div', { style: 'display:flex;gap:6px;' });
            if (currentSubPath) {
                const upDirBtn = makeBtn('上级目录', 'default', true);
                upDirBtn.addEventListener('click', () => {
                    const idx = currentSubPath.lastIndexOf('/');
                    currentSubPath = idx === -1 ? '' : currentSubPath.slice(0, idx);
                    void render();
                });
                fBtns.appendChild(upDirBtn);
            }
            const maxUploadBytes = globalThis.__DSH_MULTIUSER__?.maxUploadBytes ??
                45 * 1024 * 1024;
            const limitLabel = formatBytes(maxUploadBytes);
            const fileInput = document.createElement('input');
            fileInput.type = 'file';
            fileInput.style.display = 'none';
            fileInput.addEventListener('change', async () => {
                const file = fileInput.files?.[0];
                fileInput.value = '';
                if (!file)
                    return;
                if (file.size >= maxUploadBytes) {
                    notify(`上传失败：文件大小必须小于 ${limitLabel}（当前 ${formatBytes(file.size)}）`, true);
                    return;
                }
                try {
                    const buf = await file.arrayBuffer();
                    const res = await fetch(`/files/upload?filename=${encodeURIComponent(file.name)}`, {
                        method: 'POST',
                        credentials: 'same-origin',
                        body: buf,
                    });
                    const data = (await res.json().catch(() => ({})));
                    if (!res.ok)
                        throw new Error(data.error ?? '上传失败');
                    notify(`已上传至 ${data.containerPath ?? '/workspace/uploads'}`);
                    currentSubPath = 'uploads';
                    await render();
                }
                catch (err) {
                    notify(err.message, true);
                }
            });
            const limitHint = el('span', {
                style: 'font-size:11px;color:var(--mu-muted);align-self:center;margin-right:2px;',
                text: `单文件 < ${limitLabel}`,
            });
            const uploadBtn = makeBtn('+ 上传文件', 'primary', true);
            uploadBtn.addEventListener('click', () => fileInput.click());
            fBtns.append(limitHint, fileInput, uploadBtn);
            fHead.appendChild(fBtns);
            filesCard.appendChild(fHead);
            const fileList = el('div', { style: 'display:flex;flex-direction:column;gap:5px;max-height:220px;overflow:auto;' });
            if (wsData.files.length === 0) {
                fileList.appendChild(el('div', { style: 'font-size:12px;color:var(--mu-muted);padding:8px 0;', text: '当前目录为空（上传的文件保存在 uploads/ 下）' }));
            }
            else {
                for (const item of wsData.files) {
                    const row = el('div', {
                        style: 'display:flex;align-items:center;justify-content:space-between;gap:8px;padding:6px 8px;border-radius:8px;background:var(--mu-bg);border:1px solid var(--mu-border);font-size:12px;',
                    });
                    const nameWrap = el('div', {
                        style: `flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;cursor:${item.isDirectory ? 'pointer' : 'default'};font-weight:${item.isDirectory ? '600' : '400'};`,
                        text: `${item.isDirectory ? '📁 ' : '📄 '}${item.name}`,
                        title: item.relativePath,
                    });
                    if (item.isDirectory) {
                        nameWrap.addEventListener('click', () => {
                            currentSubPath = item.relativePath;
                            void render();
                        });
                    }
                    const rightOps = el('div', { style: 'display:flex;align-items:center;gap:6px;flex-shrink:0;' });
                    if (!item.isDirectory) {
                        rightOps.appendChild(el('span', { style: 'color:var(--mu-muted);font-size:11px;', text: formatBytes(item.size) }));
                        const dlLink = el('a', {
                            className: 'dsh-mu-btn dsh-mu-btn-sm',
                            style: 'text-decoration:none;',
                            text: '下载',
                        });
                        dlLink.href = `/files/download?path=${encodeURIComponent(item.relativePath)}`;
                        rightOps.appendChild(dlLink);
                        const delBtn = makeBtn('删除', 'danger', true);
                        delBtn.addEventListener('click', async () => {
                            if (!confirm(`确定删除工作区文件 "${item.relativePath}"？`))
                                return;
                            try {
                                await apiJson(`/auth/workspace/file?path=${encodeURIComponent(item.relativePath)}`, {
                                    method: 'DELETE',
                                });
                                notify('文件已删除');
                                await render();
                            }
                            catch (err) {
                                notify(err.message, true);
                            }
                        });
                        rightOps.appendChild(delBtn);
                    }
                    else {
                        const openBtn = makeBtn('打开', 'default', true);
                        openBtn.addEventListener('click', () => {
                            currentSubPath = item.relativePath;
                            void render();
                        });
                        rightOps.appendChild(openBtn);
                    }
                    row.append(nameWrap, rightOps);
                    fileList.appendChild(row);
                }
            }
            filesCard.appendChild(fileList);
            body.appendChild(filesCard);
            // ---- 4. Active Login Sessions & Account Security ----
            const secCard = el('div', { className: 'dsh-mu-card', style: 'display:flex;flex-direction:column;gap:8px;' });
            secCard.appendChild(el('div', { style: 'font-size:13.5px;font-weight:700;', text: `在线登录设备 (${sessData.sessions.length})` }));
            for (const s of sessData.sessions) {
                const sRow = el('div', {
                    style: 'display:flex;align-items:center;justify-content:space-between;gap:8px;padding:7px 9px;border-radius:8px;background:var(--mu-bg);border:1px solid var(--mu-border);font-size:11.5px;',
                });
                const info = el('div', { style: 'min-width:0;flex:1;' });
                const topLine = el('div', { style: 'display:flex;align-items:center;gap:6px;font-weight:600;' });
                topLine.appendChild(el('span', { text: s.ipAddress || '未知 IP' }));
                if (s.isCurrent)
                    topLine.appendChild(makeBadge('当前设备', 'primary'));
                info.append(topLine, el('div', {
                    style: 'color:var(--mu-muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;margin-top:2px;',
                    text: `最近活跃：${formatDateTime(s.lastSeenAt)}`,
                }));
                sRow.appendChild(info);
                if (!s.isCurrent) {
                    const revBtn = makeBtn('下线', 'danger', true);
                    revBtn.addEventListener('click', async () => {
                        try {
                            await apiJson(`/auth/sessions/${s.sessionId}`, { method: 'DELETE' });
                            notify('已下线该登录设备');
                            await render();
                        }
                        catch (err) {
                            notify(err.message, true);
                        }
                    });
                    sRow.appendChild(revBtn);
                }
                secCard.appendChild(sRow);
            }
            const secFoot = el('div', { style: 'display:flex;justify-content:space-between;gap:8px;padding-top:6px;' });
            if (me.user.authSource === 'local') {
                const pwBtn = makeBtn('修改登录密码', 'default');
                pwBtn.addEventListener('click', () => openPasswordModal());
                secFoot.appendChild(pwBtn);
            }
            else {
                secFoot.appendChild(el('span', { style: 'font-size:11.5px;color:var(--mu-muted);align-self:center;', text: '密码由企业 LDAP 统一管理' }));
            }
            const logoutBtn = makeBtn('退出登录', 'danger');
            logoutBtn.addEventListener('click', async () => {
                await fetch('/auth/logout', { method: 'POST', credentials: 'same-origin' }).catch(() => { });
                window.location.assign('/auth/login');
            });
            secFoot.appendChild(logoutBtn);
            secCard.appendChild(secFoot);
            body.appendChild(secCard);
        }
        catch (err) {
            body.replaceChildren(el('div', { style: 'color:var(--mu-danger);font-size:13px;', text: `加载失败：${err.message}` }));
        }
    };
    drawer.append(header, toastBar, body);
    backdrop.appendChild(drawer);
    backdrop.addEventListener('click', (ev) => {
        if (ev.target === backdrop)
            backdrop.remove();
    });
    document.body.appendChild(backdrop);
    void render();
}
//# sourceMappingURL=drawer.js.map