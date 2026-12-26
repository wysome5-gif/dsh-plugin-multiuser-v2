import {
  apiJson,
  el,
  formatBytes,
  formatDateTime,
  formatTokens,
  makeBadge,
  makeBtn,
} from '../../ui/theme.js';
import type { AdminConsoleContext, AdminOverviewPayload } from '../types.js';

export async function renderOverviewTab(
  container: HTMLElement,
  ctx: AdminConsoleContext,
): Promise<void> {
  const data = await apiJson<AdminOverviewPayload>('/admin/api/overview');
  container.replaceChildren();

  // ---- KPI Cards ----
  const kpiGrid = el('div', { className: 'dsh-mu-kpi-grid' });

  const makeKpi = (
    title: string,
    value: string,
    sub: string,
    badgeEl?: HTMLElement,
    onClick?: () => void,
  ): HTMLDivElement => {
    const card = el('div', {
      className: 'dsh-mu-card',
      style: `display:flex;flex-direction:column;gap:6px;${onClick ? 'cursor:pointer;' : ''}`,
    });
    const head = el('div', { style: 'display:flex;align-items:center;justify-content:space-between;gap:6px;' });
    head.appendChild(el('span', { style: 'font-size:12px;color:var(--mu-muted);font-weight:600;', text: title }));
    if (badgeEl) head.appendChild(badgeEl);
    card.append(
      head,
      el('div', { style: 'font-size:24px;font-weight:700;letter-spacing:-0.02em;', text: value }),
      el('div', { style: 'font-size:11.5px;color:var(--mu-muted);', text: sub }),
    );
    if (onClick) card.addEventListener('click', onClick);
    return card;
  };

  kpiGrid.append(
    makeKpi(
      '账号总览',
      `${data.users.active} / ${data.users.total}`,
      `本地 ${data.users.local} · LDAP ${data.users.ldap} · 禁用/过期 ${data.users.disabled + data.users.expired}`,
      makeBadge(`${data.roleGroupsCount} 个权限组`, 'primary'),
      () => ctx.navigate('users'),
    ),
    makeKpi(
      '在线登录会话',
      String(data.activeSessions),
      data.ldap.enabled ? `LDAP 已启用 (${data.ldap.bindStrategy})` : '当前仅启用本地认证',
      makeBadge(data.ldap.enabled ? 'LDAP 在线' : '本地模式', data.ldap.enabled ? 'success' : 'neutral'),
      () => ctx.navigate(data.ldap.enabled ? 'ldap' : 'users'),
    ),
    makeKpi(
      '今日 Token 消耗',
      formatTokens(data.usage.totalTokensToday),
      `统计日期：${data.date} (UTC)`,
      makeBadge('实时计量', 'primary'),
      () => ctx.navigate('sandbox-audit'),
    ),
    makeKpi(
      '沙箱引擎与磁盘',
      data.sandbox?.activeProvider ?? 'disabled',
      data.sandbox
        ? `活跃任务 ${data.sandbox.activeGlobalExecutions}/${data.sandbox.maxGlobalExecutions} · 总占用 ${formatBytes(data.sandbox.totalDiskBytes)}`
        : '沙箱未启用',
      makeBadge(
        data.sandbox?.activeProvider && data.sandbox.activeProvider !== 'unavailable' ? '隔离正常' : '需关注',
        data.sandbox?.activeProvider && data.sandbox.activeProvider !== 'unavailable' ? 'success' : 'warning',
      ),
      () => ctx.navigate('sandbox-audit'),
    ),
  );
  container.appendChild(kpiGrid);

  // ---- Two-column split: Top Consumers + Host Sandbox & LDAP Readiness ----
  const twoCol = el('div', {
    style: 'display:grid;grid-template-columns:repeat(auto-fit,minmax(340px,1fr));gap:14px;margin-bottom:16px;',
  });

  // Left: Today's Top Token Consumers
  const usageCard = el('div', { className: 'dsh-mu-card', style: 'display:flex;flex-direction:column;gap:10px;' });
  const uHead = el('div', { style: 'display:flex;align-items:center;justify-content:space-between;' });
  uHead.append(
    el('span', { style: 'font-size:14px;font-weight:700;', text: '今日 Token 用量 Top 5' }),
    makeBadge(data.date, 'neutral'),
  );
  usageCard.appendChild(uHead);

  if (data.usage.topUsers.length === 0) {
    usageCard.appendChild(
      el('div', { style: 'font-size:12.5px;color:var(--mu-muted);padding:12px 0;', text: '今日暂无模型调用记录。' }),
    );
  } else {
    const maxTok = Math.max(...data.usage.topUsers.map((u) => u.totalTokens), 1);
    for (const row of data.usage.topUsers) {
      const wrap = el('div', { style: 'display:flex;flex-direction:column;gap:4px;' });
      const line = el('div', { style: 'display:flex;justify-content:space-between;font-size:12.5px;' });
      line.append(
        el('span', { style: 'font-weight:600;', text: row.displayName || row.username || row.userId }),
        el('span', {
          style: 'color:var(--mu-muted);font-variant-numeric:tabular-nums;',
          text: `${formatTokens(row.totalTokens)} (P:${formatTokens(row.promptTokens)} / C:${formatTokens(row.completionTokens)})`,
        }),
      );
      const barBg = el('div', { className: 'dsh-mu-progress' });
      barBg.appendChild(
        el('div', {
          className: 'dsh-mu-progress-bar',
          style: `width:${Math.max(4, Math.round((row.totalTokens / maxTok) * 100))}%;`,
        }),
      );
      wrap.append(line, barBg);
      usageCard.appendChild(wrap);
    }
  }
  twoCol.appendChild(usageCard);

  // Right: Security Baseline Checklist
  const secCard = el('div', { className: 'dsh-mu-card', style: 'display:flex;flex-direction:column;gap:10px;' });
  secCard.appendChild(el('div', { style: 'font-size:14px;font-weight:700;', text: '宿主机安全与治理基线' }));

  const checkItem = (label: string, ok: boolean, detail: string, actionLabel?: string, onAction?: () => void) => {
    const r = el('div', {
      style:
        'display:flex;align-items:center;justify-content:space-between;gap:10px;padding:8px 10px;border-radius:9px;background:var(--mu-bg);border:1px solid var(--mu-border);',
    });
    const l = el('div', { style: 'min-width:0;flex:1;' });
    l.append(
      el('div', { style: 'font-size:12.5px;font-weight:600;', text: label }),
      el('div', { style: 'font-size:11.5px;color:var(--mu-muted);margin-top:2px;', text: detail }),
    );
    const right = el('div', { style: 'display:flex;align-items:center;gap:6px;flex-shrink:0;' });
    right.appendChild(makeBadge(ok ? '已就绪' : '提示', ok ? 'success' : 'warning'));
    if (actionLabel && onAction) {
      const b = makeBtn(actionLabel, 'default', true);
      b.addEventListener('click', onAction);
      right.appendChild(b);
    }
    r.append(l, right);
    return r;
  };

  secCard.append(
    checkItem(
      '内核级多用户执行沙箱',
      Boolean(data.sandbox && data.sandbox.activeProvider !== 'unavailable' && !data.sandbox.allowUnsafeLocalExec),
      data.sandbox
        ? `当前引擎: ${data.sandbox.activeProvider} ｜ prlimit 资源限额: ${data.sandbox.prlimitAvailable ? '已启用' : '未检测到'}`
        : '沙箱已关闭（普通成员已锁定为只读纯对话）',
      '监控',
      () => ctx.navigate('sandbox-audit'),
    ),
    checkItem(
      '角色与权限组 (RBAC Groups)',
      data.roleGroupsCount > 0,
      `已配置 ${data.roleGroupsCount} 个角色策略模板，支持权限组继承与单用户覆盖`,
      '配置',
      () => ctx.navigate('groups'),
    ),
    checkItem(
      '企业 LDAP / AD 目录对接',
      data.ldap.enabled,
      data.ldap.enabled ? `已连接 ${data.ldap.url}` : '未启用（当前为纯本地数据库账号认证）',
      '设置',
      () => ctx.navigate('ldap'),
    ),
  );
  twoCol.appendChild(secCard);
  container.appendChild(twoCol);

  // ---- Recent Security Denials ----
  const denyCard = el('div', { className: 'dsh-mu-card', style: 'display:flex;flex-direction:column;gap:10px;' });
  const dHead = el('div', { style: 'display:flex;align-items:center;justify-content:space-between;' });
  dHead.append(
    el('span', { style: 'font-size:14px;font-weight:700;', text: '最近越权与异常拦截记录 (DENY)' }),
  );
  const moreBtn = makeBtn('查看完整审计日志', 'default', true);
  moreBtn.addEventListener('click', () => ctx.navigate('sandbox-audit'));
  dHead.appendChild(moreBtn);
  denyCard.appendChild(dHead);

  if (data.recentDenies.length === 0) {
    denyCard.appendChild(
      el('div', { style: 'font-size:12.5px;color:var(--mu-muted);padding:6px 0;', text: '近期无越权调用或异常登录拦截记录。' }),
    );
  } else {
    const tbl = el('table', { className: 'dsh-mu-table' });
    const thead = el('thead');
    const hr = el('tr');
    for (const h of ['时间', '用户', '拦截动作', '目标资源', '结果']) {
      hr.appendChild(el('th', { text: h }));
    }
    thead.appendChild(hr);
    const tbody = el('tbody');
    for (const item of data.recentDenies) {
      const tr = el('tr');
      tr.append(
        el('td', { style: 'color:var(--mu-muted);white-space:nowrap;', text: formatDateTime(item.timestamp) }),
        el('td', { style: 'font-weight:600;', text: item.username ?? item.userId ?? '匿名/未登录' }),
        el('td'),
        el('td'),
        el('td'),
      );
      tr.children[2]!.appendChild(el('code', { className: 'dsh-mu-code', text: item.action }));
      tr.children[3]!.appendChild(el('code', { className: 'dsh-mu-code', text: item.target ?? '-' }));
      tr.children[4]!.appendChild(makeBadge('DENY', 'danger'));
      tbody.appendChild(tr);
    }
    tbl.append(thead, tbody);
    denyCard.appendChild(tbl);
  }
  container.appendChild(denyCard);
}
