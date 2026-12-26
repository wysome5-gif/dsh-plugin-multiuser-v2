import type {
  AuditLogRecord,
  AuditResult,
  DailyUsageRecord,
  UserSandboxRuntimeStatus,
} from '../../../shared/types.js';
import {
  apiJson,
  el,
  formatBytes,
  formatDateTime,
  formatTokens,
  makeBadge,
  makeBtn,
} from '../../ui/theme.js';
import type { AdminConsoleContext } from '../types.js';

interface SandboxStatusPayload {
  diagnostics: {
    sandboxEnabled: boolean;
    configuredProvider: string;
    activeProvider: string;
    prlimitAvailable: boolean;
    allowUnsafeLocalExec: boolean;
    activeGlobalExecutions: number;
    maxGlobalExecutions: number;
    trackedUsers: number;
    totalDiskBytes: number;
  } | null;
  users: Array<{
    userId: string;
    username: string;
    displayName: string;
    groupId: string | null;
    status: string;
    sandbox: UserSandboxRuntimeStatus | null;
  }>;
}

type SubView = 'sandbox' | 'audit';
let currentSubView: SubView = 'sandbox';

export async function renderSandboxAuditTab(
  container: HTMLElement,
  ctx: AdminConsoleContext,
): Promise<void> {
  container.replaceChildren();

  const subBar = el('div', {
    style: 'display:inline-flex;padding:3px;border-radius:10px;background:var(--mu-surface-2);gap:4px;margin-bottom:16px;',
  });
  const bSbx = makeBtn('多用户沙箱与磁盘实时监控', currentSubView === 'sandbox' ? 'primary' : 'default');
  const bAud = makeBtn('Token 用量排行与安全审计日志', currentSubView === 'audit' ? 'primary' : 'default');
  bSbx.addEventListener('click', () => {
    currentSubView = 'sandbox';
    void renderSandboxAuditTab(container, ctx);
  });
  bAud.addEventListener('click', () => {
    currentSubView = 'audit';
    void renderSandboxAuditTab(container, ctx);
  });
  subBar.append(bSbx, bAud);
  container.appendChild(subBar);

  const viewBody = el('div');
  container.appendChild(viewBody);

  if (currentSubView === 'sandbox') {
    await renderSandboxSubView(viewBody, ctx);
  } else {
    await renderAuditSubView(viewBody, ctx);
  }
}

async function renderSandboxSubView(
  root: HTMLElement,
  ctx: AdminConsoleContext,
  forceRefresh = false,
): Promise<void> {
  const data = await apiJson<SandboxStatusPayload>(
    `/admin/api/sandbox/status${forceRefresh ? '?refresh=true' : ''}`,
  );
  root.replaceChildren();

  const diag = data.diagnostics;
  if (diag) {
    const diagCard = el('div', {
      className: 'dsh-mu-card',
      style:
        'display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;margin-bottom:14px;',
    });
    const info = el('div', { style: 'display:flex;flex-wrap:wrap;gap:10px;align-items:center;' });
    info.append(
      el('span', { style: 'font-size:14px;font-weight:700;', text: '宿主机沙箱编排状态：' }),
      makeBadge(`引擎: ${diag.activeProvider}`, diag.activeProvider === 'unavailable' ? 'danger' : 'success'),
      makeBadge(`prlimit 限额: ${diag.prlimitAvailable ? '已启用' : '未启用'}`, diag.prlimitAvailable ? 'success' : 'warning'),
      makeBadge(`全局并发池: ${diag.activeGlobalExecutions} / ${diag.maxGlobalExecutions}`, 'primary'),
      makeBadge(`总工作区磁盘: ${formatBytes(diag.totalDiskBytes)}`, 'neutral'),
    );
    if (diag.allowUnsafeLocalExec) {
      info.appendChild(makeBadge('警告: ALLOW_UNSAFE_LOCAL_EXEC 已开启（仅限开发）', 'danger'));
    }
    const refreshBtn = makeBtn('刷新磁盘统计', 'default', true);
    refreshBtn.addEventListener('click', () => { void renderSandboxSubView(root, ctx, true); });
    diagCard.append(info, refreshBtn);
    root.appendChild(diagCard);
  }

  const tblCard = el('div', { className: 'dsh-mu-card', style: 'padding:0;overflow:auto;' });
  const tbl = el('table', { className: 'dsh-mu-table' });
  const thead = el('thead');
  const hr = el('tr');
  for (const h of ['用户', '生效隔离策略', '网络与限额', '活跃进程 / 历史统计', 'Python Venv', '工作区磁盘配额', '沙箱运维操作']) {
    hr.appendChild(el('th', { text: h }));
  }
  thead.appendChild(hr);

  const tbody = el('tbody');
  if (data.users.length === 0) {
    const tr = el('tr');
    const td = el('td', { style: 'text-align:center;color:var(--mu-muted);padding:20px;', text: '暂无普通成员沙箱记录' });
    td.colSpan = 7;
    tr.appendChild(td);
    tbody.appendChild(tr);
  }

  for (const row of data.users) {
    const s = row.sandbox;
    const tr = el('tr');
    tr.appendChild(
      el('td', {
        style: 'font-weight:600;',
        text: row.displayName && row.displayName !== row.username ? `${row.displayName} (${row.username})` : row.username,
      }),
    );

    if (!s) {
      const tdEmpty = el('td', { style: 'color:var(--mu-muted);', text: '未初始化' });
      tdEmpty.colSpan = 6;
      tr.appendChild(tdEmpty);
      tbody.appendChild(tr);
      continue;
    }

    const tdPol = el('td');
    tdPol.appendChild(
      makeBadge(
        `${s.provider} · ${s.policy.executionMode}`,
        s.policy.executionMode === 'disabled' ? 'neutral' : s.state === 'running' ? 'primary' : 'success',
      ),
    );
    tr.appendChild(tdPol);

    tr.appendChild(
      el('td', {
        style: 'font-size:12px;color:var(--mu-text-2);',
        text: `${s.policy.networkPolicy} ｜ ${formatBytes(s.policy.memoryLimitBytes)} RAM ｜ ${Math.round(s.policy.timeoutMs / 1000)}s`,
      }),
    );

    const tdStats = el('td', { style: 'font-size:12px;' });
    tdStats.textContent = `运行中 ${s.activeExecutions}/${s.policy.maxConcurrentExecs} · 累计 ${s.totalExecutions} (超时 ${s.totalTimeouts})`;
    tr.appendChild(tdStats);

    const tdVenv = el('td');
    tdVenv.appendChild(
      makeBadge(s.storage.venvInitialized ? `已就绪 (${formatBytes(s.storage.venvBytes)})` : '按需懒加载', s.storage.venvInitialized ? 'success' : 'neutral'),
    );
    tr.appendChild(tdVenv);

    // Disk Progress Bar
    const tdDisk = el('td', { style: 'min-width:170px;' });
    const pct = s.policy.maxDiskBytes > 0 ? Math.min(100, Math.round((s.storage.totalBytes / s.policy.maxDiskBytes) * 100)) : 0;
    tdDisk.appendChild(
      el('div', {
        style: 'font-size:11.5px;margin-bottom:4px;font-variant-numeric:tabular-nums;',
        text: `${formatBytes(s.storage.totalBytes)} / ${formatBytes(s.policy.maxDiskBytes)} (${pct}%)`,
      }),
    );
    const pBar = el('div', { className: 'dsh-mu-progress' });
    pBar.appendChild(
      el('div', {
        className: 'dsh-mu-progress-bar',
        style: `width:${pct}%;background:${pct >= 90 ? 'var(--mu-danger)' : 'var(--mu-primary)'};`,
      }),
    );
    tdDisk.appendChild(pBar);
    tr.appendChild(tdDisk);

    const tdOps = el('td');
    const ops = el('div', { style: 'display:flex;gap:5px;flex-wrap:wrap;' });
    const act = async (mode: 'kill' | 'tmp_venv' | 'full_wipe', msg: string) => {
      if (!confirm(msg)) return;
      try {
        await apiJson(`/admin/api/users/${row.userId}/reset-sandbox`, {
          method: 'POST',
          body: JSON.stringify({ mode }),
        });
        ctx.notify(`已对 ${row.username} 执行沙箱操作`);
        await renderSandboxSubView(root, ctx, true);
      } catch (err) {
        ctx.notify((err as Error).message, true);
      }
    };
    const bKill = makeBtn('杀进程', 'default', true);
    bKill.addEventListener('click', () => { void act('kill', `终止 ${row.username} 正在运行的沙箱子进程？`); });
    const bClean = makeBtn('清缓存/Venv', 'default', true);
    bClean.addEventListener('click', () => { void act('tmp_venv', `清理 ${row.username} 的 tmp 与 Python venv？（保留工作区文件）`); });
    const bWipe = makeBtn('清空工作区', 'danger', true);
    bWipe.addEventListener('click', () => { void act('full_wipe', `高危：确定清空 ${row.username} 工作区所有文件？`); });
    ops.append(bKill, bClean, bWipe);
    tdOps.appendChild(ops);
    tr.appendChild(tdOps);

    tbody.appendChild(tr);
  }

  tbl.append(thead, tbody);
  tblCard.appendChild(tbl);
  root.appendChild(tblCard);
}

async function renderAuditSubView(root: HTMLElement, ctx: AdminConsoleContext): Promise<void> {
  const users = await ctx.loadUsers();
  let usageDate = new Date().toISOString().slice(0, 10);
  let filterUser = '';
  let filterPrefix = '';
  let filterResult: '' | AuditResult = '';
  let searchQuery = '';

  root.replaceChildren();

  // ---- 1. Daily Token Usage Section ----
  const usageCard = el('div', { className: 'dsh-mu-card', style: 'display:flex;flex-direction:column;gap:10px;margin-bottom:16px;' });
  const uHead = el('div', { style: 'display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;' });
  uHead.appendChild(el('span', { style: 'font-size:14px;font-weight:700;', text: '每日 Token 消耗排行榜' }));
  const dateIn = el('input', { className: 'dsh-mu-input' });
  dateIn.type = 'date';
  dateIn.value = usageDate;
  uHead.appendChild(dateIn);
  usageCard.appendChild(uHead);

  const usageBody = el('div');
  usageCard.appendChild(usageBody);
  root.appendChild(usageCard);

  const loadUsage = async (): Promise<void> => {
    const res = await apiJson<{ date: string; ranking: DailyUsageRecord[] }>(
      `/admin/api/usage?date=${encodeURIComponent(usageDate)}`,
    );
    usageBody.replaceChildren();
    if (res.ranking.length === 0) {
      usageBody.appendChild(el('div', { style: 'font-size:12.5px;color:var(--mu-muted);', text: `${res.date} 暂无模型 Token 消耗记录。` }));
      return;
    }
    const tbl = el('table', { className: 'dsh-mu-table' });
    const tbody = el('tbody');
    for (const r of res.ranking) {
      const tr = el('tr');
      tr.append(
        el('td', { style: 'font-weight:600;', text: r.displayName || r.username || r.userId }),
        el('td', { text: `Prompt: ${formatTokens(r.promptTokens)}` }),
        el('td', { text: `Completion: ${formatTokens(r.completionTokens)}` }),
        el('td', { style: 'font-weight:700;', text: `合计: ${formatTokens(r.totalTokens)}` }),
      );
      tbody.appendChild(tr);
    }
    tbl.appendChild(tbody);
    usageBody.appendChild(tbl);
  };
  dateIn.addEventListener('change', () => {
    if (dateIn.value) {
      usageDate = dateIn.value;
      void loadUsage();
    }
  });

  // ---- 2. Multi-Filter Security Audit Explorer + CSV/JSON Export ----
  const auditCard = el('div', { className: 'dsh-mu-card', style: 'display:flex;flex-direction:column;gap:12px;' });
  const aHead = el('div', { style: 'display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;' });
  aHead.appendChild(el('span', { style: 'font-size:14px;font-weight:700;', text: '全链路安全审计日志' }));

  const exportWrap = el('div', { style: 'display:flex;gap:6px;' });
  const buildQueryParams = () => {
    const p = new URLSearchParams();
    if (filterUser) p.set('userId', filterUser);
    if (filterPrefix) p.set('actionPrefix', filterPrefix);
    if (filterResult) p.set('result', filterResult);
    if (searchQuery.trim()) p.set('query', searchQuery.trim());
    return p;
  };
  const expCsv = makeBtn('导出 CSV', 'default', true);
  expCsv.addEventListener('click', () => {
    const p = buildQueryParams();
    p.set('format', 'csv');
    window.open(`/admin/api/audit/export?${p.toString()}`, '_blank');
  });
  const expJson = makeBtn('导出 JSON', 'default', true);
  expJson.addEventListener('click', () => {
    const p = buildQueryParams();
    p.set('format', 'json');
    window.open(`/admin/api/audit/export?${p.toString()}`, '_blank');
  });
  exportWrap.append(expCsv, expJson);
  aHead.appendChild(exportWrap);
  auditCard.appendChild(aHead);

  const filterBar = el('div', { style: 'display:flex;flex-wrap:wrap;gap:8px;align-items:center;' });
  const selUser = el('select', { className: 'dsh-mu-select' });
  selUser.appendChild(new Option('全部账号', ''));
  for (const u of users) {
    selUser.appendChild(new Option(u.username, u.id));
  }
  const selCat = el('select', { className: 'dsh-mu-select' });
  selCat.append(
    new Option('全部事件类别', ''),
    new Option('身份认证 (auth.*)', 'auth.'),
    new Option('管理员操作 (admin.*)', 'admin.'),
    new Option('RBAC / RPC 拦截 (rbac./rpc.)', 'rbac.'),
    new Option('沙箱与工具执行 (sandbox./tool.)', 'sandbox.'),
    new Option('文件传输 (files.*)', 'files.'),
  );
  const selRes = el('select', { className: 'dsh-mu-select' });
  selRes.append(
    new Option('全部结果', ''),
    new Option('放行 (ALLOW)', 'allow'),
    new Option('拒绝拦截 (DENY)', 'deny'),
    new Option('错误异常 (ERROR)', 'error'),
  );
  const qIn = el('input', { className: 'dsh-mu-input', style: 'width:210px;' });
  qIn.placeholder = '搜索动作 / 目标 / 详情...';
  const queryBtn = makeBtn('筛选', 'primary', true);
  filterBar.append(selUser, selCat, selRes, qIn, queryBtn);
  auditCard.appendChild(filterBar);

  const logsBox = el('div', { style: 'overflow:auto;' });
  auditCard.appendChild(logsBox);
  root.appendChild(auditCard);

  const loadLogs = async (): Promise<void> => {
    const p = buildQueryParams();
    p.set('limit', '150');
    const res = await apiJson<{ logs: AuditLogRecord[] }>(`/admin/api/audit?${p.toString()}`);
    logsBox.replaceChildren();
    const tbl = el('table', { className: 'dsh-mu-table' });
    const thead = el('thead');
    const hr = el('tr');
    for (const h of ['时间', '操作人', '动作', '目标', '结果', '附加元数据']) {
      hr.appendChild(el('th', { text: h }));
    }
    thead.appendChild(hr);

    const tbody = el('tbody');
    for (const l of res.logs) {
      const tr = el('tr');
      tr.append(
        el('td', { style: 'color:var(--mu-muted);white-space:nowrap;', text: formatDateTime(l.timestamp) }),
        el('td', { style: 'font-weight:600;', text: l.username ?? l.userId ?? '-' }),
      );
      const tdAct = el('td');
      tdAct.appendChild(el('code', { className: 'dsh-mu-code', text: l.action }));
      const tdTgt = el('td');
      tdTgt.appendChild(el('code', { className: 'dsh-mu-code', text: l.target ?? '-' }));
      const tdRes = el('td');
      tdRes.appendChild(
        makeBadge(
          l.result.toUpperCase(),
          l.result === 'deny' ? 'danger' : l.result === 'error' ? 'warning' : 'success',
        ),
      );
      const tdMeta = el('td', {
        style: 'font-family:var(--mu-mono);font-size:11px;color:var(--mu-muted);max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;',
        text: l.meta ? JSON.stringify(l.meta) : '-',
        title: l.meta ? JSON.stringify(l.meta, null, 2) : '',
      });
      tr.append(tdAct, tdTgt, tdRes, tdMeta);
      tbody.appendChild(tr);
    }
    tbl.append(thead, tbody);
    logsBox.appendChild(tbl);
  };

  const triggerFilter = () => {
    filterUser = selUser.value;
    filterPrefix = selCat.value;
    filterResult = selRes.value as '' | AuditResult;
    searchQuery = qIn.value;
    void loadLogs();
  };
  selUser.addEventListener('change', triggerFilter);
  selCat.addEventListener('change', triggerFilter);
  selRes.addEventListener('change', triggerFilter);
  queryBtn.addEventListener('click', triggerFilter);
  qIn.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') triggerFilter();
  });

  await Promise.all([loadUsage(), loadLogs()]);
}
