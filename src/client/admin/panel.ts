import type {
  CatalogModelInfo,
  InstalledPluginInfo,
  PublicLdapConfig,
} from '../../shared/types.js';
import { apiJson, el, ensureDesignSystemStyles, makeBtn } from '../ui/theme.js';
import { renderGroupsTab } from './tabs/groups-tab.js';
import { renderLdapTab } from './tabs/ldap-tab.js';
import { renderModelsTab } from './tabs/models-tab.js';
import { renderOverviewTab } from './tabs/overview-tab.js';
import { renderPluginsTab } from './tabs/plugins-tab.js';
import { renderSandboxAuditTab } from './tabs/sandbox-audit-tab.js';
import { renderUsersTab } from './tabs/users-tab.js';
import type {
  AdminConsoleContext,
  AdminTabId,
  AdminUserView,
  RoleGroupView,
} from './types.js';

interface NavSectionDef {
  readonly id: AdminTabId;
  readonly label: string;
  readonly subtitle: string;
}

const NAV_SECTIONS: readonly NavSectionDef[] = [
  { id: 'overview', label: '总览看板', subtitle: '全局多租户活跃状态、配额排行、沙箱与越权态势概览' },
  { id: 'users', label: '账号与会话', subtitle: '本地与 LDAP 账号生命周期治理、批量操作及多端在线会话管控' },
  { id: 'groups', label: '角色权限组', subtitle: '基于角色模板统一编排模型、插件与差异化沙箱资源配额' },
  { id: 'ldap', label: 'LDAP 认证源', subtitle: '企业 LDAP / Active Directory 目录对接、组映射规则与实时连通诊断' },
  { id: 'plugins', label: '能力与插件矩阵', subtitle: '三层风险分级业务插件与 Tool 级白名单精细授权' },
  { id: 'models', label: '模型目录授权', subtitle: '按角色权限组或个人分配可调用的模型 Provider 与默认模型' },
  { id: 'sandbox-audit', label: '沙箱监控与审计', subtitle: 'Per-User 沙箱进程/磁盘实时运维、Token 报表与审计导出' },
];

/**
 * Open the redesigned v0.2 7-Section Enterprise Multi-User Governance Console.
 */
export function openAdminPanel(initialTab: AdminTabId = 'overview'): void {
  ensureDesignSystemStyles();
  const prev = document.getElementById('dsh-mu-admin-modal');
  if (prev) prev.remove();

  let activeTab: AdminTabId = initialTab;
  let selectedUserId = '';
  let selectedGroupId = 'grp_standard';

  const overlay = el('div', { className: 'dsh-mu-root dsh-mu-overlay' });
  overlay.id = 'dsh-mu-admin-modal';

  const consoleBox = el('div', { className: 'dsh-mu-console' });

  // ---- Left Sidebar Navigation ----
  const sidebar = el('aside', { className: 'dsh-mu-sidebar' });
  const brandBox = el('div', {
    className: 'dsh-mu-brand-box',
    style: 'padding:4px 10px 14px;margin-bottom:6px;border-bottom:1px solid var(--mu-border);',
  });
  brandBox.append(
    el('div', { style: 'font-size:14.5px;font-weight:700;letter-spacing:-0.01em;', text: 'DSH 多租户控制台' }),
    el('div', { style: 'font-size:11px;color:var(--mu-muted);margin-top:2px;', text: 'Enterprise Governance v0.2' }),
  );
  sidebar.appendChild(brandBox);

  const navButtons = new Map<AdminTabId, HTMLButtonElement>();
  for (const sec of NAV_SECTIONS) {
    const btn = el('button', { className: 'dsh-mu-nav-btn', text: sec.label });
    btn.type = 'button';
    btn.addEventListener('click', () => {
      activeTab = sec.id;
      void renderActiveSection();
    });
    navButtons.set(sec.id, btn);
    sidebar.appendChild(btn);
  }

  const sidebarFoot = el('div', {
    className: 'dsh-mu-sidebar-foot',
    style: 'margin-top:auto;padding:10px;font-size:11px;color:var(--mu-muted);line-height:1.45;',
    text: '快捷键：Alt+Shift+M 唤起\nEsc 关闭窗口',
  });
  sidebarFoot.style.whiteSpace = 'pre-line';
  sidebar.appendChild(sidebarFoot);

  // ---- Right Main Content Pane ----
  const mainPane = el('div', { className: 'dsh-mu-main' });
  const topbar = el('header', { className: 'dsh-mu-topbar' });
  const titleWrap = el('div');
  const sectionTitle = el('h2', { style: 'margin:0;font-size:17px;font-weight:700;' });
  const sectionSub = el('div', { style: 'font-size:12px;color:var(--mu-muted);margin-top:2px;' });
  titleWrap.append(sectionTitle, sectionSub);

  const topActions = el('div', { style: 'display:flex;align-items:center;gap:8px;' });
  const refreshBtn = makeBtn('刷新', 'default', true);
  refreshBtn.addEventListener('click', () => { void renderActiveSection(); });
  const closeBtn = makeBtn('关闭控制台', 'default', true);
  const closeConsole = (): void => {
    window.removeEventListener('keydown', onEsc);
    overlay.remove();
  };
  closeBtn.addEventListener('click', closeConsole);
  topActions.append(refreshBtn, closeBtn);
  topbar.append(titleWrap, topActions);

  const statusBar = el('div', {
    style: 'display:none;padding:9px 24px;font-size:12.5px;font-weight:600;',
  });
  const body = el('div', { className: 'dsh-mu-body' });
  mainPane.append(topbar, statusBar, body);

  const notify = (msg: string, isError = false): void => {
    statusBar.style.display = 'block';
    statusBar.style.background = isError ? 'var(--mu-danger-soft)' : 'var(--mu-success-soft)';
    statusBar.style.color = isError ? 'var(--mu-danger)' : 'var(--mu-success)';
    statusBar.textContent = msg;
    window.setTimeout(() => {
      statusBar.style.display = 'none';
    }, 3600);
  };

  const ctx: AdminConsoleContext = {
    get selectedUserId() {
      return selectedUserId;
    },
    get selectedGroupId() {
      return selectedGroupId;
    },
    setSelectedUser(uid: string) {
      selectedUserId = uid;
    },
    setSelectedGroup(gid: string) {
      selectedGroupId = gid;
    },
    navigate(tab: AdminTabId) {
      activeTab = tab;
      void renderActiveSection();
    },
    notify,
    async loadUsers(): Promise<AdminUserView[]> {
      const res = await apiJson<{ users: AdminUserView[] }>('/admin/api/users');
      if (!selectedUserId || !res.users.some((u) => u.id === selectedUserId)) {
        selectedUserId = res.users.find((u) => u.role === 'user')?.id ?? res.users[0]?.id ?? '';
      }
      return res.users;
    },
    async loadGroups(): Promise<RoleGroupView[]> {
      const res = await apiJson<{ groups: RoleGroupView[] }>('/admin/api/groups');
      if (!selectedGroupId || !res.groups.some((g) => g.id === selectedGroupId)) {
        selectedGroupId = res.groups[0]?.id ?? '';
      }
      return res.groups;
    },
    async loadPlugins(): Promise<InstalledPluginInfo[]> {
      const res = await apiJson<{ plugins: InstalledPluginInfo[] }>('/admin/api/catalog/plugins');
      return res.plugins;
    },
    async loadModels(): Promise<CatalogModelInfo[]> {
      const res = await apiJson<{ models: CatalogModelInfo[] }>('/admin/api/catalog/models');
      return res.models;
    },
    async loadLdapConfig(): Promise<PublicLdapConfig> {
      const res = await apiJson<{ ldap: PublicLdapConfig }>('/admin/api/ldap/config');
      return res.ldap;
    },
  };

  const renderActiveSection = async (): Promise<void> => {
    const def = NAV_SECTIONS.find((s) => s.id === activeTab) ?? NAV_SECTIONS[0]!;
    sectionTitle.textContent = def.label;
    sectionSub.textContent = def.subtitle;
    for (const [id, btn] of navButtons) {
      btn.classList.toggle('active', id === activeTab);
    }
    body.replaceChildren(
      el('div', { style: 'font-size:13px;color:var(--mu-muted);padding:16px 0;', text: '正在同步数据...' }),
    );
    try {
      if (activeTab === 'overview') await renderOverviewTab(body, ctx);
      else if (activeTab === 'users') await renderUsersTab(body, ctx);
      else if (activeTab === 'groups') await renderGroupsTab(body, ctx);
      else if (activeTab === 'ldap') await renderLdapTab(body, ctx);
      else if (activeTab === 'plugins') await renderPluginsTab(body, ctx);
      else if (activeTab === 'models') await renderModelsTab(body, ctx);
      else await renderSandboxAuditTab(body, ctx);
    } catch (err) {
      body.replaceChildren(
        el('div', {
          style: 'padding:14px;border-radius:10px;background:var(--mu-danger-soft);color:var(--mu-danger);font-size:13px;',
          text: `页面加载失败：${(err as Error).message}`,
        }),
      );
    }
  };

  const onEsc = (ev: KeyboardEvent): void => {
    if (ev.key === 'Escape' && !document.getElementById('dsh-mu-user-inspector')) {
      closeConsole();
    }
  };
  window.addEventListener('keydown', onEsc);

  overlay.addEventListener('click', (ev) => {
    if (ev.target === overlay) closeConsole();
  });

  consoleBox.append(sidebar, mainPane);
  overlay.appendChild(consoleBox);
  document.body.appendChild(overlay);
  void renderActiveSection();
}
