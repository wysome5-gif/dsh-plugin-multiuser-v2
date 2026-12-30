import type { MultiuserSnapshot } from '../shared/types.js';
import { openAdminPanel } from './admin/panel.js';
import { openPasswordModal } from './login/password-modal.js';
import { mountGeminiModeSwitcher, type ClientCordisContextLike } from './ui/mode-switcher.js';
import { el, ensureDesignSystemStyles } from './ui/theme.js';
import { mountUploadSizeLimitGuard } from './ui/upload-limit-guard.js';
import { openWorkspaceDrawer } from './workspace/drawer.js';

export const name = 'dsh-plugin-multiuser-client';

function readSnapshot(): MultiuserSnapshot | undefined {
  const globalObj = globalThis as unknown as { __DSH_MULTIUSER__?: MultiuserSnapshot };
  return globalObj.__DSH_MULTIUSER__;
}

async function fetchSnapshotFallback(): Promise<MultiuserSnapshot | undefined> {
  try {
    const res = await fetch('/auth/me', { credentials: 'same-origin' });
    if (!res.ok) return undefined;
    const data = (await res.json()) as {
      user?: {
        id: string;
        username: string;
        displayName?: string;
        authSource?: 'local' | 'ldap';
        role: 'admin' | 'user';
        mustChangePassword?: boolean;
        dailyTokenLimit?: number;
        expiresAt?: number | null;
      };
      effective?: { dailyTokenLimit?: number; groups?: Array<{ name: string }> };
      maxUploadBytes?: number;
      uiFlags?: MultiuserSnapshot['uiFlags'];
    };
    if (!data.user || !data.uiFlags) return undefined;
    return {
      userId: data.user.id,
      username: data.user.username,
      displayName: data.user.displayName ?? data.user.username,
      authSource: data.user.authSource ?? 'local',
      groupName: data.effective?.groups?.[0]?.name,
      role: data.user.role,
      mustChangePassword: Boolean(data.user.mustChangePassword),
      dailyTokenLimit: data.effective?.dailyTokenLimit ?? data.user.dailyTokenLimit ?? 0,
      expiresAt: data.user.expiresAt ?? null,
      maxUploadBytes: data.maxUploadBytes,
      uiFlags: data.uiFlags,
    };
  } catch {
    return undefined;
  }
}

/**
 * Inject CSS projection rules to hide admin-only navigation entries for regular users.
 * Note: presentation-layer projection only; real security enforcement runs on the Host!
 */
function injectProjectionStyles(snapshot: MultiuserSnapshot): HTMLStyleElement | undefined {
  if (snapshot.role === 'admin') return undefined;
  const style = document.createElement('style');
  style.id = 'dsh-mu-projection-style';
  style.textContent = `
    [data-plugin*="ui-plugin-manager"],
    [data-plugin*="ui-plugin-market"],
    [data-plugin-id="ui-plugin-manager"],
    [data-plugin-id="ui-plugin-market"],
    [data-settings-section="models"],
    [data-settings-section="credentials"],
    [data-settings-section="agent-presets"],
    [data-testid="nav-plugins"],
    [data-testid="nav-plugin-market"],
    [data-testid="settings-models"],
    [data-testid="exec-host-selector"],
    a[href*="/plugins"],
    a[href*="/settings/models"],
    [data-slot="conversation.hero.agentPreset"] > *:not([data-mu-mode-bar]),
    [data-slot="conversation.input.left"] [data-plugin*="ui-agent-preset"][data-slot-item] > *:not([data-mu-mode-bar]) {
      display: none !important;
    }
  `;
  document.head.appendChild(style);
  return style;
}

function makeSvgIcon(pathD: string, size = 14): SVGSVGElement {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('width', String(size));
  svg.setAttribute('height', String(size));
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.style.flexShrink = '0';
  const p = document.createElementNS(ns, 'path');
  p.setAttribute('d', pathD);
  svg.appendChild(p);
  return svg;
}

/**
 * Locate DeepSeek Harness's native left-sidebar bottom container (`.footArea` inside `SidebarRoot`).
 * Verified against `@deepseek-ai/dsh-client-ui-sidebar/src/client/SidebarRoot.tsx`:
 * `<div class="footArea"><div class="footerActions"><div data-slot="sidebar.footer.action">...</div></div><div class="settingsArea"><div data-slot="sidebar.settings">...</div></div></div>`
 */
function findDshSidebarFooterHost(): { footArea: HTMLElement; sidebarRoot: HTMLElement } | null {
  const settingsSlot = document.querySelector<HTMLElement>('[data-slot="sidebar.settings"]');
  if (settingsSlot?.parentElement?.parentElement) {
    const footArea = settingsSlot.parentElement.parentElement;
    const sidebarRoot = footArea.parentElement ?? footArea;
    return { footArea, sidebarRoot };
  }

  const footerActionSlot = document.querySelector<HTMLElement>('[data-slot="sidebar.footer.action"]');
  if (footerActionSlot?.parentElement?.parentElement) {
    const footArea = footerActionSlot.parentElement.parentElement;
    const sidebarRoot = footArea.parentElement ?? footArea;
    return { footArea, sidebarRoot };
  }

  const sidebarSlot = document.querySelector<HTMLElement>('[data-slot="sidebar"]');
  const sidebarRoot = sidebarSlot?.firstElementChild as HTMLElement | null;
  if (sidebarRoot && sidebarRoot.lastElementChild instanceof HTMLElement) {
    return { footArea: sidebarRoot.lastElementChild, sidebarRoot };
  }

  return null;
}

/**
 * Mount the Account & Taskbar widget embedded natively at the bottom of DSH's left sidebar
 * (right below the Settings trigger inside `.footArea`).
 * Automatically adapts to DSH's collapsed 56px icon rail and survives React re-mounts.
 */
function mountSidebarUserFooter(snapshot: MultiuserSnapshot): () => void {
  ensureDesignSystemStyles();
  const existing = document.getElementById('dsh-mu-user-bar');
  if (existing) existing.remove();

  const footer = el('div', { className: 'dsh-mu-root dsh-mu-sidebar-footer' });
  footer.id = 'dsh-mu-user-bar';

  const openMyWorkspace = (): void =>
    openWorkspaceDrawer({
      onOpenAdmin: snapshot.uiFlags.showAdminPanel ? () => openAdminPanel() : undefined,
    });

  // ---- Row 1: User Avatar + Name + Role Pill + Quick Logout Icon ----
  const profileRow = el('div', { className: 'dsh-mu-sb-profile-row' });

  const displayTitle = snapshot.displayName || snapshot.username;
  const roleLabel =
    snapshot.role === 'admin'
      ? '管理员'
      : snapshot.authSource === 'ldap'
        ? 'LDAP'
        : (snapshot.groupName ?? '成员');

  const profileBtn = el('button', {
    className: 'dsh-mu-sb-profile-btn',
    title: `${displayTitle} (@${snapshot.username}) · 点击打开个人工作台`,
  });
  profileBtn.type = 'button';
  profileBtn.addEventListener('click', openMyWorkspace);

  const initial = (displayTitle || 'U').trim().charAt(0).toUpperCase();
  const avatar = el('span', { className: 'dsh-mu-sb-avatar', text: initial });

  const meta = el('span', { className: 'dsh-mu-sb-meta' });
  const nameEl = el('span', { className: 'dsh-mu-sb-name', text: displayTitle });
  const tagEl = el('span', {
    className: `dsh-mu-sb-tag${snapshot.role === 'admin' ? '' : ' member'}`,
    text: roleLabel,
  });
  meta.append(nameEl, tagEl);
  profileBtn.append(avatar, meta);

  const logoutIconBtn = el('button', {
    className: 'dsh-mu-sb-icon-btn',
    title: '退出登录',
  });
  logoutIconBtn.type = 'button';
  logoutIconBtn.setAttribute('aria-label', '退出登录');
  logoutIconBtn.appendChild(
    makeSvgIcon('M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4 M16 17l5-5-5-5 M21 12H9', 15),
  );
  logoutIconBtn.addEventListener('click', async () => {
    await fetch('/auth/logout', { method: 'POST', credentials: 'same-origin' }).catch(() => {});
    window.location.assign('/auth/login');
  });

  profileRow.append(profileBtn, logoutIconBtn);

  // ---- Row 2: Embedded Quick Action Buttons inside Left Sidebar ----
  const actionsRow = el('div', { className: 'dsh-mu-sb-actions' });

  const wsBtn = el('button', {
    className: 'dsh-mu-sb-action-btn',
    title: '查看个人配额、沙箱磁盘与工作区文件',
  });
  wsBtn.type = 'button';
  wsBtn.append(
    makeSvgIcon('M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z', 13),
    el('span', { text: '工作台' }),
  );
  wsBtn.addEventListener('click', openMyWorkspace);
  actionsRow.appendChild(wsBtn);

  if (snapshot.uiFlags.showAdminPanel) {
    const adminBtn = el('button', {
      className: 'dsh-mu-sb-action-btn primary',
      title: '打开企业账号、权限组、LDAP 与沙箱控制台 (Alt+Shift+M)',
    });
    adminBtn.type = 'button';
    adminBtn.append(
      makeSvgIcon('M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z', 13),
      el('span', { text: '控制台' }),
    );
    adminBtn.addEventListener('click', () => openAdminPanel());
    actionsRow.appendChild(adminBtn);
  } else if (snapshot.authSource !== 'ldap') {
    const pwBtn = el('button', {
      className: 'dsh-mu-sb-action-btn',
      title: '修改登录密码',
    });
    pwBtn.type = 'button';
    pwBtn.append(
      makeSvgIcon('M12 17v2 M7 11V7a5 5 0 0 1 10 0v4 M5 11h14a2 2 0 0 1 2 2v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-7a2 2 0 0 1 2-2z', 13),
      el('span', { text: '改密' }),
    );
    pwBtn.addEventListener('click', () => openPasswordModal());
    actionsRow.appendChild(pwBtn);
  }

  footer.append(profileRow, actionsRow);

  // ---- Attach to DSH Left Sidebar `.footArea` & Observe Collapsed Rail Width ----
  let observedRoot: HTMLElement | null = null;
  const updateRailState = (sidebarRoot: HTMLElement): void => {
    const width = sidebarRoot.getBoundingClientRect().width;
    const isCollapsedClass = Array.from(sidebarRoot.classList).some((c) => /collapsed/i.test(c));
    const isRail = isCollapsedClass || (width > 0 && width <= 92);
    if (isRail) {
      footer.setAttribute('data-rail', 'true');
    } else {
      footer.removeAttribute('data-rail');
    }
  };

  const resizeObserver =
    typeof ResizeObserver !== 'undefined'
      ? new ResizeObserver((entries) => {
          for (const ent of entries) {
            if (ent.target instanceof HTMLElement) {
              updateRailState(ent.target);
            }
          }
        })
      : null;

  const ensureAttached = (): void => {
    const found = findDshSidebarFooterHost();
    if (found) {
      footer.classList.remove('dsh-mu-fallback-fixed');
      if (footer.parentElement !== found.footArea) {
        found.footArea.appendChild(footer);
      }
      if (observedRoot !== found.sidebarRoot) {
        if (observedRoot) resizeObserver?.unobserve(observedRoot);
        observedRoot = found.sidebarRoot;
        resizeObserver?.observe(observedRoot);
      }
      updateRailState(found.sidebarRoot);
    } else if (!footer.parentElement) {
      // Temporary bottom-left fallback before React mounts `SidebarRoot`
      footer.classList.add('dsh-mu-fallback-fixed');
      footer.removeAttribute('data-rail');
      document.body.appendChild(footer);
    }
  };

  ensureAttached();

  let rafScheduled = false;
  const domObserver =
    typeof MutationObserver !== 'undefined'
      ? new MutationObserver(() => {
          if (rafScheduled) return;
          rafScheduled = true;
          window.requestAnimationFrame(() => {
            rafScheduled = false;
            ensureAttached();
          });
        })
      : null;

  domObserver?.observe(document.body, { childList: true, subtree: true });

  return () => {
    domObserver?.disconnect();
    resizeObserver?.disconnect();
    footer.remove();
  };
}

export function apply(ctx?: ClientCordisContextLike): void {
  if (typeof window === 'undefined' || typeof document === 'undefined') return;

  let disposed = false;
  let cleanup: (() => void) | undefined;

  const mountWithSnapshot = (snapshot: MultiuserSnapshot): void => {
    if (disposed) return;
    cleanup?.();
    const styleEl = injectProjectionStyles(snapshot);
    const unmountFooter = mountSidebarUserFooter(snapshot);
    const maxUploadBytes = snapshot.maxUploadBytes ?? 45 * 1024 * 1024;
    const unmountUploadGuard = mountUploadSizeLimitGuard(maxUploadBytes);
    const unmountModeSwitcher = mountGeminiModeSwitcher(snapshot, ctx);

    const onKeyDown = (ev: KeyboardEvent): void => {
      if (snapshot.uiFlags.showAdminPanel && ev.altKey && ev.shiftKey && ev.code === 'KeyM') {
        ev.preventDefault();
        openAdminPanel();
      }
    };
    window.addEventListener('keydown', onKeyDown);

    if (snapshot.mustChangePassword && snapshot.authSource !== 'ldap') {
      openPasswordModal({ mandatory: true });
    }
    cleanup = () => {
      window.removeEventListener('keydown', onKeyDown);
      styleEl?.remove();
      unmountFooter();
      unmountUploadGuard();
      unmountModeSwitcher();
    };
  };

  const boot = (): void => {
    const injected = readSnapshot();
    if (injected) {
      mountWithSnapshot(injected);
      return;
    }
    void fetchSnapshotFallback().then((fetched) => {
      if (fetched) mountWithSnapshot(fetched);
    });
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot, { once: true });
  } else {
    boot();
  }

  ctx?.effect?.(() => () => {
    disposed = true;
    cleanup?.();
  }, 'dsh-plugin-multiuser: client ui');
}

export const inject: readonly string[] = [];
export default { name, inject, apply };
export { openAdminPanel, openPasswordModal, openWorkspaceDrawer };
