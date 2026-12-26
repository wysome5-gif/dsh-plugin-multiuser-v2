import type { MultiuserSnapshot } from '../shared/types.js';
import { openAdminPanel } from './admin/panel.js';
import { openPasswordModal } from './login/password-modal.js';
import { el, ensureDesignSystemStyles } from './ui/theme.js';
import { openWorkspaceDrawer } from './workspace/drawer.js';

export const name = 'dsh-plugin-multiuser-client';

const DOCK_POS_KEY = 'dsh_mu_dock_pos_v2';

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
    [data-plugin-id="ui-plugin-manager"],
    [data-plugin-id="ui-plugin-market"],
    [data-settings-section="models"],
    [data-settings-section="credentials"],
    [data-testid="nav-plugins"],
    [data-testid="nav-plugin-market"],
    [data-testid="settings-models"],
    [data-testid="exec-host-selector"],
    a[href*="/plugins"],
    a[href*="/settings/models"] {
      display: none !important;
    }
  `;
  document.head.appendChild(style);
  return style;
}

/**
 * Mount non-intrusive, draggable, collapsible floating User Status Dock.
 * Defaults to bottom-right (`bottom: 16px; right: 16px`) so it never obscures
 * DSH's top-right toolbar buttons, and remembers user-dragged position.
 */
function mountUserDock(snapshot: MultiuserSnapshot): HTMLElement {
  ensureDesignSystemStyles();
  const existing = document.getElementById('dsh-mu-user-bar');
  if (existing) existing.remove();

  const dock = el('div', { className: 'dsh-mu-root dsh-mu-dock' });
  dock.id = 'dsh-mu-user-bar';

  // Restore saved position or default safely to bottom-right
  let savedPos: { bottom?: number; right?: number } = { bottom: 16, right: 16 };
  try {
    const raw = window.localStorage.getItem(DOCK_POS_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as { bottom?: number; right?: number };
      if (typeof parsed.bottom === 'number' && typeof parsed.right === 'number') {
        savedPos = {
          bottom: Math.max(8, Math.min(window.innerHeight - 52, parsed.bottom)),
          right: Math.max(8, Math.min(window.innerWidth - 120, parsed.right)),
        };
      }
    }
  } catch {
    // ignore storage blocked
  }
  dock.style.bottom = `${savedPos.bottom ?? 16}px`;
  dock.style.right = `${savedPos.right ?? 16}px`;

  // Avatar handle (drag handle + collapse/expand click)
  const initial = (snapshot.displayName || snapshot.username || 'U').trim().charAt(0).toUpperCase();
  const avatar = el('button', {
    style:
      'width:26px;height:26px;border-radius:999px;border:none;background:linear-gradient(135deg,#3b82f6,#1d4ed8);color:#fff;font-size:12px;font-weight:700;cursor:grab;display:inline-flex;align-items:center;justify-content:center;flex-shrink:0;',
    text: initial,
    title: '拖拽可移动位置 · 点击展开/收起',
  });
  avatar.type = 'button';

  const contentWrap = el('div', {
    style: 'display:inline-flex;align-items:center;gap:6px;',
  });

  const nameSpan = el('span', {
    style: 'font-weight:600;padding:0 2px;max-width:130px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;',
    text: snapshot.displayName || snapshot.username,
  });
  contentWrap.appendChild(nameSpan);

  const roleTag = el('span', {
    style: `font-size:10.5px;padding:1.5px 6px;border-radius:999px;background:${
      snapshot.role === 'admin' ? 'rgba(59,130,246,0.28)' : 'rgba(16,185,129,0.24)'
    };color:${snapshot.role === 'admin' ? '#93c5fd' : '#6ee7b7'};font-weight:600;`,
    text:
      snapshot.role === 'admin'
        ? '管理员'
        : snapshot.authSource === 'ldap'
          ? 'LDAP'
          : (snapshot.groupName ?? '沙箱成员'),
  });
  contentWrap.appendChild(roleTag);

  const wsBtn = el('button', { className: 'dsh-mu-dock-btn', text: '工作台' });
  wsBtn.type = 'button';
  wsBtn.addEventListener('click', () =>
    openWorkspaceDrawer({
      onOpenAdmin: snapshot.uiFlags.showAdminPanel ? () => openAdminPanel() : undefined,
    }),
  );
  contentWrap.appendChild(wsBtn);

  if (snapshot.uiFlags.showAdminPanel) {
    const adminBtn = el('button', {
      className: 'dsh-mu-dock-btn dsh-mu-dock-btn-accent',
      text: '控制台',
      title: '打开企业多用户与权限控制台 (Alt+Shift+M)',
    });
    adminBtn.type = 'button';
    adminBtn.addEventListener('click', () => openAdminPanel());
    contentWrap.appendChild(adminBtn);
  }

  const outBtn = el('button', { className: 'dsh-mu-dock-btn', text: '退出' });
  outBtn.type = 'button';
  outBtn.addEventListener('click', async () => {
    await fetch('/auth/logout', { method: 'POST', credentials: 'same-origin' }).catch(() => {});
    window.location.assign('/auth/login');
  });
  contentWrap.appendChild(outBtn);

  // Drag & Collapse interactions
  let collapsed = false;
  let dragging = false;
  let moved = false;
  let startX = 0;
  let startY = 0;
  let origRight = savedPos.right ?? 16;
  let origBottom = savedPos.bottom ?? 16;

  avatar.addEventListener('pointerdown', (ev) => {
    dragging = true;
    moved = false;
    startX = ev.clientX;
    startY = ev.clientY;
    origRight = Number.parseFloat(dock.style.right) || 16;
    origBottom = Number.parseFloat(dock.style.bottom) || 16;
    avatar.setPointerCapture(ev.pointerId);
  });

  avatar.addEventListener('pointermove', (ev) => {
    if (!dragging) return;
    const dx = ev.clientX - startX;
    const dy = ev.clientY - startY;
    if (Math.abs(dx) > 4 || Math.abs(dy) > 4) moved = true;
    if (!moved) return;
    const nextRight = Math.max(8, Math.min(window.innerWidth - 60, origRight - dx));
    const nextBottom = Math.max(8, Math.min(window.innerHeight - 44, origBottom - dy));
    dock.style.right = `${nextRight}px`;
    dock.style.bottom = `${nextBottom}px`;
  });

  avatar.addEventListener('pointerup', (ev) => {
    if (!dragging) return;
    dragging = false;
    avatar.releasePointerCapture(ev.pointerId);
    if (moved) {
      try {
        window.localStorage.setItem(
          DOCK_POS_KEY,
          JSON.stringify({
            right: Number.parseFloat(dock.style.right) || 16,
            bottom: Number.parseFloat(dock.style.bottom) || 16,
          }),
        );
      } catch {
        // ignore
      }
    } else {
      collapsed = !collapsed;
      contentWrap.style.display = collapsed ? 'none' : 'inline-flex';
    }
  });

  dock.append(avatar, contentWrap);
  document.body.appendChild(dock);
  return dock;
}

export function apply(ctx?: { effect?: (fn: () => () => void, label?: string) => void }): void {
  if (typeof window === 'undefined' || typeof document === 'undefined') return;

  let disposed = false;
  let cleanup: (() => void) | undefined;

  const mountWithSnapshot = (snapshot: MultiuserSnapshot): void => {
    if (disposed) return;
    cleanup?.();
    const styleEl = injectProjectionStyles(snapshot);
    const dockEl = mountUserDock(snapshot);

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
      dockEl.remove();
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
