/**
 * Adaptive Light/Dark Enterprise Design System & DOM Helpers for DSH Multi-User Client UI.
 * All classes are prefixed with `dsh-mu-` to guarantee zero collision with host DSH styles.
 */

const STYLE_ID = 'dsh-mu-design-system';

export function ensureDesignSystemStyles(): void {
  if (typeof document === 'undefined') return;
  if (document.getElementById(STYLE_ID)) return;

  const style = document.createElement('style');
  style.id = STYLE_ID;
  style.textContent = `
    :root {
      --mu-bg: #ffffff;
      --mu-surface: #f8fafc;
      --mu-surface-2: #f1f5f9;
      --mu-border: #e2e8f0;
      --mu-border-strong: #cbd5e1;
      --mu-text: #0f172a;
      --mu-text-2: #334155;
      --mu-muted: #64748b;
      --mu-primary: #2563eb;
      --mu-primary-hover: #1d4ed8;
      --mu-primary-soft: rgba(37, 99, 235, 0.11);
      --mu-success: #059669;
      --mu-success-soft: rgba(5, 150, 105, 0.12);
      --mu-warning: #d97706;
      --mu-warning-soft: rgba(217, 119, 6, 0.14);
      --mu-danger: #dc2626;
      --mu-danger-soft: rgba(220, 38, 38, 0.12);
      --mu-backdrop: rgba(15, 23, 42, 0.56);
      --mu-shadow: 0 24px 64px rgba(15, 23, 42, 0.24);
      --mu-font: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", sans-serif;
      --mu-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --mu-bg: #0f172a;
        --mu-surface: #151f33;
        --mu-surface-2: #1e293b;
        --mu-border: #243248;
        --mu-border-strong: #334155;
        --mu-text: #f1f5f9;
        --mu-text-2: #cbd5e1;
        --mu-muted: #94a3b8;
        --mu-primary: #3b82f6;
        --mu-primary-hover: #2563eb;
        --mu-primary-soft: rgba(59, 130, 246, 0.18);
        --mu-success: #34d399;
        --mu-success-soft: rgba(52, 211, 153, 0.16);
        --mu-warning: #fbbf24;
        --mu-warning-soft: rgba(251, 191, 36, 0.16);
        --mu-danger: #f87171;
        --mu-danger-soft: rgba(248, 113, 113, 0.16);
        --mu-backdrop: rgba(2, 6, 23, 0.72);
        --mu-shadow: 0 28px 70px rgba(0, 0, 0, 0.55);
      }
    }
    html[data-theme="light"], html.light {
      --mu-bg: #ffffff;
      --mu-surface: #f8fafc;
      --mu-surface-2: #f1f5f9;
      --mu-border: #e2e8f0;
      --mu-border-strong: #cbd5e1;
      --mu-text: #0f172a;
      --mu-text-2: #334155;
      --mu-muted: #64748b;
    }
    html[data-theme="dark"], html.dark {
      --mu-bg: #0f172a;
      --mu-surface: #151f33;
      --mu-surface-2: #1e293b;
      --mu-border: #243248;
      --mu-border-strong: #334155;
      --mu-text: #f1f5f9;
      --mu-text-2: #cbd5e1;
      --mu-muted: #94a3b8;
    }

    .dsh-mu-root, .dsh-mu-root * {
      box-sizing: border-box;
      font-family: var(--mu-font);
    }
    .dsh-mu-overlay {
      position: fixed;
      inset: 0;
      z-index: 2147482800;
      background: var(--mu-backdrop);
      backdrop-filter: blur(4px);
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 18px;
      color: var(--mu-text);
    }
    .dsh-mu-console {
      width: 100%;
      max-width: 1220px;
      height: min(88vh, 860px);
      background: var(--mu-bg);
      border: 1px solid var(--mu-border);
      border-radius: 18px;
      display: grid;
      grid-template-columns: 224px 1fr;
      overflow: hidden;
      box-shadow: var(--mu-shadow);
    }
    @media (max-width: 860px) {
      .dsh-mu-console {
        grid-template-columns: 1fr;
        grid-template-rows: auto 1fr;
      }
      .dsh-mu-sidebar {
        flex-direction: row !important;
        overflow-x: auto;
        padding: 10px 12px !important;
        border-right: none !important;
        border-bottom: 1px solid var(--mu-border);
      }
      .dsh-mu-brand-box, .dsh-mu-sidebar-foot { display: none !important; }
    }
    .dsh-mu-sidebar {
      background: var(--mu-surface);
      border-right: 1px solid var(--mu-border);
      display: flex;
      flex-direction: column;
      padding: 18px 12px 14px;
      gap: 4px;
    }
    .dsh-mu-nav-btn {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      width: 100%;
      text-align: left;
      padding: 9px 12px;
      border-radius: 10px;
      border: none;
      background: transparent;
      color: var(--mu-text-2);
      font-size: 13px;
      font-weight: 500;
      cursor: pointer;
      transition: background 0.14s ease, color 0.14s ease;
      white-space: nowrap;
    }
    .dsh-mu-nav-btn:hover {
      background: var(--mu-surface-2);
      color: var(--mu-text);
    }
    .dsh-mu-nav-btn.active {
      background: var(--mu-primary-soft);
      color: var(--mu-primary);
      font-weight: 600;
    }
    .dsh-mu-main {
      display: flex;
      flex-direction: column;
      min-width: 0;
      min-height: 0;
      background: var(--mu-bg);
    }
    .dsh-mu-topbar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 15px 24px;
      border-bottom: 1px solid var(--mu-border);
    }
    .dsh-mu-body {
      flex: 1;
      overflow: auto;
      padding: 20px 24px;
    }
    .dsh-mu-card {
      background: var(--mu-surface);
      border: 1px solid var(--mu-border);
      border-radius: 13px;
      padding: 16px;
    }
    .dsh-mu-kpi-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
      gap: 12px;
      margin-bottom: 18px;
    }
    .dsh-mu-btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      padding: 7px 13px;
      border-radius: 8px;
      border: 1px solid var(--mu-border-strong);
      background: var(--mu-bg);
      color: var(--mu-text);
      font-size: 12.5px;
      font-weight: 500;
      cursor: pointer;
      white-space: nowrap;
      transition: all 0.14s ease;
    }
    .dsh-mu-btn:hover:not(:disabled) {
      background: var(--mu-surface-2);
    }
    .dsh-mu-btn:disabled {
      opacity: 0.55;
      cursor: not-allowed;
    }
    .dsh-mu-btn-primary {
      background: var(--mu-primary);
      border-color: var(--mu-primary);
      color: #ffffff;
      font-weight: 600;
    }
    .dsh-mu-btn-primary:hover:not(:disabled) {
      background: var(--mu-primary-hover);
      border-color: var(--mu-primary-hover);
    }
    .dsh-mu-btn-danger {
      background: var(--mu-danger-soft);
      border-color: rgba(220, 38, 38, 0.35);
      color: var(--mu-danger);
    }
    .dsh-mu-btn-danger:hover:not(:disabled) {
      background: var(--mu-danger);
      color: #ffffff;
    }
    .dsh-mu-btn-sm {
      padding: 4px 9px;
      font-size: 11.5px;
      border-radius: 7px;
    }
    .dsh-mu-input, .dsh-mu-select, .dsh-mu-textarea {
      padding: 7.5px 11px;
      border-radius: 8px;
      border: 1px solid var(--mu-border-strong);
      background: var(--mu-bg);
      color: var(--mu-text);
      font-size: 13px;
      outline: none;
      transition: border-color 0.14s ease, box-shadow 0.14s ease;
    }
    .dsh-mu-input:focus, .dsh-mu-select:focus, .dsh-mu-textarea:focus {
      border-color: var(--mu-primary);
      box-shadow: 0 0 0 3px var(--mu-primary-soft);
    }
    .dsh-mu-badge {
      display: inline-flex;
      align-items: center;
      gap: 4px;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 600;
      white-space: nowrap;
    }
    .dsh-mu-badge-neutral { background: var(--mu-surface-2); color: var(--mu-text-2); }
    .dsh-mu-badge-primary { background: var(--mu-primary-soft); color: var(--mu-primary); }
    .dsh-mu-badge-success { background: var(--mu-success-soft); color: var(--mu-success); }
    .dsh-mu-badge-warning { background: var(--mu-warning-soft); color: var(--mu-warning); }
    .dsh-mu-badge-danger  { background: var(--mu-danger-soft);  color: var(--mu-danger); }

    .dsh-mu-table {
      width: 100%;
      border-collapse: collapse;
      font-size: 12.5px;
    }
    .dsh-mu-table th {
      text-align: left;
      padding: 9px 11px;
      background: var(--mu-surface);
      color: var(--mu-muted);
      font-weight: 600;
      border-bottom: 1px solid var(--mu-border);
      white-space: nowrap;
    }
    .dsh-mu-table td {
      padding: 10px 11px;
      border-bottom: 1px solid var(--mu-border);
      vertical-align: middle;
    }
    .dsh-mu-table tr:hover td {
      background: var(--mu-surface);
    }
    .dsh-mu-progress {
      width: 100%;
      height: 7px;
      border-radius: 999px;
      background: var(--mu-surface-2);
      overflow: hidden;
    }
    .dsh-mu-progress-bar {
      height: 100%;
      border-radius: 999px;
      background: var(--mu-primary);
      transition: width 0.25s ease;
    }
    .dsh-mu-drawer-backdrop {
      position: fixed;
      inset: 0;
      z-index: 2147482850;
      background: var(--mu-backdrop);
      backdrop-filter: blur(3px);
      display: flex;
      justify-content: flex-end;
      color: var(--mu-text);
    }
    .dsh-mu-drawer-backdrop.dsh-mu-drawer-left {
      justify-content: flex-start;
    }
    .dsh-mu-drawer {
      width: min(460px, 94vw);
      height: 100%;
      background: var(--mu-bg);
      border-left: 1px solid var(--mu-border);
      display: flex;
      flex-direction: column;
      box-shadow: var(--mu-shadow);
    }
    .dsh-mu-drawer-left .dsh-mu-drawer {
      border-left: none;
      border-right: 1px solid var(--mu-border);
    }
    .dsh-mu-code {
      font-family: var(--mu-mono);
      font-size: 11px;
      padding: 1px 6px;
      border-radius: 5px;
      background: var(--mu-surface-2);
      color: var(--mu-text-2);
    }

    /* Native embedded footer card inside DeepSeek Harness left sidebar (.footArea) */
    .dsh-mu-sidebar-footer {
      width: 100%;
      min-width: 0;
      margin-top: 4px;
      padding: 6px 3px 2px;
      border-top: 1px solid var(--dsw-alias-divider-primary, var(--dsw-alias-border-subtle, rgba(148, 163, 184, 0.18)));
      display: flex;
      flex-direction: column;
      gap: 5px;
      color: var(--dsw-alias-label-primary, var(--mu-text));
      user-select: none;
    }
    .dsh-mu-sidebar-footer.dsh-mu-fallback-fixed {
      position: fixed;
      left: 8px;
      bottom: 8px;
      z-index: 2147482000;
      width: 236px;
      padding: 8px;
      border: 1px solid var(--mu-border);
      border-radius: 12px;
      background: var(--mu-surface);
      box-shadow: 0 10px 28px rgba(15, 23, 42, 0.18);
    }
    .dsh-mu-sb-profile-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 6px;
      min-width: 0;
    }
    .dsh-mu-sb-profile-btn {
      flex: 1;
      min-width: 0;
      display: flex;
      align-items: center;
      gap: 8px;
      padding: 5px 7px;
      border: none;
      border-radius: var(--dsw-radius-md, 10px);
      background: transparent;
      color: inherit;
      text-align: left;
      cursor: pointer;
      transition: background-color 0.14s ease;
    }
    .dsh-mu-sb-profile-btn:hover {
      background-color: var(--dsw-alias-interactive-bg-hover, rgba(148, 163, 184, 0.14));
    }
    .dsh-mu-sb-avatar {
      width: 26px;
      height: 26px;
      border-radius: 999px;
      background: linear-gradient(135deg, #3b82f6, #1d4ed8);
      color: #ffffff;
      font-size: 12px;
      font-weight: 700;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
      box-shadow: 0 1px 3px rgba(29, 78, 216, 0.28);
    }
    .dsh-mu-sb-meta {
      flex: 1;
      min-width: 0;
      display: flex;
      align-items: center;
      gap: 5px;
    }
    .dsh-mu-sb-name {
      font-size: 13px;
      font-weight: 600;
      line-height: 18px;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      color: var(--dsw-alias-label-primary, var(--mu-text));
    }
    .dsh-mu-sb-tag {
      flex-shrink: 0;
      font-size: 10px;
      line-height: 15px;
      padding: 1px 5px;
      border-radius: 999px;
      font-weight: 600;
      background: var(--mu-primary-soft);
      color: var(--mu-primary);
    }
    .dsh-mu-sb-tag.member {
      background: var(--mu-success-soft);
      color: var(--mu-success);
    }
    .dsh-mu-sb-icon-btn {
      width: 28px;
      height: 28px;
      padding: 0;
      border: none;
      border-radius: var(--dsw-radius-sm, 8px);
      background: transparent;
      color: var(--dsw-alias-label-tertiary, var(--mu-muted));
      display: inline-flex;
      align-items: center;
      justify-content: center;
      cursor: pointer;
      flex-shrink: 0;
      transition: background-color 0.14s ease, color 0.14s ease;
    }
    .dsh-mu-sb-icon-btn:hover {
      background-color: var(--dsw-alias-interactive-bg-hover, rgba(148, 163, 184, 0.14));
      color: var(--mu-danger);
    }
    .dsh-mu-sb-actions {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(0, 1fr));
      gap: 4px;
      padding: 0 2px;
    }
    .dsh-mu-sb-action-btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 5px;
      min-height: 28px;
      padding: 4px 8px;
      border-radius: var(--dsw-radius-sm, 8px);
      border: 1px solid var(--dsw-alias-divider-primary, var(--dsw-alias-border-subtle, rgba(148, 163, 184, 0.22)));
      background: transparent;
      color: var(--dsw-alias-label-primary, var(--mu-text));
      font-size: 12px;
      font-weight: 500;
      cursor: pointer;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
      transition: background-color 0.14s ease, border-color 0.14s ease;
    }
    .dsh-mu-sb-action-btn:hover {
      background-color: var(--dsw-alias-interactive-bg-hover, rgba(148, 163, 184, 0.14));
    }
    .dsh-mu-sb-action-btn.primary {
      background: var(--mu-primary-soft);
      border-color: rgba(59, 130, 246, 0.28);
      color: var(--mu-primary);
      font-weight: 600;
    }
    .dsh-mu-sb-action-btn.primary:hover {
      border-color: var(--mu-primary);
    }

    /* Collapsed 56px sidebar rail mode: matches DSH 36x36 rail icon button spec */
    .dsh-mu-sidebar-footer[data-rail="true"] {
      align-items: center;
      padding: 6px 0 2px;
      margin-top: 4px;
    }
    .dsh-mu-sidebar-footer[data-rail="true"] .dsh-mu-sb-meta,
    .dsh-mu-sidebar-footer[data-rail="true"] .dsh-mu-sb-icon-btn,
    .dsh-mu-sidebar-footer[data-rail="true"] .dsh-mu-sb-actions {
      display: none !important;
    }
    .dsh-mu-sidebar-footer[data-rail="true"] .dsh-mu-sb-profile-row {
      justify-content: center;
      width: auto;
    }
    .dsh-mu-sidebar-footer[data-rail="true"] .dsh-mu-sb-profile-btn {
      flex: none;
      width: 36px;
      height: 36px;
      padding: 0;
      justify-content: center;
      border-radius: var(--dsw-radius-md, 10px);
    }

    /* ---- Gemini-style Left-Right Direct-Click Mode Switcher (聊天模式 | 任务模式) ---- */
    .dsh-mu-mode-bar {
      position: relative;
      display: inline-flex;
      align-items: center;
      padding: 3px;
      border-radius: 999px;
      background: var(--dsw-alias-interactive-bg-hover, rgba(148, 163, 184, 0.14));
      border: 1px solid var(--dsw-alias-border-subtle, var(--mu-border));
      box-shadow: inset 0 1px 2px rgba(15, 23, 42, 0.04);
      user-select: none;
      vertical-align: middle;
      flex: none;
      height: 32px;
      isolation: isolate;
      transition: opacity 0.16s ease, border-color 0.16s ease;
    }
    .dsh-mu-mode-bar[data-compact="true"] {
      height: 28px;
      padding: 2px;
    }
    .dsh-mu-mode-bar[data-locked="true"] {
      opacity: 0.72;
    }
    .dsh-mu-mode-bar[data-busy="true"] {
      opacity: 0.68;
      pointer-events: none;
    }
    .dsh-mu-mode-slider {
      position: absolute;
      top: 3px;
      left: 3px;
      bottom: 3px;
      border-radius: 999px;
      background: var(--dsw-alias-bg-elevated, var(--mu-bg));
      border: 1px solid rgba(59, 130, 246, 0.24);
      box-shadow: 0 1px 4px rgba(15, 23, 42, 0.10), 0 0 0 0.5px rgba(59, 130, 246, 0.08);
      transition: transform 220ms cubic-bezier(0.2, 0, 0, 1), width 220ms cubic-bezier(0.2, 0, 0, 1);
      z-index: 0;
      pointer-events: none;
    }
    .dsh-mu-mode-bar[data-compact="true"] .dsh-mu-mode-slider {
      top: 2px;
      left: 2px;
      bottom: 2px;
    }
    @media (prefers-color-scheme: dark) {
      .dsh-mu-mode-bar {
        background: var(--dsw-alias-interactive-bg-hover, rgba(148, 163, 184, 0.12));
        border-color: var(--dsw-alias-border-subtle, rgba(148, 163, 184, 0.18));
      }
      .dsh-mu-mode-slider {
        background: var(--dsw-alias-bg-elevated, #1e293b);
        border-color: rgba(96, 165, 250, 0.34);
        box-shadow: 0 1px 6px rgba(0, 0, 0, 0.36);
      }
    }
    .dsh-mu-mode-btn {
      position: relative;
      z-index: 1;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 5px;
      height: 100%;
      padding: 0 12px;
      border: none;
      border-radius: 999px;
      background: transparent;
      color: var(--dsw-alias-label-secondary, var(--mu-muted));
      font-size: 12.5px;
      font-weight: 500;
      line-height: 1;
      white-space: nowrap;
      cursor: pointer;
      outline: none;
      transition: color 180ms ease;
    }
    .dsh-mu-mode-bar[data-compact="true"] .dsh-mu-mode-btn {
      padding: 0 9px;
      font-size: 12px;
      gap: 4px;
    }
    .dsh-mu-mode-btn:hover:not(:disabled):not([aria-checked="true"]) {
      color: var(--dsw-alias-label-primary, var(--mu-text));
    }
    .dsh-mu-mode-btn[aria-checked="true"] {
      color: var(--dsw-alias-label-primary, var(--mu-text));
      font-weight: 600;
    }
    .dsh-mu-mode-btn[aria-checked="true"] .dsh-mu-mode-icon {
      color: var(--dsw-alias-state-business-primary, var(--mu-primary));
    }
    .dsh-mu-mode-btn:focus-visible {
      box-shadow: 0 0 0 2px var(--dsw-focus-ring-color, var(--mu-primary));
    }
    .dsh-mu-mode-btn:disabled {
      cursor: default;
    }
    .dsh-mu-mode-icon {
      flex: none;
      transition: color 180ms ease;
    }
    @media (prefers-reduced-motion: reduce) {
      .dsh-mu-mode-slider,
      .dsh-mu-mode-btn,
      .dsh-mu-mode-icon {
        transition: none;
      }
    }

    /* ---- Floating UX Toast (Upload limit guard & Mode switcher refusal) ---- */
    .dsh-mu-float-toast {
      position: fixed;
      z-index: 2147483000;
      display: inline-flex;
      align-items: center;
      gap: 8px;
      max-width: min(92vw, 480px);
      padding: 9px 14px;
      border-radius: 12px;
      background: var(--mu-bg);
      color: var(--mu-text);
      border: 1px solid rgba(220, 38, 38, 0.36);
      box-shadow: 0 12px 32px rgba(15, 23, 42, 0.22);
      font-size: 12.5px;
      font-weight: 500;
      line-height: 1.45;
      pointer-events: none;
      transform: translateX(-50%);
      animation: dsh-mu-toast-in 160ms cubic-bezier(0.2, 0, 0, 1) both;
    }
    .dsh-mu-float-toast[data-tone="warning"] {
      border-color: rgba(217, 119, 6, 0.42);
    }
    @keyframes dsh-mu-toast-in {
      from {
        opacity: 0;
        transform: translateX(-50%) translateY(6px);
      }
      to {
        opacity: 1;
        transform: translateX(-50%) translateY(0);
      }
    }
  `;
  document.head.appendChild(style);
}

export async function apiJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', ...(init?.headers ?? {}) },
    ...init,
  });
  const data = (await res.json().catch(() => ({}))) as T & { error?: string };
  if (!res.ok) {
    throw new Error(data.error ?? `请求失败 (HTTP ${res.status})`);
  }
  return data;
}

export function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  options?: { className?: string; style?: string; text?: string; title?: string },
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (options?.className) node.className = options.className;
  if (options?.style) node.style.cssText = options.style;
  if (options?.text !== undefined) node.textContent = options.text;
  if (options?.title) node.title = options.title;
  return node;
}

export type BadgeTone = 'neutral' | 'primary' | 'success' | 'warning' | 'danger';

export function makeBadge(text: string, tone: BadgeTone = 'neutral'): HTMLSpanElement {
  return el('span', { className: `dsh-mu-badge dsh-mu-badge-${tone}`, text });
}

export function makeBtn(
  label: string,
  variant: 'default' | 'primary' | 'danger' = 'default',
  small = false,
): HTMLButtonElement {
  const classes = ['dsh-mu-btn'];
  if (variant === 'primary') classes.push('dsh-mu-btn-primary');
  if (variant === 'danger') classes.push('dsh-mu-btn-danger');
  if (small) classes.push('dsh-mu-btn-sm');
  const b = el('button', { className: classes.join(' '), text: label });
  b.type = 'button';
  return b;
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function formatTokens(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return '0';
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(2)}M`;
  if (n >= 10_000) return `${(n / 1_000).toFixed(1)}k`;
  return n.toLocaleString();
}

export function formatDateTime(ts: number | null | undefined): string {
  if (!ts || !Number.isFinite(ts)) return '-';
  return new Date(ts).toLocaleString('zh-CN', { hour12: false });
}
