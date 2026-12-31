import type { MultiuserSnapshot } from '../../shared/types.js';
import { ensureDesignSystemStyles } from './theme.js';

export type UserModeId = 'standard';

export interface ClientCordisContextLike {
  effect?: (fn: () => () => void, label?: string) => void;
  inject?: (services: string[], callback: (child: ClientCordisContextLike) => void) => void;
  get?: <T = unknown>(name: string) => T | undefined;
}

interface SessionSummaryLike {
  id: string;
  blank?: boolean;
  retainedBy?: { mainView?: number };
  projectionValues?: {
    agentPreset?: string;
    agentPresetSelectable?: boolean;
    sessionListMetadata?: { blank?: boolean };
  };
}

interface SessionsServiceLike {
  list?: {
    getSnapshot(): { byId: Record<string, SessionSummaryLike> };
    subscribe(listener: () => void): () => void;
  };
}

interface AgentPresetsRemoteLike {
  select?: (sessionId: string, presetId: string) => Promise<{
    ok: boolean;
    value?: string;
    error?: { message?: string; details?: { reason?: string } };
  }>;
  composed?: (sessionId: string) => Promise<{ ok: boolean; value?: string | null }>;
}

const TASK_MODE_TOOLTIP =
  '任务模式：优先依据已授权技能与文档直接提供解决方案，不主动外连服务或修改配置';

function makeSparkleSvg(size = 13): SVGSVGElement {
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
  svg.setAttribute('class', 'dsh-mu-mode-icon');
  const p = document.createElementNS(ns, 'path');
  p.setAttribute(
    'd',
    'M12 3l1.9 5.8a2 2 0 0 0 1.3 1.3L21 12l-5.8 1.9a2 2 0 0 0-1.3 1.3L12 21l-1.9-5.8a2 2 0 0 0-1.3-1.3L3 12l5.8-1.9a2 2 0 0 0 1.3-1.3z',
  );
  svg.appendChild(p);
  return svg;
}

function createTaskModeBadge(compact: boolean): HTMLDivElement {
  const root = document.createElement('div');
  root.className = 'dsh-mu-root dsh-mu-mode-bar';
  root.setAttribute('data-mu-mode-bar', compact ? 'composer' : 'hero');
  root.setAttribute('data-single', 'true');
  if (compact) root.setAttribute('data-compact', 'true');
  root.setAttribute('role', 'status');
  root.setAttribute('aria-label', '当前会话模式：任务模式');
  root.title = TASK_MODE_TOOLTIP;

  const pill = document.createElement('span');
  pill.className = 'dsh-mu-mode-pill';
  const label = document.createElement('span');
  label.textContent = '任务模式';
  pill.append(makeSparkleSvg(compact ? 12 : 13), label);

  root.appendChild(pill);
  return root;
}

/**
 * Single Gemini-style `✦ 任务模式` pill badge for regular users (`role === 'user'`).
 * Replaces DSH's native preset dropdown visually in Hero and Composer, and silently
 * pins any blank regular-user session to `'standard'` if the host default differs.
 */
export function mountGeminiModeSwitcher(
  snapshot: MultiuserSnapshot,
  clientCtx?: ClientCordisContextLike,
): () => void {
  if (snapshot.role !== 'user' || typeof document === 'undefined') {
    return () => {};
  }
  ensureDesignSystemStyles();

  let disposed = false;
  let sessionsSvc: SessionsServiceLike | undefined;
  let agentPresetsRemote: AgentPresetsRemoteLike | undefined;
  let unsubSessions: (() => void) | undefined;
  const pinnedAttemptedSessions = new Set<string>();
  const instances = new Set<HTMLDivElement>();

  const findCurrentSession = (): SessionSummaryLike | undefined => {
    const byId = sessionsSvc?.list?.getSnapshot().byId;
    if (!byId) return undefined;
    const composerCard = document.querySelector<HTMLElement>('[data-composer-card][data-composer-session]');
    const cardSid = composerCard?.getAttribute('data-composer-session')?.trim();
    if (cardSid && byId[cardSid]) {
      return byId[cardSid];
    }
    const all = Object.values(byId);
    const main = all.find((s) => (s.retainedBy?.mainView ?? 0) > 0);
    return main ?? all.find((s) => s.blank === true);
  };

  const ensurePinnedToTaskMode = (): void => {
    if (disposed || !agentPresetsRemote?.select) return;
    const session = findCurrentSession();
    if (!session) return;

    const isBlank =
      session.blank === true || session.projectionValues?.sessionListMetadata?.blank === true;
    if (!isBlank || pinnedAttemptedSessions.has(session.id)) return;

    const recorded = session.projectionValues?.agentPreset;
    if (recorded === 'standard') return;

    if (recorded && recorded !== 'standard') {
      pinnedAttemptedSessions.add(session.id);
      void agentPresetsRemote.select(session.id, 'standard').catch(() => {});
      return;
    }

    if (agentPresetsRemote.composed) {
      pinnedAttemptedSessions.add(session.id);
      void agentPresetsRemote
        .composed(session.id)
        .then((res) => {
          if (disposed || !res?.ok || res.value === 'standard') return;
          return agentPresetsRemote?.select?.(session.id, 'standard');
        })
        .catch(() => {});
    }
  };

  const attachToHosts = (): void => {
    if (disposed) return;

    // 1. Hero view host slot (`conversation.hero.agentPreset`)
    const heroSlot = document.querySelector<HTMLElement>('[data-slot="conversation.hero.agentPreset"]');
    if (heroSlot && !heroSlot.querySelector('[data-mu-mode-bar="hero"]')) {
      const badge = createTaskModeBadge(false);
      heroSlot.appendChild(badge);
      instances.add(badge);
    }

    // 2. Composer tool row host slot (`conversation.input.left` when DSH's preset chip renders)
    const inputLeft = document.querySelector<HTMLElement>('[data-slot="conversation.input.left"]');
    if (inputLeft) {
      const presetItem = inputLeft.querySelector<HTMLElement>('[data-plugin*="ui-agent-preset"][data-slot-item]');
      const hasNativeChip = Boolean(presetItem?.querySelector('button'));
      const existingComposer = inputLeft.querySelector<HTMLElement>('[data-mu-mode-bar="composer"]');
      if (hasNativeChip && presetItem && !existingComposer) {
        const badge = createTaskModeBadge(true);
        presetItem.appendChild(badge);
        instances.add(badge);
      } else if (!hasNativeChip && existingComposer) {
        existingComposer.remove();
        instances.delete(existingComposer as HTMLDivElement);
      }
    }

    for (const inst of [...instances]) {
      if (!inst.isConnected) instances.delete(inst);
    }

    ensurePinnedToTaskMode();
  };

  const wireServices = (targetCtx: ClientCordisContextLike): void => {
    const s = targetCtx.get?.<SessionsServiceLike>('sessions');
    const r = targetCtx.get?.<{ agentPresets?: AgentPresetsRemoteLike }>('remote');
    if (s) sessionsSvc = s;
    if (r?.agentPresets) agentPresetsRemote = r.agentPresets;

    if (sessionsSvc?.list && !unsubSessions) {
      unsubSessions = sessionsSvc.list.subscribe(() => {
        ensurePinnedToTaskMode();
      });
    }
    ensurePinnedToTaskMode();
  };

  if (clientCtx?.inject) {
    try {
      clientCtx.inject(['sessions', 'remote', 'remote:agentPresets'], (child) => {
        if (!disposed) wireServices(child);
      });
    } catch {
      if (clientCtx.get) wireServices(clientCtx);
    }
  } else if (clientCtx?.get) {
    wireServices(clientCtx);
  }

  attachToHosts();

  let rafScheduled = false;
  const domObserver =
    typeof MutationObserver !== 'undefined'
      ? new MutationObserver(() => {
          if (rafScheduled || disposed) return;
          rafScheduled = true;
          window.requestAnimationFrame(() => {
            rafScheduled = false;
            attachToHosts();
          });
        })
      : null;
  domObserver?.observe(document.body, { childList: true, subtree: true });

  return () => {
    disposed = true;
    unsubSessions?.();
    domObserver?.disconnect();
    for (const inst of instances) inst.remove();
    instances.clear();
  };
}
