import type { MultiuserSnapshot } from '../../shared/types.js';
import { ensureDesignSystemStyles } from './theme.js';
import { showFloatingToast } from './upload-limit-guard.js';

export type UserModeId = 'chat' | 'standard';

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
  list?: () => Promise<{ ok: boolean; value?: { presets?: Array<{ id: string; isDefault?: boolean }> } }>;
}

interface ModeBarInstance {
  root: HTMLDivElement;
  slider: HTMLDivElement;
  chatBtn: HTMLButtonElement;
  taskBtn: HTMLButtonElement;
  compact: boolean;
}

function makeModeSvg(pathD: string, size = 13): SVGSVGElement {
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
  p.setAttribute('d', pathD);
  svg.appendChild(p);
  return svg;
}

function createModeBar(
  compact: boolean,
  onPick: (mode: UserModeId) => void,
): ModeBarInstance {
  const root = document.createElement('div');
  root.className = 'dsh-mu-root dsh-mu-mode-bar';
  root.setAttribute('data-mu-mode-bar', compact ? 'composer' : 'hero');
  if (compact) root.setAttribute('data-compact', 'true');
  root.setAttribute('role', 'radiogroup');
  root.setAttribute('aria-label', '会话模式切换');

  const slider = document.createElement('div');
  slider.className = 'dsh-mu-mode-slider';
  slider.setAttribute('aria-hidden', 'true');

  const chatBtn = document.createElement('button');
  chatBtn.type = 'button';
  chatBtn.className = 'dsh-mu-mode-btn';
  chatBtn.setAttribute('role', 'radio');
  chatBtn.setAttribute('data-mode', 'chat');
  chatBtn.title = '聊天模式：轻量对话体验，不读写工作区文件，也不运行命令';
  chatBtn.append(
    makeModeSvg('M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z', compact ? 12 : 13),
    Object.assign(document.createElement('span'), { textContent: '聊天模式' }),
  );
  chatBtn.addEventListener('click', (ev) => {
    ev.stopPropagation();
    onPick('chat');
  });

  const taskBtn = document.createElement('button');
  taskBtn.type = 'button';
  taskBtn.className = 'dsh-mu-mode-btn';
  taskBtn.setAttribute('role', 'radio');
  taskBtn.setAttribute('data-mode', 'standard');
  taskBtn.title = '任务模式：可使用隔离沙箱文件、代码编辑与终端命令完成复杂任务';
  taskBtn.append(
    makeModeSvg('M12 3l1.9 5.8a2 2 0 0 0 1.3 1.3L21 12l-5.8 1.9a2 2 0 0 0-1.3 1.3L12 21l-1.9-5.8a2 2 0 0 0-1.3-1.3L3 12l5.8-1.9a2 2 0 0 0 1.3-1.3z', compact ? 12 : 13),
    Object.assign(document.createElement('span'), { textContent: '任务模式' }),
  );
  taskBtn.addEventListener('click', (ev) => {
    ev.stopPropagation();
    onPick('standard');
  });

  root.append(slider, chatBtn, taskBtn);
  return { root, slider, chatBtn, taskBtn, compact };
}

function positionSlider(inst: ModeBarInstance, active: UserModeId): void {
  const target = active === 'chat' ? inst.chatBtn : inst.taskBtn;
  const pad = inst.compact ? 2 : 3;
  const width = target.offsetWidth;
  const left = target.offsetLeft;
  if (width > 0) {
    inst.slider.style.width = `${width}px`;
    inst.slider.style.transform = `translateX(${Math.max(0, left - pad)}px)`;
    inst.slider.style.opacity = '1';
  }
}

/**
 * Gemini-style left-right direct-click mode switcher (`聊天模式` | `任务模式`)
 * mounted strictly for regular users (`role === 'user'`).
 *
 * Visually replaces DSH's native dropdown picker in both Hero
 * (`[data-slot="conversation.hero.agentPreset"]`) and Composer
 * (`[data-slot="conversation.input.left"] [data-plugin*="ui-agent-preset"]`),
 * synchronizing live session state & switching via `ctx.remote.agentPresets.select`.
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
  let activeMode: UserModeId = 'standard';
  let defaultMode: UserModeId = 'standard';
  let stagedMode: UserModeId | undefined;
  let busy = false;
  let locked = false;
  let lastComposedSessionId: string | undefined;
  let sessionsSvc: SessionsServiceLike | undefined;
  let agentPresetsRemote: AgentPresetsRemoteLike | undefined;
  let unsubSessions: (() => void) | undefined;

  const instances = new Set<ModeBarInstance>();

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

  const renderState = (): void => {
    for (const inst of [...instances]) {
      if (!inst.root.isConnected) {
        instances.delete(inst);
        continue;
      }
      inst.chatBtn.setAttribute('aria-checked', activeMode === 'chat' ? 'true' : 'false');
      inst.taskBtn.setAttribute('aria-checked', activeMode === 'standard' ? 'true' : 'false');
      inst.chatBtn.disabled = busy || locked;
      inst.taskBtn.disabled = busy || locked;
      if (locked) {
        inst.root.setAttribute('data-locked', 'true');
        inst.root.title = '当前会话已开始对话，模式已锁定（新建会话可重新选择）';
      } else {
        inst.root.removeAttribute('data-locked');
        inst.root.removeAttribute('title');
      }
      if (busy) inst.root.setAttribute('data-busy', 'true');
      else inst.root.removeAttribute('data-busy');
      positionSlider(inst, activeMode);
    }
  };

  const commitPreset = async (sessionId: string, mode: UserModeId, prevMode: UserModeId): Promise<void> => {
    if (!agentPresetsRemote?.select) return;
    busy = true;
    activeMode = mode;
    renderState();
    try {
      const res = await agentPresetsRemote.select(sessionId, mode);
      if (!res?.ok) {
        activeMode = prevMode;
        const reason = res?.error?.details?.reason ?? res?.error?.message ?? '服务拒绝切换';
        showFloatingToast(`无法切换至「${mode === 'chat' ? '聊天模式' : '任务模式'}」：${reason}`, 'warning');
      } else if (res.value === 'chat' || res.value === 'standard') {
        activeMode = res.value;
      }
    } catch (err) {
      activeMode = prevMode;
      showFloatingToast(
        `无法切换至「${mode === 'chat' ? '聊天模式' : '任务模式'}」：${err instanceof Error ? err.message : String(err)}`,
        'warning',
      );
    } finally {
      busy = false;
      renderState();
    }
  };

  const handlePick = (target: UserModeId): void => {
    if (busy || disposed) return;
    if (locked) {
      showFloatingToast('当前会话已开始对话，模式已锁定；请新建会话后选择模式', 'warning');
      return;
    }
    const session = findCurrentSession();
    if (session) {
      const isSelectable =
        session.blank === true ||
        session.projectionValues?.sessionListMetadata?.blank === true ||
        session.projectionValues?.agentPresetSelectable === true;
      if (!isSelectable) {
        locked = true;
        renderState();
        showFloatingToast('当前会话已开始对话，模式已锁定；请新建会话后选择模式', 'warning');
        return;
      }
      const prev = activeMode;
      if (prev === target && !stagedMode) return;
      stagedMode = undefined;
      if (agentPresetsRemote?.select) {
        void commitPreset(session.id, target, prev);
      } else {
        activeMode = target;
        renderState();
      }
      return;
    }
    stagedMode = target;
    activeMode = target;
    renderState();
  };

  const syncFromSession = (): void => {
    if (disposed || busy) return;
    const session = findCurrentSession();
    if (!session) {
      locked = false;
      activeMode = stagedMode ?? defaultMode;
      renderState();
      return;
    }

    const selectable =
      session.blank === true ||
      session.projectionValues?.sessionListMetadata?.blank === true ||
      session.projectionValues?.agentPresetSelectable === true;
    locked = !selectable;

    const recorded = session.projectionValues?.agentPreset;
    if (recorded === 'chat' || recorded === 'standard') {
      if (stagedMode && session.blank === true && stagedMode !== recorded && agentPresetsRemote?.select) {
        const next = stagedMode;
        stagedMode = undefined;
        void commitPreset(session.id, next, recorded);
        return;
      }
      if (!stagedMode || session.blank !== true) {
        activeMode = recorded;
      }
      renderState();
      return;
    }

    if (stagedMode && session.blank === true && agentPresetsRemote?.select) {
      const next = stagedMode;
      stagedMode = undefined;
      void commitPreset(session.id, next, activeMode);
      return;
    }

    if (session.id !== lastComposedSessionId && agentPresetsRemote?.composed) {
      lastComposedSessionId = session.id;
      void agentPresetsRemote
        .composed(session.id)
        .then((res) => {
          if (disposed || findCurrentSession()?.id !== session.id) return;
          if (res?.ok && (res.value === 'chat' || res.value === 'standard')) {
            activeMode = res.value;
            renderState();
          }
        })
        .catch(() => {});
    }

    renderState();
  };

  const attachToHosts = (): void => {
    if (disposed) return;

    // 1. Hero view host slot (`conversation.hero.agentPreset`)
    const heroSlot = document.querySelector<HTMLElement>('[data-slot="conversation.hero.agentPreset"]');
    if (heroSlot && !heroSlot.querySelector('[data-mu-mode-bar="hero"]')) {
      const inst = createModeBar(false, handlePick);
      heroSlot.appendChild(inst.root);
      instances.add(inst);
      window.requestAnimationFrame(() => positionSlider(inst, activeMode));
    }

    // 2. Composer tool row host slot (`conversation.input.left` when DSH's preset chip renders)
    const inputLeft = document.querySelector<HTMLElement>('[data-slot="conversation.input.left"]');
    if (inputLeft) {
      const presetItem = inputLeft.querySelector<HTMLElement>('[data-plugin*="ui-agent-preset"][data-slot-item]');
      const hasNativeChip = Boolean(presetItem?.querySelector('button:not(.dsh-mu-mode-btn)'));
      const existingComposer = inputLeft.querySelector<HTMLElement>('[data-mu-mode-bar="composer"]');
      if (hasNativeChip && presetItem && !existingComposer) {
        const inst = createModeBar(true, handlePick);
        presetItem.appendChild(inst.root);
        instances.add(inst);
        window.requestAnimationFrame(() => positionSlider(inst, activeMode));
      } else if (!hasNativeChip && existingComposer) {
        existingComposer.remove();
      }
    }

    syncFromSession();
  };

  // Wire into DSH client Cordis context if available (optional & fail-safe)
  const wireServices = (targetCtx: ClientCordisContextLike): void => {
    const s = targetCtx.get?.<SessionsServiceLike>('sessions');
    const r = targetCtx.get?.<{ agentPresets?: AgentPresetsRemoteLike }>('remote');
    if (s) sessionsSvc = s;
    if (r?.agentPresets) agentPresetsRemote = r.agentPresets;

    if (sessionsSvc?.list && !unsubSessions) {
      unsubSessions = sessionsSvc.list.subscribe(() => {
        syncFromSession();
      });
    }
    if (agentPresetsRemote?.list) {
      void agentPresetsRemote
        .list()
        .then((res) => {
          if (disposed || !res?.ok) return;
          const def = res.value?.presets?.find((p) => p.isDefault)?.id;
          if (def === 'chat' || def === 'standard') {
            defaultMode = def;
            if (!findCurrentSession() && !stagedMode) {
              activeMode = def;
              renderState();
            }
          }
        })
        .catch(() => {});
    }
    syncFromSession();
  };

  if (clientCtx?.inject) {
    try {
      clientCtx.inject(['sessions', 'remote', 'remote:agentPresets'], (child) => {
        if (!disposed) wireServices(child);
      });
    } catch {
      // Fallback: try direct getters if inject rejects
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

  const onResize = (): void => {
    for (const inst of instances) {
      if (inst.root.isConnected) positionSlider(inst, activeMode);
    }
  };
  window.addEventListener('resize', onResize);

  return () => {
    disposed = true;
    unsubSessions?.();
    domObserver?.disconnect();
    window.removeEventListener('resize', onResize);
    for (const inst of instances) inst.root.remove();
    instances.clear();
  };
}
