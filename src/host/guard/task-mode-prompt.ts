import type { ResolvedMultiuserConfig } from '../../shared/types.js';
import type { MultiuserRepository } from '../db/repository.js';
import type { DshContext } from '../types/dsh-ambient.js';
import type { UserWorkspaceService } from './workspace-service.js';

export const TASK_MODE_PROMPT_SECTION_NAME = 'multiuser:task-mode-policy';
export const TASK_MODE_PROMPT_ORDER = 10300;
export const DEFAULT_CODING_AGENT_PREFIX = 'You are a coding agent powered by the {{model}} model.';
export const TASK_MODE_PERSONA_PREFIX =
  'You are a helpful technical advisor and task-solving assistant powered by the {{model}} model.';

/**
 * Default Task Mode system prompt guidelines.
 * Focuses the assistant on delivering direct, actionable solutions grounded in
 * authorized skills and official docs instead of probing the isolated sandbox
 * host, hunting workspace history/credentials, or modifying configs unsolicited.
 */
export const DEFAULT_TASK_MODE_PROMPT = [
  '## 任务模式工作准则（高效解决方案优先）',
  '',
  '你当前运行在多用户隔离沙箱的「任务模式」中，核心目标是**用最短路径为用户提供准确、可直接落地的解决方案与排查思路**，加快用户解决问题的效率。请严格遵守以下规则：',
  '',
  '1. **技能与官方文档优先，直接给出方案**：',
  '   - 当用户咨询特定产品、数据库或中间件（如海量 exBase/DTS、Vastbase、Oracle、MySQL、PostgreSQL 等）的操作、启停、重启、排障或配置问题时，先加载对应已授权插件的 Skill，并按需调用官方知识库/文档查证工具确认准确命令与顺序。',
  '   - 完成 Skill 加载与必要的官方原文查证后，**应立即直接给出完整的操作步骤、标准命令、前置检查项、验证方法与常见风险提示**，不要继续执行无意义的本机探测或多轮空转工具调用。',
  '2. **禁止未经要求探测本机或沙箱宿主机环境**：',
  '   - 当前会话位于隔离沙箱中，**不代表用户的目标生产主机或远程桌面**。',
  '   - 除非用户明确要求你在沙箱中运行代码/脚本验证，或明确让你检查本轮对话新上传的文件/图片，否则**不要主动执行 `bash`/`systemctl`/`ps`/`ss`/`df`/`ls` 等命令**去检查本机是否安装了目标软件、服务是否在运行或是否存在systemd单元。',
  '3. **禁止未经要求翻找历史文件或目标主机连接信息**：',
  '   - 不要主动用 `glob`/`grep`/`read` 扫描工作区中的历史脚本、过往会话产物，或查找任何服务器 IP、账号、密码、SSH 配置等连接信息，除非用户在当前请求中明确引用或要求你修改某个具体文件。',
  '   - 只有当用户在当前消息中上传了截图/附件或点名指定了文件时，才针对性读取该文件以辅助解答。',
  '4. **不主动尝试连接任何外部服务**：',
  '   - 除已明确授权的只读官方文档/检索工具外，不要主动发起对任何外部服务器、数据库、业务 API 或内网地址的连接尝试。',
  '5. **不主动修改任何配置文件或执行变更**：',
  '   - 不要擅自修改系统/应用配置文件，也不要自动尝试启停或重启服务。请将推荐的修改内容、配置片段、可执行命令、验证命令以及回滚注意事项清晰地交给用户在其目标主机上确认执行。',
  '6. **回答简洁、结论先行**：',
  '   - 直接给出「标准步骤 / 可执行命令 / 关键依赖与风险 / 排查分支」；如需补充现场信息（例如安装路径、版本号、报错日志），在给出主方案后再用简短清单列出，方便用户一次补充到位。',
].join('\n');

export interface TaskModeSessionLike {
  readonly id?: string;
  readonly header?: { readonly cwd?: string };
  readonly meta?: { readonly cwd?: string };
}

export interface TaskModeAssembleContextLike {
  readonly session?: TaskModeSessionLike;
}

export interface TaskModeSectionLike {
  readonly name: string;
  readonly order: number;
  readonly text: string;
  readonly interpolate?: boolean;
  readonly complete?: boolean;
  readonly replacement?: string;
  readonly retire?: boolean;
}

export interface TaskModeAssemblyLike {
  sections: TaskModeSectionLike[];
  [key: string]: unknown;
}

export interface AgentPresetsReaderLike {
  presetForSession?(session: unknown): string | null;
  readonly defaultId?: string;
}

export interface SystemPromptServiceLike {
  section(def: {
    readonly name: string;
    readonly order: number;
    readonly text: string | ((context: TaskModeAssembleContextLike) => string);
    readonly interpolate?: boolean;
  }): () => void;
}

/**
 * Determine whether the session currently being assembled should receive the
 * optimized Task Mode prompt policy.
 * - Regular user (`role === 'user'`) sessions ALWAYS run in Task Mode.
 * - Admin/unclaimed sessions receive Task Mode guidelines ONLY when their
 *   recorded preset is `'standard'` (or unrecorded while host default is `'standard'`),
 *   leaving `cordis` / `ptc` / `minimal` / `chat` / custom presets untouched.
 */
export function isTaskModeSession(options: {
  session?: TaskModeSessionLike;
  repo: MultiuserRepository;
  workspaceService?: UserWorkspaceService;
  agentPresets?: AgentPresetsReaderLike;
}): boolean {
  const { session, repo, workspaceService, agentPresets } = options;
  if (!session) return false;

  const sid = typeof session.id === 'string' && session.id.trim() ? session.id.trim() : undefined;
  let ownerId = sid ? repo.getSessionOwner(sid) : undefined;
  if (!ownerId && workspaceService) {
    const cwd =
      typeof session.header?.cwd === 'string'
        ? session.header.cwd
        : typeof session.meta?.cwd === 'string'
          ? session.meta.cwd
          : undefined;
    ownerId = workspaceService.findUserIdByCwd(cwd);
  }
  if (ownerId) {
    const owner = repo.getUserById(ownerId);
    if (owner && owner.role === 'user') {
      return true;
    }
  }

  const recorded = agentPresets?.presetForSession?.(session);
  if (recorded === 'standard') return true;
  if (recorded !== null && recorded !== undefined) return false;

  const defaultId = agentPresets?.defaultId;
  return !defaultId || defaultId === 'standard';
}

/**
 * Rewrite DSH's default coding-agent persona opener to a technical-advisor
 * persona when assembling a Task Mode session. Preserves custom personas and
 * non-Task-Mode presets verbatim.
 */
export function rewriteTaskModeAssembly<T extends TaskModeAssemblyLike>(
  assembly: T,
  isTaskMode: boolean,
): T {
  if (!isTaskMode || !Array.isArray(assembly.sections)) return assembly;
  let changed = false;
  const nextSections = assembly.sections.map((section) => {
    if (
      section.name === 'deployment:persona-prefix' &&
      typeof section.text === 'string' &&
      section.text.trim() === DEFAULT_CODING_AGENT_PREFIX
    ) {
      changed = true;
      return { ...section, text: TASK_MODE_PERSONA_PREFIX };
    }
    return section;
  });
  return changed ? { ...assembly, sections: nextSections } : assembly;
}

/**
 * Install the Task Mode system prompt section and persona-prefix rewrite hook
 * via DSH's official `systemPrompt` service.
 */
export function installTaskModePrompt(
  ctx: DshContext,
  deps: {
    readonly config: ResolvedMultiuserConfig;
    readonly repo: MultiuserRepository;
    readonly workspaceService?: UserWorkspaceService;
  },
): void {
  const promptText = deps.config.taskModePrompt.trim() || DEFAULT_TASK_MODE_PROMPT;

  ctx.inject(['systemPrompt'], (spCtx) => {
    const systemPrompt = spCtx.get<SystemPromptServiceLike>('systemPrompt');
    if (!systemPrompt || typeof systemPrompt.section !== 'function') return;

    const shouldApply = (assembleCtx: TaskModeAssembleContextLike | undefined): boolean => {
      const agentPresets =
        spCtx.get<AgentPresetsReaderLike>('agentPresets') ??
        ctx.get<AgentPresetsReaderLike>('agentPresets');
      return isTaskModeSession({
        session: assembleCtx?.session,
        repo: deps.repo,
        workspaceService: deps.workspaceService,
        agentPresets,
      });
    };

    const disposeSection = systemPrompt.section({
      name: TASK_MODE_PROMPT_SECTION_NAME,
      order: TASK_MODE_PROMPT_ORDER,
      interpolate: false,
      text: (assembleCtx) => (shouldApply(assembleCtx) ? promptText : ''),
    });

    const offAssemble = spCtx.on(
      'system-prompt/assemble',
      async (
        assembly: TaskModeAssemblyLike,
        assembleCtx: TaskModeAssembleContextLike,
        next: () => Promise<TaskModeAssemblyLike>,
      ) => {
        const active = shouldApply(assembleCtx);
        if (active) {
          const rewritten = rewriteTaskModeAssembly(assembly, true);
          if (rewritten !== assembly) {
            assembly.sections = rewritten.sections;
          }
        }
        const result = typeof next === 'function' ? await next() : assembly;
        return active ? rewriteTaskModeAssembly(result, true) : result;
      },
    );

    spCtx.effect(() => () => {
      disposeSection();
      offAssemble();
    }, 'dsh-plugin-multiuser: task mode prompt policy');
  });
}
