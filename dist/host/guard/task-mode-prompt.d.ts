import type { ResolvedMultiuserConfig } from '../../shared/types.js';
import type { MultiuserRepository } from '../db/repository.js';
import type { DshContext } from '../types/dsh-ambient.js';
import type { UserWorkspaceService } from './workspace-service.js';
export declare const TASK_MODE_PROMPT_SECTION_NAME = "multiuser:task-mode-policy";
export declare const TASK_MODE_PROMPT_ORDER = 10300;
export declare const DEFAULT_CODING_AGENT_PREFIX = "You are a coding agent powered by the {{model}} model.";
export declare const TASK_MODE_PERSONA_PREFIX = "You are a helpful technical advisor and task-solving assistant powered by the {{model}} model.";
/**
 * Default Task Mode system prompt guidelines.
 * Focuses the assistant on delivering direct, actionable solutions grounded in
 * authorized skills and official docs instead of probing the isolated sandbox
 * host, hunting workspace history/credentials, or modifying configs unsolicited.
 */
export declare const DEFAULT_TASK_MODE_PROMPT: string;
export interface TaskModeSessionLike {
    readonly id?: string;
    readonly header?: {
        readonly cwd?: string;
    };
    readonly meta?: {
        readonly cwd?: string;
    };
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
export declare function isTaskModeSession(options: {
    session?: TaskModeSessionLike;
    repo: MultiuserRepository;
    workspaceService?: UserWorkspaceService;
    agentPresets?: AgentPresetsReaderLike;
}): boolean;
/**
 * Rewrite DSH's default coding-agent persona opener to a technical-advisor
 * persona when assembling a Task Mode session. Preserves custom personas and
 * non-Task-Mode presets verbatim.
 */
export declare function rewriteTaskModeAssembly<T extends TaskModeAssemblyLike>(assembly: T, isTaskMode: boolean): T;
/**
 * Install the Task Mode system prompt section and persona-prefix rewrite hook
 * via DSH's official `systemPrompt` service.
 */
export declare function installTaskModePrompt(ctx: DshContext, deps: {
    readonly config: ResolvedMultiuserConfig;
    readonly repo: MultiuserRepository;
    readonly workspaceService?: UserWorkspaceService;
}): void;
