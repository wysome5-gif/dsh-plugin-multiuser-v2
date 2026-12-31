import type { MultiuserSnapshot } from '../../shared/types.js';
export type UserModeId = 'standard';
export interface ClientCordisContextLike {
    effect?: (fn: () => () => void, label?: string) => void;
    inject?: (services: string[], callback: (child: ClientCordisContextLike) => void) => void;
    get?: <T = unknown>(name: string) => T | undefined;
}
/**
 * Single Gemini-style `✦ 任务模式` pill badge for regular users (`role === 'user'`).
 * Replaces DSH's native preset dropdown visually in Hero and Composer, and silently
 * pins any blank regular-user session to `'standard'` if the host default differs.
 */
export declare function mountGeminiModeSwitcher(snapshot: MultiuserSnapshot, clientCtx?: ClientCordisContextLike): () => void;
