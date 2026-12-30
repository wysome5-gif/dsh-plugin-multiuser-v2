import type { MultiuserSnapshot } from '../../shared/types.js';
export type UserModeId = 'chat' | 'standard';
export interface ClientCordisContextLike {
    effect?: (fn: () => () => void, label?: string) => void;
    inject?: (services: string[], callback: (child: ClientCordisContextLike) => void) => void;
    get?: <T = unknown>(name: string) => T | undefined;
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
export declare function mountGeminiModeSwitcher(snapshot: MultiuserSnapshot, clientCtx?: ClientCordisContextLike): () => void;
