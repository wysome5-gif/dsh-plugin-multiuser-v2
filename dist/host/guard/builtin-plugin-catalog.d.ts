import type { BusinessPluginGroup, PluginRiskLevel } from '../../shared/types.js';
export interface BuiltinPluginMeta {
    readonly name: string;
    readonly description: string;
    readonly group: BusinessPluginGroup;
    readonly riskLevel: Exclude<PluginRiskLevel, 'forbidden'>;
    readonly capabilities: readonly string[];
    readonly tools: readonly string[];
    readonly recommended?: boolean;
}
/**
 * Curated Chinese metadata dictionary for known business plugins.
 * Keys are normalized plugin IDs (with any leading `include:` prefix stripped).
 */
export declare const BUILTIN_PLUGIN_CATALOG: Readonly<Record<string, BuiltinPluginMeta>>;
/** Canonical built-in basic chat plugin IDs derived from `BUILTIN_PLUGIN_CATALOG`. */
export declare const DEFAULT_BUILTIN_BASIC_CHAT_PLUGIN_IDS: readonly string[];
/** Canonical built-in sandbox execution plugin IDs derived from `BUILTIN_PLUGIN_CATALOG`. */
export declare const DEFAULT_BUILTIN_SANDBOX_PLUGIN_IDS: readonly string[];
/** Default built-in plugin IDs granted to regular users (all basic + sandbox, excluding web search & third-party). */
export declare const DEFAULT_BUILTIN_BASIC_AND_SANDBOX_PLUGIN_IDS: readonly string[];
/** Canonical built-in web search / fetch plugin IDs (standalone authorization module). */
export declare const DEFAULT_BUILTIN_NETWORK_WEB_PLUGIN_IDS: readonly string[];
/** Look up curated Chinese metadata by normalized plugin ID or exact official module name. */
export declare function lookupBuiltinPluginMeta(normalizedId: string, moduleName?: string): BuiltinPluginMeta | undefined;
