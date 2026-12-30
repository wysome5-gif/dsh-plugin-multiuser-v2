import type { LdapConfig, MultiuserPluginConfig, ResolvedMultiuserConfig } from '../shared/types.js';
/** Default maximum single upload size (strictly `< 45 MiB`). */
export declare const DEFAULT_MAX_UPLOAD_BYTES: number;
export declare const DEFAULT_PUBLIC_PATHS: readonly string[];
export declare function resolveLdapDefaults(input?: Partial<LdapConfig>, env?: NodeJS.ProcessEnv): LdapConfig;
export declare function resolveConfig(input?: MultiuserPluginConfig, env?: NodeJS.ProcessEnv): ResolvedMultiuserConfig;
