import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type {
  CookieSecureMode,
  LdapBindStrategy,
  LdapConfig,
  LdapGroupMappingRule,
  MultiuserPluginConfig,
  ResolvedMultiuserConfig,
  SandboxNetworkMode,
  SandboxProviderPreference,
  SandboxRuntime,
} from '../shared/types.js';
import { DEFAULT_TASK_MODE_PROMPT } from './guard/task-mode-prompt.js';

function parseBool(value: string | undefined, fallback: boolean): boolean {
  if (value === undefined || value === '') return fallback;
  const norm = value.trim().toLowerCase();
  if (['1', 'true', 'yes', 'on'].includes(norm)) return true;
  if (['0', 'false', 'no', 'off'].includes(norm)) return false;
  return fallback;
}

function parseNonNegativeInt(value: string | number | undefined, fallback: number): number {
  const n = typeof value === 'number' ? value : value !== undefined && value !== '' ? Number.parseInt(value, 10) : NaN;
  if (!Number.isFinite(n) || n < 0) return fallback;
  return Math.floor(n);
}

function parsePositiveInt(value: string | number | undefined, fallback: number, min = 1): number {
  const n = typeof value === 'number' ? value : value ? Number.parseInt(value, 10) : NaN;
  if (!Number.isFinite(n) || n < min) return fallback;
  return Math.floor(n);
}

function parseRuntime(value: string | undefined, fallback: SandboxRuntime): SandboxRuntime {
  if (value === 'podman' || value === 'docker') return value;
  return fallback;
}

function parseProviderPreference(
  value: string | undefined,
  fallback: SandboxProviderPreference,
): SandboxProviderPreference {
  if (!value) return fallback;
  const norm = value.trim().toLowerCase();
  if (
    norm === 'auto' ||
    norm === 'bwrap' ||
    norm === 'landlock' ||
    norm === 'docker' ||
    norm === 'podman' ||
    norm === 'unsafe-local'
  ) {
    return norm;
  }
  return fallback;
}

function clampInt(value: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, Math.floor(value)));
}

function parseNetworkMode(value: string | undefined, fallback: SandboxNetworkMode): SandboxNetworkMode {
  if (value === 'none' || value === 'restricted-proxy') return value;
  return fallback;
}

function parseCookieSecure(value: string | undefined, fallback: CookieSecureMode): CookieSecureMode {
  if (value === 'auto' || value === 'true' || value === 'false') return value;
  return fallback;
}

function parseBindStrategy(value: string | undefined, fallback: LdapBindStrategy): LdapBindStrategy {
  if (value === 'search_bind' || value === 'direct_dn') return value;
  return fallback;
}

function parseCsvList(value: string | readonly string[] | undefined): string[] {
  if (Array.isArray(value)) {
    return value.map((item) => String(item).trim()).filter(Boolean);
  }
  if (typeof value === 'string' && value.trim()) {
    // Be careful not to split LDAP DNs on commas if separated by `;` or `\n`!
    // Use `;` or `\n` when entries contain `=`, otherwise support `,` or `;`.
    const raw = value.trim();
    const sep = raw.includes('=') && (raw.includes(';') || raw.includes('\n')) ? /[;\n]+/ : raw.includes('=') ? /[;\n]+/ : /[,;\n]+/;
    return raw.split(sep).map((s) => s.trim()).filter(Boolean);
  }
  return [];
}

function parseGroupMappings(raw: string | readonly LdapGroupMappingRule[] | undefined): LdapGroupMappingRule[] {
  if (Array.isArray(raw)) {
    return raw
      .filter((r): r is LdapGroupMappingRule => Boolean(r && typeof r.ldapGroup === 'string' && r.ldapGroup.trim()))
      .map((r) => ({
        ldapGroup: r.ldapGroup.trim(),
        targetRole: r.targetRole === 'admin' ? 'admin' : 'user',
        targetGroupId: r.targetGroupId?.trim() || undefined,
      }));
  }
  if (typeof raw === 'string' && raw.trim()) {
    try {
      const parsed: unknown = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        return parseGroupMappings(parsed as LdapGroupMappingRule[]);
      }
    } catch {
      // Support shorthand `ldapGroup:grp_developer;ldapAdmins:admin:grp_standard`
      const rules: LdapGroupMappingRule[] = [];
      for (const pair of raw.split(/[;\n]+/)) {
        const parts = pair.split(':').map((s) => s.trim());
        if (!parts[0]) continue;
        if (parts[1] === 'admin' || parts[1] === 'user') {
          rules.push({
            ldapGroup: parts[0],
            targetRole: parts[1],
            targetGroupId: parts[2] || undefined,
          });
        } else if (parts[1]) {
          rules.push({
            ldapGroup: parts[0],
            targetRole: 'user',
            targetGroupId: parts[1],
          });
        }
      }
      return rules;
    }
  }
  return [];
}

/** Default maximum single upload size (strictly `< 45 MiB`). */
export const DEFAULT_MAX_UPLOAD_BYTES = 45 * 1024 * 1024;

export const DEFAULT_PUBLIC_PATHS: readonly string[] = Object.freeze([
  '/setup',
  '/api/setup/status',
  '/api/setup/init',
  '/auth/login',
  '/auth/logout',
  '/auth/me',
  '/auth/password',
  '/auth/providers',
  '/auth/assets/',
  '/favicon.ico',
]);

export function resolveLdapDefaults(
  input: Partial<LdapConfig> = {},
  env: NodeJS.ProcessEnv = process.env,
): LdapConfig {
  const caCertFile = env.DSH_LDAP_CA_CERT_PATH?.trim();
  let caCertPem = input.caCertPem;
  if (!caCertPem && caCertFile && fs.existsSync(caCertFile)) {
    try {
      caCertPem = fs.readFileSync(caCertFile, 'utf8');
    } catch {
      caCertPem = undefined;
    }
  }

  return {
    enabled: input.enabled ?? parseBool(env.DSH_LDAP_ENABLED, false),
    url: (input.url ?? env.DSH_LDAP_URL ?? 'ldap://127.0.0.1:389').trim(),
    startTls: input.startTls ?? parseBool(env.DSH_LDAP_STARTTLS, false),
    tlsRejectUnauthorized:
      input.tlsRejectUnauthorized ?? parseBool(env.DSH_LDAP_TLS_REJECT_UNAUTHORIZED, true),
    caCertPem: caCertPem?.trim() || undefined,
    timeoutMs: clampInt(
      parsePositiveInt(input.timeoutMs ?? env.DSH_LDAP_TIMEOUT_MS, 8000, 1000),
      1000,
      60_000,
    ),
    bindStrategy: parseBindStrategy(
      input.bindStrategy ?? env.DSH_LDAP_BIND_STRATEGY,
      'search_bind',
    ),
    bindDn: (input.bindDn ?? env.DSH_LDAP_BIND_DN ?? '').trim(),
    bindPassword: input.bindPassword ?? env.DSH_LDAP_BIND_PASSWORD ?? undefined,
    baseDn: (input.baseDn ?? env.DSH_LDAP_BASE_DN ?? '').trim(),
    userFilter: (
      input.userFilter ??
      env.DSH_LDAP_USER_FILTER ??
      '(&(objectClass=person)(|(uid={{username}})(sAMAccountName={{username}})(mail={{username}})))'
    ).trim(),
    userDnTemplate: (input.userDnTemplate ?? env.DSH_LDAP_USER_DN_TEMPLATE ?? '').trim(),
    groupBaseDn: (input.groupBaseDn ?? env.DSH_LDAP_GROUP_BASE_DN ?? '').trim(),
    groupFilter: (input.groupFilter ?? env.DSH_LDAP_GROUP_FILTER ?? '').trim(),
    usernameAttr: (input.usernameAttr ?? env.DSH_LDAP_ATTR_USERNAME ?? 'uid').trim() || 'uid',
    displayNameAttr:
      (input.displayNameAttr ?? env.DSH_LDAP_ATTR_DISPLAY_NAME ?? 'displayName').trim() || 'displayName',
    emailAttr: (input.emailAttr ?? env.DSH_LDAP_ATTR_EMAIL ?? 'mail').trim() || 'mail',
    memberOfAttr:
      (input.memberOfAttr ?? env.DSH_LDAP_ATTR_GROUPS ?? 'memberOf').trim() || 'memberOf',
    allowedGroups: Object.freeze(
      parseCsvList(input.allowedGroups ?? env.DSH_LDAP_ALLOWED_GROUPS),
    ),
    adminGroups: Object.freeze(
      parseCsvList(input.adminGroups ?? env.DSH_LDAP_ADMIN_GROUPS),
    ),
    defaultGroupId: (input.defaultGroupId ?? env.DSH_LDAP_DEFAULT_GROUP_ID ?? 'grp_standard').trim() || 'grp_standard',
    groupMappings: Object.freeze(
      parseGroupMappings(input.groupMappings ?? env.DSH_LDAP_GROUP_MAPPINGS),
    ),
    autoCreateUser: input.autoCreateUser ?? parseBool(env.DSH_LDAP_AUTO_CREATE, true),
    syncAttributesOnLogin:
      input.syncAttributesOnLogin ?? parseBool(env.DSH_LDAP_SYNC_ON_LOGIN, true),
    allowLocalFallback:
      input.allowLocalFallback ?? parseBool(env.DSH_LDAP_ALLOW_LOCAL_FALLBACK, true),
  };
}

export function resolveConfig(
  input: MultiuserPluginConfig = {},
  env: NodeJS.ProcessEnv = process.env,
): ResolvedMultiuserConfig {
  const dshHome = env.DSH_HOME?.trim() || path.join(os.homedir(), '.dsh');
  const dataDir = path.resolve(
    input.dataDir ?? env.DSH_MULTIUSER_DATA_DIR ?? path.join(dshHome, 'multiuser'),
  );
  const secretsDir = path.join(dataDir, 'secrets');
  const sessionKeyPath = path.join(secretsDir, 'session.key');
  const usersDir = path.join(dataDir, 'users');

  const explicitDbPath = input.dbPath ?? env.DSH_AUTH_DB_PATH;
  let dbPath: string;
  if (explicitDbPath !== undefined && explicitDbPath.trim() !== '') {
    dbPath = explicitDbPath.trim() === ':memory:' ? ':memory:' : path.resolve(explicitDbPath.trim());
  } else {
    const legacyDbPath = path.join(dataDir, 'auth.db');
    const newDbPath = path.join(dataDir, 'db', 'auth.db');
    dbPath = fs.existsSync(legacyDbPath) && !fs.existsSync(newDbPath) ? legacyDbPath : newDbPath;
  }

  const explicitWsInput = input.workspacesDir ?? env.DSH_SANDBOX_WORKSPACES_DIR;
  const explicitWorkspacesDir = Boolean(explicitWsInput && explicitWsInput.trim() !== '');
  const workspacesDir = path.resolve(
    explicitWorkspacesDir ? explicitWsInput!.trim() : usersDir,
  );

  const sessionKey = (input.sessionKey ?? env.DSH_SESSION_KEY ?? env.DSH_AUTH_SESSION_KEY)?.trim() || undefined;

  const cookieName = (input.cookieName ?? env.DSH_AUTH_COOKIE_NAME ?? 'dsh_session').trim();
  if (!/^[a-zA-Z0-9_-]{1,64}$/.test(cookieName)) {
    throw new Error(`multiuser: invalid cookieName "${cookieName}"`);
  }

  const sandboxNetworkMode = parseNetworkMode(
    input.sandboxNetworkMode ?? env.DSH_SANDBOX_NETWORK_MODE,
    'none',
  );
  const sandboxProxyUrl = (input.sandboxProxyUrl ?? env.DSH_SANDBOX_PROXY_URL)?.trim() || undefined;
  if (sandboxNetworkMode === 'restricted-proxy' && !sandboxProxyUrl) {
    throw new Error('multiuser: sandboxProxyUrl is required when sandboxNetworkMode is "restricted-proxy"');
  }
  if (sandboxProxyUrl) {
    const parsed = new URL(sandboxProxyUrl);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new Error(`multiuser: invalid sandboxProxyUrl protocol "${parsed.protocol}"`);
    }
  }

  const daemonPath = (input.sandboxDaemonPath ?? env.DSH_SANDBOX_DAEMON_PATH ?? '/opt/dsh-daemon/daemon.js').trim();
  if (!path.isAbsolute(daemonPath)) {
    throw new Error(`multiuser: sandboxDaemonPath must be absolute, got "${daemonPath}"`);
  }

  const publicPaths = Array.from(new Set([...DEFAULT_PUBLIC_PATHS, ...(input.publicPaths ?? [])]));

  const sandboxMemoryLimitBytes =
    input.sandboxMemoryLimitBytes !== undefined
      ? parsePositiveInt(input.sandboxMemoryLimitBytes, 1024 * 1024 * 1024, 64 * 1024 * 1024)
      : env.DSH_SANDBOX_MEMORY_LIMIT_BYTES
        ? parsePositiveInt(env.DSH_SANDBOX_MEMORY_LIMIT_BYTES, 1024 * 1024 * 1024, 64 * 1024 * 1024)
        : env.DSH_SANDBOX_MEMORY_LIMIT_MB
          ? parsePositiveInt(env.DSH_SANDBOX_MEMORY_LIMIT_MB, 1024, 64) * 1024 * 1024
          : 1024 * 1024 * 1024;

  const sandboxMaxDiskBytes =
    input.sandboxMaxDiskBytes !== undefined
      ? parsePositiveInt(input.sandboxMaxDiskBytes, 2 * 1024 * 1024 * 1024, 1024 * 1024)
      : env.DSH_SANDBOX_MAX_DISK_MB
        ? parsePositiveInt(env.DSH_SANDBOX_MAX_DISK_MB, 2048, 1) * 1024 * 1024
        : 2 * 1024 * 1024 * 1024;

  const sandboxMaxSingleFileBytes =
    input.sandboxMaxSingleFileBytes !== undefined
      ? parsePositiveInt(input.sandboxMaxSingleFileBytes, 256 * 1024 * 1024, 1024 * 1024)
      : env.DSH_SANDBOX_MAX_FILE_MB
        ? parsePositiveInt(env.DSH_SANDBOX_MAX_FILE_MB, 256, 1) * 1024 * 1024
        : 256 * 1024 * 1024;

  const sandboxMaxOutputBytes = clampInt(
    parsePositiveInt(
      input.sandboxMaxOutputBytes ?? env.DSH_SANDBOX_MAX_OUTPUT_BYTES,
      512 * 1024,
      1024,
    ),
    1024,
    4 * 1024 * 1024,
  );

  const landlockLauncherPath =
    (input.landlockLauncherPath ?? env.DSH_LANDLOCK_LAUNCHER)?.trim() || undefined;

  return {
    dataDir,
    secretsDir,
    sessionKeyPath,
    sessionKey,
    usersDir,
    explicitWorkspacesDir,
    dbPath,
    workspacesDir,
    initAdminUser: input.initAdminUser ?? env.DSH_INIT_ADMIN_USER,
    initAdminPass: input.initAdminPass ?? env.DSH_INIT_ADMIN_PASS,
    cookieName,
    cookieSecure: parseCookieSecure(input.cookieSecure ?? env.DSH_AUTH_COOKIE_SECURE, 'auto'),
    sessionTtlHours: parsePositiveInt(input.sessionTtlHours ?? env.DSH_AUTH_SESSION_TTL_HOURS, 168),
    defaultMaxSessionsPerUser: parseNonNegativeInt(
      input.defaultMaxSessionsPerUser ?? env.DSH_AUTH_MAX_SESSIONS_PER_USER,
      5,
    ),
    failClosed: input.failClosed ?? true,
    rateLimitWindowMs: parsePositiveInt(input.rateLimitWindowMs, 5 * 60 * 1000, 1000),
    rateLimitMaxAttempts: parsePositiveInt(input.rateLimitMaxAttempts, 5, 1),
    rateLimitLockMs: parsePositiveInt(input.rateLimitLockMs, 15 * 60 * 1000, 1000),
    sandboxEnabled: input.sandboxEnabled ?? parseBool(env.DSH_SANDBOX_ENABLED, true),
    sandboxProvider: parseProviderPreference(
      input.sandboxProvider ?? env.DSH_SANDBOX_PROVIDER,
      'auto',
    ),
    allowUnsafeLocalExec:
      input.allowUnsafeLocalExec ??
      parseBool(env.ALLOW_UNSAFE_LOCAL_EXEC ?? env.DSH_ALLOW_UNSAFE_LOCAL_EXEC, false),
    sandboxAllowNetwork:
      input.sandboxAllowNetwork ?? parseBool(env.DSH_SANDBOX_ALLOW_NETWORK, false),
    sandboxMemoryLimitBytes,
    sandboxMaxProcs: parsePositiveInt(input.sandboxMaxProcs ?? env.DSH_SANDBOX_MAX_PROCS, 64, 8),
    sandboxCpuLimitSec: parsePositiveInt(input.sandboxCpuLimitSec ?? env.DSH_SANDBOX_CPU_LIMIT_SEC, 30, 1),
    sandboxTimeoutMs: parsePositiveInt(input.sandboxTimeoutMs ?? env.DSH_SANDBOX_TIMEOUT_MS, 30_000, 500),
    sandboxMaxOutputBytes,
    sandboxMaxDiskBytes,
    sandboxMaxSingleFileBytes,
    sandboxMaxConcurrentPerUser: clampInt(
      parsePositiveInt(
        input.sandboxMaxConcurrentPerUser ?? env.DSH_SANDBOX_MAX_CONCURRENT_PER_USER,
        4,
        1,
      ),
      1,
      64,
    ),
    sandboxMaxConcurrentGlobal: clampInt(
      parsePositiveInt(
        input.sandboxMaxConcurrentGlobal ?? env.DSH_SANDBOX_MAX_CONCURRENT_GLOBAL,
        32,
        1,
      ),
      1,
      256,
    ),
    landlockLauncherPath,
    sandboxRuntime: parseRuntime(input.sandboxRuntime ?? env.DSH_SANDBOX_RUNTIME, 'podman'),
    sandboxImage: (input.sandboxImage ?? env.DSH_SANDBOX_IMAGE ?? 'dsh-user-sandbox:latest').trim(),
    sandboxIdleTimeoutMin: parsePositiveInt(
      input.sandboxIdleTimeoutMin ?? env.DSH_SANDBOX_IDLE_TIMEOUT_MIN,
      30,
      1,
    ),
    sandboxNetworkMode,
    sandboxProxyUrl,
    sandboxDaemonPath: daemonPath,
    maxUploadBytes: parsePositiveInt(
      input.maxUploadBytes ?? env.DSH_MAX_UPLOAD_BYTES,
      DEFAULT_MAX_UPLOAD_BYTES,
      1024,
    ),
    taskModePrompt:
      (input.taskModePrompt ?? env.DSH_TASK_MODE_PROMPT)?.trim() || DEFAULT_TASK_MODE_PROMPT,
    dangerousPlugins: Object.freeze(input.dangerousPlugins ?? []),
    publicPaths: Object.freeze(publicPaths),
    ldapDefaults: resolveLdapDefaults(input.ldap, env),
  };
}
