import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import { stripIncludePrefix } from '../../shared/localize.js';
import type {
  AuditLogRecord,
  AuditResult,
  AuthSource,
  DailyUsageRecord,
  EffectiveSandboxPolicy,
  EffectiveUserPermissions,
  LdapConfig,
  LdapGroupMappingRule,
  ModelGrant,
  ModelGrantSpec,
  PluginGrant,
  PublicAuthSession,
  PublicLdapConfig,
  PublicUser,
  ResolvedMultiuserConfig,
  RoleGroup,
  UserRole,
  UserSandboxPolicy,
  UserStatus,
} from '../../shared/types.js';
import { decryptSecret, encryptSecret, isEncryptedSecret } from '../auth/secret-box.js';
import { resolveConfig, resolveLdapDefaults } from '../config.js';
import {
  DEFAULT_BUILTIN_BASIC_AND_SANDBOX_PLUGIN_IDS,
  DEFAULT_BUILTIN_BASIC_CHAT_PLUGIN_IDS,
} from '../guard/builtin-plugin-catalog.js';
import { isHardBlockedPlugin } from '../guard/plugin-risk.js';
import { validateUserId } from '../storage/paths.js';

const MODULE_DIR = path.dirname(fileURLToPath(import.meta.url));
const SCHEMA_CANDIDATES = [
  path.join(MODULE_DIR, 'schema.sql'),
  path.resolve(MODULE_DIR, '../../../src/host/db/schema.sql'),
];

function loadSchemaSql(): string {
  for (const candidate of SCHEMA_CANDIDATES) {
    if (fs.existsSync(candidate)) {
      return fs.readFileSync(candidate, 'utf8');
    }
  }
  throw new Error(`multiuser: schema.sql not found in candidates: ${SCHEMA_CANDIDATES.join(', ')}`);
}

export interface UserRow {
  id: string;
  username: string;
  display_name?: string;
  email?: string;
  auth_source?: AuthSource;
  external_dn?: string | null;
  ldap_groups_json?: string;
  password_hash: string;
  role: UserRole;
  status: UserStatus;
  group_id?: string | null;
  extra_group_ids_json?: string;
  workspace_path: string;
  daily_token_limit: number;
  max_sessions?: number;
  must_change_password: number;
  expires_at?: number | null;
  last_login_at?: number | null;
  sandbox_policy_json?: string;
  denied_plugins_json?: string;
  note?: string;
  created_at: number;
  updated_at: number;
}

export interface SessionRow {
  token_hash: string;
  user_id: string;
  ip_address: string | null;
  user_agent: string | null;
  auth_source: AuthSource;
  last_seen_at: number;
  expires_at: number;
  created_at: number;
}

interface RoleGroupRow {
  id: string;
  name: string;
  description: string;
  is_system: number;
  is_default: number;
  daily_token_limit: number;
  max_sessions: number;
  sandbox_policy_json: string;
  model_grants_json: string;
  plugin_grants_json: string;
  created_at: number;
  updated_at: number;
}

function parseJsonArrayStrings(raw: string | undefined | null): string[] {
  if (!raw) return [];
  try {
    const parsed: unknown = JSON.parse(raw);
    if (Array.isArray(parsed)) {
      return parsed.filter((v): v is string => typeof v === 'string' && v.trim().length > 0).map((s) => s.trim());
    }
  } catch {
    // ignore corrupt json
  }
  return [];
}

function parseSandboxPolicy(raw: string | undefined | null): UserSandboxPolicy {
  if (!raw) return {};
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
    const rec = parsed as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    if (
      rec.executionMode === 'inherited' ||
      rec.executionMode === 'enabled' ||
      rec.executionMode === 'readonly' ||
      rec.executionMode === 'disabled'
    ) {
      out.executionMode = rec.executionMode;
    }
    if (
      rec.networkPolicy === 'inherited' ||
      rec.networkPolicy === 'isolated' ||
      rec.networkPolicy === 'restricted-proxy' ||
      rec.networkPolicy === 'allow'
    ) {
      out.networkPolicy = rec.networkPolicy;
    }
    for (const numKey of [
      'memoryLimitMb',
      'cpuLimitSec',
      'maxProcs',
      'timeoutMs',
      'maxDiskMb',
      'maxConcurrentExecs',
    ] as const) {
      const val = rec[numKey];
      if (typeof val === 'number' && Number.isFinite(val) && val > 0) {
        out[numKey] = Math.floor(val);
      }
    }
    return out as UserSandboxPolicy;
  } catch {
    return {};
  }
}

function parseModelGrantSpecs(raw: string | undefined | null): ModelGrantSpec[] {
  if (!raw) return [];
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    const out: ModelGrantSpec[] = [];
    for (const item of parsed) {
      if (!item || typeof item !== 'object') continue;
      const rec = item as Record<string, unknown>;
      const providerId = typeof rec.providerId === 'string' ? rec.providerId.trim() : '';
      const modelId = typeof rec.modelId === 'string' ? rec.modelId.trim() : '';
      if (!providerId || !modelId) continue;
      out.push({ providerId, modelId, isDefault: Boolean(rec.isDefault) });
    }
    return out;
  } catch {
    return [];
  }
}

function parsePluginGrantSpecs(
  raw: string | undefined | null,
): Array<{ pluginId: string; allowedTools: '*' | string[] }> {
  if (!raw) return [];
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    const out: Array<{ pluginId: string; allowedTools: '*' | string[] }> = [];
    for (const item of parsed) {
      if (!item || typeof item !== 'object') continue;
      const rec = item as Record<string, unknown>;
      const pluginId = typeof rec.pluginId === 'string' ? rec.pluginId.trim() : '';
      if (!pluginId || isHardBlockedPlugin(pluginId)) continue;
      let allowedTools: '*' | string[] = '*';
      if (Array.isArray(rec.allowedTools)) {
        allowedTools = rec.allowedTools
          .filter((t): t is string => typeof t === 'string' && t.trim().length > 0)
          .map((t) => t.trim());
      } else if (rec.allowedTools === '*') {
        allowedTools = '*';
      } else {
        allowedTools = [];
      }
      out.push({ pluginId, allowedTools });
    }
    return out;
  } catch {
    return [];
  }
}

function toPublicUser(row: UserRow): PublicUser {
  return {
    id: row.id,
    username: row.username,
    displayName: row.display_name?.trim() || row.username,
    email: row.email?.trim() ?? '',
    authSource: row.auth_source === 'ldap' ? 'ldap' : 'local',
    externalDn: row.external_dn ?? null,
    ldapGroups: parseJsonArrayStrings(row.ldap_groups_json),
    role: row.role,
    status: row.status,
    groupId: row.group_id ?? null,
    extraGroupIds: parseJsonArrayStrings(row.extra_group_ids_json),
    workspacePath: row.workspace_path,
    dailyTokenLimit: Number(row.daily_token_limit ?? 0),
    maxSessions: Number(row.max_sessions ?? 0),
    mustChangePassword: row.must_change_password === 1,
    expiresAt: row.expires_at !== undefined && row.expires_at !== null ? Number(row.expires_at) : null,
    lastLoginAt: row.last_login_at !== undefined && row.last_login_at !== null ? Number(row.last_login_at) : null,
    sandboxPolicy: parseSandboxPolicy(row.sandbox_policy_json),
    deniedPlugins: parseJsonArrayStrings(row.denied_plugins_json),
    note: row.note ?? '',
    createdAt: Number(row.created_at),
    updatedAt: Number(row.updated_at),
  };
}

function toRoleGroup(row: RoleGroupRow): RoleGroup {
  return {
    id: row.id,
    name: row.name,
    description: row.description,
    isSystem: row.is_system === 1,
    isDefault: row.is_default === 1,
    dailyTokenLimit: Number(row.daily_token_limit ?? 0),
    maxSessions: Number(row.max_sessions ?? 5),
    sandboxPolicy: parseSandboxPolicy(row.sandbox_policy_json),
    modelGrants: parseModelGrantSpecs(row.model_grants_json),
    pluginGrants: parsePluginGrantSpecs(row.plugin_grants_json),
    createdAt: Number(row.created_at),
    updatedAt: Number(row.updated_at),
  };
}

function parseAllowedTools(raw: string): '*' | string[] {
  const trimmed = raw.trim();
  if (trimmed === '*' || trimmed === '') return '*';
  try {
    const parsed: unknown = JSON.parse(trimmed);
    if (Array.isArray(parsed) && parsed.every((item): item is string => typeof item === 'string')) {
      return parsed;
    }
  } catch {
    // Fall closed on corrupt JSON: allow no tools rather than '*'
  }
  return [];
}

/** Validate userId format so it is always safe for container names and workspace directory names. */
export function sanitizeUserId(userId: string): string {
  return validateUserId(userId);
}

export function formatUtcDate(nowMs: number = Date.now()): string {
  return new Date(nowMs).toISOString().slice(0, 10);
}

/** Check whether a user account is currently active and not past `expiresAt`. */
export function isUserCurrentlyActive(
  user: Pick<PublicUser, 'status' | 'expiresAt'>,
  nowMs: number = Date.now(),
): { active: boolean; reason?: 'disabled' | 'expired' } {
  if (user.status !== 'active') return { active: false, reason: 'disabled' };
  if (user.expiresAt !== null && user.expiresAt > 0 && user.expiresAt <= nowMs) {
    return { active: false, reason: 'expired' };
  }
  return { active: true };
}

/** Built-in seeded enterprise Role Group templates. */
export const BUILTIN_ROLE_GROUPS: ReadonlyArray<
  Omit<RoleGroup, 'createdAt' | 'updatedAt'>
> = Object.freeze([
  {
    id: 'grp_standard',
    name: '标准成员组',
    description: '默认成员策略：默认授权除第三方外的全部基础对话与隔离沙箱能力；联网搜索保留为独立授权模块',
    isSystem: true,
    isDefault: true,
    dailyTokenLimit: 0,
    maxSessions: 5,
    sandboxPolicy: {
      executionMode: 'inherited',
      networkPolicy: 'isolated',
      memoryLimitMb: 1024,
      cpuLimitSec: 30,
      maxProcs: 64,
      timeoutMs: 30_000,
      maxDiskMb: 2048,
      maxConcurrentExecs: 4,
    },
    modelGrants: [],
    pluginGrants: DEFAULT_BUILTIN_BASIC_AND_SANDBOX_PLUGIN_IDS.map((pluginId) => ({
      pluginId,
      allowedTools: '*' as const,
    })),
  },
  {
    id: 'grp_developer',
    name: '研发工程师组',
    description: '高阶研发策略：全内置基础与沙箱能力 + 独立联网搜索授权 + 更大内存与磁盘配额',
    isSystem: true,
    isDefault: false,
    dailyTokenLimit: 0,
    maxSessions: 8,
    sandboxPolicy: {
      executionMode: 'enabled',
      networkPolicy: 'inherited',
      memoryLimitMb: 2048,
      cpuLimitSec: 90,
      maxProcs: 128,
      timeoutMs: 90_000,
      maxDiskMb: 4096,
      maxConcurrentExecs: 6,
    },
    modelGrants: [],
    pluginGrants: [
      ...DEFAULT_BUILTIN_BASIC_AND_SANDBOX_PLUGIN_IDS.map((pluginId) => ({
        pluginId,
        allowedTools: '*' as const,
      })),
      { pluginId: 'tool-web', allowedTools: '*' as const },
    ],
  },
  {
    id: 'grp_readonly',
    name: '纯对话访客组',
    description: '最小权限策略：仅授权纯对话基础能力，禁用沙箱命令与文件写入，不含联网搜索与第三方插件',
    isSystem: true,
    isDefault: false,
    dailyTokenLimit: 200_000,
    maxSessions: 2,
    sandboxPolicy: {
      executionMode: 'disabled',
      networkPolicy: 'isolated',
      memoryLimitMb: 256,
      cpuLimitSec: 10,
      maxProcs: 16,
      timeoutMs: 15_000,
      maxDiskMb: 256,
      maxConcurrentExecs: 1,
    },
    modelGrants: [],
    pluginGrants: DEFAULT_BUILTIN_BASIC_CHAT_PLUGIN_IDS.map((pluginId) => ({
      pluginId,
      allowedTools: '*' as const,
    })),
  },
]);

const DEFAULT_FALLBACK_CONFIG = resolveConfig();

/**
 * Compute effective per-user sandbox policy by layering:
 * Host ResolvedMultiuserConfig -> User's RoleGroup(s) -> User's personal SandboxPolicy override.
 */
export function computeEffectiveSandboxPolicy(
  baseConfig: ResolvedMultiuserConfig,
  groups: readonly RoleGroup[],
  userOverride: UserSandboxPolicy,
): EffectiveSandboxPolicy {
  // If host-wide sandbox is disabled, executionMode is unconditionally disabled
  if (!baseConfig.sandboxEnabled) {
    return {
      executionMode: 'disabled',
      networkPolicy: 'isolated',
      proxyUrl: baseConfig.sandboxProxyUrl,
      memoryLimitBytes: baseConfig.sandboxMemoryLimitBytes,
      cpuLimitSec: baseConfig.sandboxCpuLimitSec,
      maxProcs: baseConfig.sandboxMaxProcs,
      timeoutMs: baseConfig.sandboxTimeoutMs,
      maxDiskBytes: baseConfig.sandboxMaxDiskBytes,
      maxSingleFileBytes: baseConfig.sandboxMaxSingleFileBytes,
      maxConcurrentExecs: baseConfig.sandboxMaxConcurrentPerUser,
      maxOutputBytes: baseConfig.sandboxMaxOutputBytes,
    };
  }

  let executionMode: 'enabled' | 'readonly' | 'disabled' = 'enabled';
  let networkPolicy: 'isolated' | 'restricted-proxy' | 'allow' =
    baseConfig.sandboxNetworkMode === 'restricted-proxy'
      ? 'restricted-proxy'
      : baseConfig.sandboxAllowNetwork
        ? 'allow'
        : 'isolated';
  let memoryLimitBytes = baseConfig.sandboxMemoryLimitBytes;
  let cpuLimitSec = baseConfig.sandboxCpuLimitSec;
  let maxProcs = baseConfig.sandboxMaxProcs;
  let timeoutMs = baseConfig.sandboxTimeoutMs;
  let maxDiskBytes = baseConfig.sandboxMaxDiskBytes;
  let maxConcurrentExecs = baseConfig.sandboxMaxConcurrentPerUser;

  if (groups.length > 0) {
    // Across multiple groups, pick most permissive execution/network & max numeric resource caps
    const modeRank = { disabled: 0, readonly: 1, enabled: 2 };
    const netRank = { isolated: 0, 'restricted-proxy': 1, allow: 2 };
    let bestModeRank = -1;
    let bestNetRank = -1;
    let maxMemMb = 0;
    let maxCpu = 0;
    let maxP = 0;
    let maxTo = 0;
    let maxDiskMb = 0;
    let maxConc = 0;

    for (const g of groups) {
      const sp = g.sandboxPolicy;
      if (sp.executionMode && sp.executionMode !== 'inherited') {
        bestModeRank = Math.max(bestModeRank, modeRank[sp.executionMode]);
      }
      if (sp.networkPolicy && sp.networkPolicy !== 'inherited') {
        bestNetRank = Math.max(bestNetRank, netRank[sp.networkPolicy]);
      }
      if (sp.memoryLimitMb) maxMemMb = Math.max(maxMemMb, sp.memoryLimitMb);
      if (sp.cpuLimitSec) maxCpu = Math.max(maxCpu, sp.cpuLimitSec);
      if (sp.maxProcs) maxP = Math.max(maxP, sp.maxProcs);
      if (sp.timeoutMs) maxTo = Math.max(maxTo, sp.timeoutMs);
      if (sp.maxDiskMb) maxDiskMb = Math.max(maxDiskMb, sp.maxDiskMb);
      if (sp.maxConcurrentExecs) maxConc = Math.max(maxConc, sp.maxConcurrentExecs);
    }

    if (bestModeRank === 0) executionMode = 'disabled';
    else if (bestModeRank === 1) executionMode = 'readonly';
    else if (bestModeRank === 2) executionMode = 'enabled';

    if (bestNetRank === 0) networkPolicy = 'isolated';
    else if (bestNetRank === 1) networkPolicy = 'restricted-proxy';
    else if (bestNetRank === 2) networkPolicy = 'allow';

    if (maxMemMb > 0) memoryLimitBytes = maxMemMb * 1024 * 1024;
    if (maxCpu > 0) cpuLimitSec = maxCpu;
    if (maxP > 0) maxProcs = maxP;
    if (maxTo > 0) timeoutMs = maxTo;
    if (maxDiskMb > 0) maxDiskBytes = maxDiskMb * 1024 * 1024;
    if (maxConc > 0) maxConcurrentExecs = maxConc;
  }

  // Apply explicit per-user overrides (takes final precedence)
  if (userOverride.executionMode && userOverride.executionMode !== 'inherited') {
    executionMode = userOverride.executionMode;
  }
  if (userOverride.networkPolicy && userOverride.networkPolicy !== 'inherited') {
    networkPolicy = userOverride.networkPolicy;
  }
  if (userOverride.memoryLimitMb && userOverride.memoryLimitMb > 0) {
    memoryLimitBytes = userOverride.memoryLimitMb * 1024 * 1024;
  }
  if (userOverride.cpuLimitSec && userOverride.cpuLimitSec > 0) {
    cpuLimitSec = userOverride.cpuLimitSec;
  }
  if (userOverride.maxProcs && userOverride.maxProcs > 0) {
    maxProcs = userOverride.maxProcs;
  }
  if (userOverride.timeoutMs && userOverride.timeoutMs > 0) {
    timeoutMs = userOverride.timeoutMs;
  }
  if (userOverride.maxDiskMb && userOverride.maxDiskMb > 0) {
    maxDiskBytes = userOverride.maxDiskMb * 1024 * 1024;
  }
  if (userOverride.maxConcurrentExecs && userOverride.maxConcurrentExecs > 0) {
    maxConcurrentExecs = userOverride.maxConcurrentExecs;
  }

  return {
    executionMode,
    networkPolicy,
    proxyUrl: baseConfig.sandboxProxyUrl,
    memoryLimitBytes: Math.max(64 * 1024 * 1024, memoryLimitBytes),
    cpuLimitSec: Math.max(1, cpuLimitSec),
    maxProcs: Math.max(8, maxProcs),
    timeoutMs: Math.max(500, timeoutMs),
    maxDiskBytes: Math.max(1024 * 1024, maxDiskBytes),
    maxSingleFileBytes: Math.min(baseConfig.sandboxMaxSingleFileBytes, maxDiskBytes),
    maxConcurrentExecs: Math.max(1, Math.min(32, maxConcurrentExecs)),
    maxOutputBytes: baseConfig.sandboxMaxOutputBytes,
  };
}

/**
 * SQLite persistence repository built on Node.js built-in `node:sqlite`.
 * Zero native C++ dependencies; enforces 0600 file permissions on disk and
 * seamlessly migrates existing v0.1 databases in-place.
 */
export class MultiuserRepository {
  private readonly db: DatabaseSync;
  readonly dbPath: string;
  private closed = false;

  constructor(dbPath: string) {
    this.dbPath = dbPath;
    if (dbPath !== ':memory:') {
      const dir = path.dirname(dbPath);
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    }
    this.db = new DatabaseSync(dbPath);
    if (dbPath !== ':memory:') {
      try {
        fs.chmodSync(dbPath, 0o600);
      } catch {
        // Non-fatal on platforms without POSIX chmod
      }
    }
    this.db.exec(loadSchemaSql());
    this.runAutoMigrations();
    this.seedBuiltinRoleGroups();
    this.migratePluginMatrixV3();
  }

  private getTableColumns(tableName: string): Set<string> {
    const rows = this.db.prepare(`PRAGMA table_info(${tableName})`).all() as unknown as Array<{ name: string }>;
    return new Set(rows.map((r) => r.name));
  }

  private runAutoMigrations(): void {
    // Migrate v0.1 `users` table seamlessly
    const userCols = this.getTableColumns('users');
    const userAdditions: Array<[string, string]> = [
      ['display_name', "TEXT NOT NULL DEFAULT ''"],
      ['email', "TEXT NOT NULL DEFAULT ''"],
      ['auth_source', "TEXT NOT NULL DEFAULT 'local'"],
      ['external_dn', 'TEXT'],
      ['ldap_groups_json', "TEXT NOT NULL DEFAULT '[]'"],
      ['group_id', 'TEXT'],
      ['extra_group_ids_json', "TEXT NOT NULL DEFAULT '[]'"],
      ['max_sessions', 'INTEGER NOT NULL DEFAULT 0'],
      ['expires_at', 'INTEGER'],
      ['last_login_at', 'INTEGER'],
      ['sandbox_policy_json', "TEXT NOT NULL DEFAULT '{}'"],
      ['denied_plugins_json', "TEXT NOT NULL DEFAULT '[]'"],
      ['note', "TEXT NOT NULL DEFAULT ''"],
    ];
    for (const [col, def] of userAdditions) {
      if (!userCols.has(col)) {
        this.db.exec(`ALTER TABLE users ADD COLUMN ${col} ${def}`);
      }
    }

    // Migrate v0.1 `auth_sessions` table seamlessly
    const sessCols = this.getTableColumns('auth_sessions');
    if (!sessCols.has('auth_source')) {
      this.db.exec("ALTER TABLE auth_sessions ADD COLUMN auth_source TEXT NOT NULL DEFAULT 'local'");
    }
    if (!sessCols.has('last_seen_at')) {
      this.db.exec('ALTER TABLE auth_sessions ADD COLUMN last_seen_at INTEGER NOT NULL DEFAULT 0');
    }
  }

  private seedBuiltinRoleGroups(): void {
    const now = Date.now();
    const stmt = this.db.prepare(
      `INSERT OR IGNORE INTO role_groups
        (id, name, description, is_system, is_default, daily_token_limit, max_sessions, sandbox_policy_json, model_grants_json, plugin_grants_json, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );
    for (const g of BUILTIN_ROLE_GROUPS) {
      stmt.run(
        g.id,
        g.name,
        g.description,
        g.isSystem ? 1 : 0,
        g.isDefault ? 1 : 0,
        g.dailyTokenLimit,
        g.maxSessions,
        JSON.stringify(g.sandboxPolicy),
        JSON.stringify(g.modelGrants),
        JSON.stringify(g.pluginGrants),
        now,
        now,
      );
    }
  }

  /**
   * One-time idempotent migration for v0.3 capability matrix:
   * - Merges any missing built-in `basic_chat` + `sandbox_exec` plugins into existing
   *   `grp_standard` and `grp_developer` while preserving admin-added grants (e.g.
   *   standalone `tool-web` or approved third-party plugins).
   * - Merges any missing built-in `basic_chat` plugins into existing `grp_readonly`.
   * - Records completion in `system_settings['migration.plugin_matrix_v3'] = '1'`.
   */
  private migratePluginMatrixV3(): void {
    const flagKey = 'migration.plugin_matrix_v3';
    const existingFlag = this.db
      .prepare('SELECT value_json FROM system_settings WHERE key = ?')
      .get(flagKey) as { value_json?: string } | undefined;
    if (existingFlag?.value_json === '"1"' || existingFlag?.value_json === '1') {
      return;
    }

    const mergeGroup = (groupId: string, requiredIds: readonly string[]): void => {
      const row = this.db
        .prepare('SELECT plugin_grants_json FROM role_groups WHERE id = ?')
        .get(groupId) as { plugin_grants_json?: string } | undefined;
      if (!row) return;
      const current = parsePluginGrantSpecs(row.plugin_grants_json);
      const seen = new Set(current.map((g) => stripIncludePrefix(g.pluginId)));
      let changed = false;
      for (const reqId of requiredIds) {
        if (!seen.has(stripIncludePrefix(reqId))) {
          current.push({ pluginId: reqId, allowedTools: '*' });
          seen.add(stripIncludePrefix(reqId));
          changed = true;
        }
      }
      if (changed) {
        this.db
          .prepare('UPDATE role_groups SET plugin_grants_json = ?, updated_at = ? WHERE id = ?')
          .run(JSON.stringify(current), Date.now(), groupId);
      }
    };

    const now = Date.now();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      mergeGroup('grp_standard', DEFAULT_BUILTIN_BASIC_AND_SANDBOX_PLUGIN_IDS);
      mergeGroup('grp_developer', DEFAULT_BUILTIN_BASIC_AND_SANDBOX_PLUGIN_IDS);
      mergeGroup('grp_readonly', DEFAULT_BUILTIN_BASIC_CHAT_PLUGIN_IDS);
      this.db
        .prepare(
          `INSERT INTO system_settings (key, value_json, updated_at)
           VALUES (?, ?, ?)
           ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at`,
        )
        .run(flagKey, JSON.stringify('1'), now);
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.db.close();
  }

  // ---- Role Groups (RBAC Policy Templates) ----

  listRoleGroups(): RoleGroup[] {
    const rows = this.db
      .prepare('SELECT * FROM role_groups ORDER BY is_default DESC, is_system DESC, created_at ASC')
      .all() as unknown as RoleGroupRow[];
    return rows.map(toRoleGroup);
  }

  getRoleGroup(id: string): RoleGroup | undefined {
    const row = this.db
      .prepare('SELECT * FROM role_groups WHERE id = ?')
      .get(id) as RoleGroupRow | undefined;
    return row ? toRoleGroup(row) : undefined;
  }

  getDefaultRoleGroup(): RoleGroup {
    const row = this.db
      .prepare('SELECT * FROM role_groups WHERE is_default = 1 ORDER BY created_at ASC LIMIT 1')
      .get() as RoleGroupRow | undefined;
    if (row) return toRoleGroup(row);
    const std = this.getRoleGroup('grp_standard');
    if (std) return std;
    return this.listRoleGroups()[0]!;
  }

  createRoleGroup(input: {
    id?: string;
    name: string;
    description?: string;
    isDefault?: boolean;
    dailyTokenLimit?: number;
    maxSessions?: number;
    sandboxPolicy?: UserSandboxPolicy;
    modelGrants?: readonly ModelGrantSpec[];
    pluginGrants?: readonly { pluginId: string; allowedTools: '*' | readonly string[] }[];
  }): RoleGroup {
    const id = sanitizeUserId(
      input.id ?? `grp_${crypto.randomBytes(6).toString('hex')}`,
    );
    const name = input.name.trim();
    if (!name || name.length > 64) {
      throw new Error('multiuser: 权限组名称不能为空且不超过 64 个字符');
    }
    const cleanPlugins = (input.pluginGrants ?? [])
      .filter((p) => p.pluginId && !isHardBlockedPlugin(p.pluginId))
      .map((p) => ({
        pluginId: p.pluginId.trim(),
        allowedTools: p.allowedTools === '*' ? ('*' as const) : Array.from(new Set(p.allowedTools)),
      }));
    const now = Date.now();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      if (input.isDefault) {
        this.db.prepare('UPDATE role_groups SET is_default = 0').run();
      }
      this.db
        .prepare(
          `INSERT INTO role_groups
            (id, name, description, is_system, is_default, daily_token_limit, max_sessions, sandbox_policy_json, model_grants_json, plugin_grants_json, created_at, updated_at)
           VALUES (?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          id,
          name,
          input.description?.trim() ?? '',
          input.isDefault ? 1 : 0,
          Math.max(0, Math.floor(input.dailyTokenLimit ?? 0)),
          Math.max(0, Math.floor(input.maxSessions ?? 5)),
          JSON.stringify(input.sandboxPolicy ?? {}),
          JSON.stringify(input.modelGrants ?? []),
          JSON.stringify(cleanPlugins),
          now,
          now,
        );
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
    const created = this.getRoleGroup(id);
    if (!created) throw new Error('multiuser: failed to reload created role group');
    return created;
  }

  updateRoleGroup(
    id: string,
    patch: {
      name?: string;
      description?: string;
      isDefault?: boolean;
      dailyTokenLimit?: number;
      maxSessions?: number;
      sandboxPolicy?: UserSandboxPolicy;
      modelGrants?: readonly ModelGrantSpec[];
      pluginGrants?: readonly { pluginId: string; allowedTools: '*' | readonly string[] }[];
    },
  ): RoleGroup | undefined {
    const existing = this.getRoleGroup(id);
    if (!existing) return undefined;

    const nextName = patch.name !== undefined ? patch.name.trim() : existing.name;
    if (!nextName || nextName.length > 64) {
      throw new Error('multiuser: 权限组名称不能为空且不超过 64 个字符');
    }
    const nextPlugins =
      patch.pluginGrants !== undefined
        ? patch.pluginGrants
            .filter((p) => p.pluginId && !isHardBlockedPlugin(p.pluginId))
            .map((p) => ({
              pluginId: p.pluginId.trim(),
              allowedTools: p.allowedTools === '*' ? ('*' as const) : Array.from(new Set(p.allowedTools)),
            }))
        : existing.pluginGrants;

    const now = Date.now();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      if (patch.isDefault === true) {
        this.db.prepare('UPDATE role_groups SET is_default = 0').run();
      }
      const nextDefault =
        patch.isDefault !== undefined ? (patch.isDefault ? 1 : 0) : existing.isDefault ? 1 : 0;
      this.db
        .prepare(
          `UPDATE role_groups
           SET name = ?, description = ?, is_default = ?, daily_token_limit = ?, max_sessions = ?,
               sandbox_policy_json = ?, model_grants_json = ?, plugin_grants_json = ?, updated_at = ?
           WHERE id = ?`,
        )
        .run(
          nextName,
          patch.description !== undefined ? patch.description.trim() : existing.description,
          nextDefault,
          patch.dailyTokenLimit !== undefined ? Math.max(0, Math.floor(patch.dailyTokenLimit)) : existing.dailyTokenLimit,
          patch.maxSessions !== undefined ? Math.max(0, Math.floor(patch.maxSessions)) : existing.maxSessions,
          JSON.stringify(patch.sandboxPolicy ?? existing.sandboxPolicy),
          JSON.stringify(patch.modelGrants ?? existing.modelGrants),
          JSON.stringify(nextPlugins),
          now,
          id,
        );
      // Guarantee at least one default group remains
      const defCnt = (this.db.prepare('SELECT COUNT(*) AS cnt FROM role_groups WHERE is_default = 1').get() as { cnt: number }).cnt;
      if (Number(defCnt) === 0) {
        this.db.prepare("UPDATE role_groups SET is_default = 1 WHERE id = 'grp_standard'").run();
      }
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
    return this.getRoleGroup(id);
  }

  deleteRoleGroup(id: string): boolean {
    const existing = this.getRoleGroup(id);
    if (!existing) return false;
    if (existing.isSystem) {
      throw new Error('multiuser: 系统内置权限组不可删除（可直接编辑其授权策略）');
    }
    const fallbackGroup = this.getRoleGroup('grp_standard')?.id ?? null;
    this.db.exec('BEGIN IMMEDIATE');
    try {
      this.db.prepare('UPDATE users SET group_id = ? WHERE group_id = ?').run(fallbackGroup, id);
      const info = this.db.prepare('DELETE FROM role_groups WHERE id = ?').run(id);
      if (existing.isDefault) {
        this.db.prepare("UPDATE role_groups SET is_default = 1 WHERE id = 'grp_standard'").run();
      }
      this.db.exec('COMMIT');
      return Number(info.changes) > 0;
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  // ---- Users ----

  countUsers(): number {
    const row = this.db.prepare('SELECT COUNT(*) AS cnt FROM users').get() as { cnt: number };
    return Number(row.cnt);
  }

  countAdmins(): number {
    const row = this.db.prepare("SELECT COUNT(*) AS cnt FROM users WHERE role = 'admin'").get() as { cnt: number };
    return Number(row.cnt);
  }

  createUser(input: {
    id?: string;
    username: string;
    displayName?: string;
    email?: string;
    authSource?: AuthSource;
    externalDn?: string | null;
    ldapGroups?: readonly string[];
    passwordHash: string;
    role: UserRole;
    groupId?: string | null;
    extraGroupIds?: readonly string[];
    workspacePath: string;
    dailyTokenLimit?: number;
    maxSessions?: number;
    mustChangePassword?: boolean;
    expiresAt?: number | null;
    sandboxPolicy?: UserSandboxPolicy;
    deniedPlugins?: readonly string[];
    note?: string;
  }): PublicUser {
    const id = sanitizeUserId(input.id ?? `u_${crypto.randomUUID().replaceAll('-', '').slice(0, 16)}`);
    const username = input.username.trim();
    if (!/^[a-zA-Z0-9._@-]{2,64}$/.test(username)) {
      throw new Error(`multiuser: invalid username "${username}"`);
    }
    const authSource: AuthSource = input.authSource === 'ldap' ? 'ldap' : 'local';
    const now = Date.now();
    this.db
      .prepare(
        `INSERT INTO users (
           id, username, display_name, email, auth_source, external_dn, ldap_groups_json,
           password_hash, role, status, group_id, extra_group_ids_json, workspace_path,
           daily_token_limit, max_sessions, must_change_password, expires_at,
           sandbox_policy_json, denied_plugins_json, note, created_at, updated_at
         )
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        username,
        input.displayName?.trim() || username,
        input.email?.trim() ?? '',
        authSource,
        input.externalDn ?? null,
        JSON.stringify(input.ldapGroups ?? []),
        input.passwordHash,
        input.role,
        input.groupId ?? null,
        JSON.stringify(Array.from(new Set(input.extraGroupIds ?? []))),
        input.workspacePath,
        Math.max(0, Math.floor(input.dailyTokenLimit ?? 0)),
        Math.max(0, Math.floor(input.maxSessions ?? 0)),
        authSource === 'ldap' ? 0 : input.mustChangePassword ? 1 : 0,
        input.expiresAt !== undefined && input.expiresAt !== null && input.expiresAt > 0
          ? Math.floor(input.expiresAt)
          : null,
        JSON.stringify(input.sandboxPolicy ?? {}),
        JSON.stringify(Array.from(new Set(input.deniedPlugins ?? []))),
        input.note?.trim() ?? '',
        now,
        now,
      );
    const created = this.getUserById(id);
    if (!created) throw new Error('multiuser: failed to reload created user');
    return created;
  }

  getUserRowByUsername(username: string): UserRow | undefined {
    return this.db
      .prepare('SELECT * FROM users WHERE LOWER(username) = LOWER(?)')
      .get(username.trim()) as UserRow | undefined;
  }

  getUserRowByExternalDn(externalDn: string): UserRow | undefined {
    const trimmed = externalDn.trim();
    if (!trimmed) return undefined;
    return this.db
      .prepare('SELECT * FROM users WHERE LOWER(external_dn) = LOWER(?)')
      .get(trimmed) as UserRow | undefined;
  }

  getUserRowById(id: string): UserRow | undefined {
    return this.db
      .prepare('SELECT * FROM users WHERE id = ?')
      .get(id) as UserRow | undefined;
  }

  getUserById(id: string): PublicUser | undefined {
    const row = this.getUserRowById(id);
    return row ? toPublicUser(row) : undefined;
  }

  listUsers(): PublicUser[] {
    const rows = this.db
      .prepare('SELECT * FROM users ORDER BY created_at ASC')
      .all() as unknown as UserRow[];
    return rows.map(toPublicUser);
  }

  recordUserLogin(id: string, nowMs: number = Date.now()): void {
    this.db
      .prepare('UPDATE users SET last_login_at = ?, updated_at = ? WHERE id = ?')
      .run(nowMs, nowMs, id);
  }

  updateUser(
    id: string,
    patch: {
      displayName?: string;
      email?: string;
      authSource?: AuthSource;
      externalDn?: string | null;
      ldapGroups?: readonly string[];
      role?: UserRole;
      status?: UserStatus;
      groupId?: string | null;
      extraGroupIds?: readonly string[];
      dailyTokenLimit?: number;
      maxSessions?: number;
      mustChangePassword?: boolean;
      passwordHash?: string;
      expiresAt?: number | null;
      lastLoginAt?: number | null;
      sandboxPolicy?: UserSandboxPolicy;
      deniedPlugins?: readonly string[];
      note?: string;
    },
  ): PublicUser | undefined {
    const existing = this.getUserRowById(id);
    if (!existing) return undefined;
    const current = toPublicUser(existing);
    const now = Date.now();
    this.db
      .prepare(
        `UPDATE users
         SET display_name = ?, email = ?, auth_source = ?, external_dn = ?, ldap_groups_json = ?,
             role = ?, status = ?, group_id = ?, extra_group_ids_json = ?,
             daily_token_limit = ?, max_sessions = ?, must_change_password = ?, password_hash = ?,
             expires_at = ?, last_login_at = ?, sandbox_policy_json = ?, denied_plugins_json = ?,
             note = ?, updated_at = ?
         WHERE id = ?`,
      )
      .run(
        patch.displayName !== undefined ? patch.displayName.trim() || current.username : current.displayName,
        patch.email !== undefined ? patch.email.trim() : current.email,
        patch.authSource ?? current.authSource,
        patch.externalDn !== undefined ? patch.externalDn : current.externalDn,
        patch.ldapGroups !== undefined ? JSON.stringify(patch.ldapGroups) : JSON.stringify(current.ldapGroups),
        patch.role ?? current.role,
        patch.status ?? current.status,
        patch.groupId !== undefined ? patch.groupId : current.groupId,
        patch.extraGroupIds !== undefined
          ? JSON.stringify(Array.from(new Set(patch.extraGroupIds)))
          : JSON.stringify(current.extraGroupIds),
        patch.dailyTokenLimit !== undefined ? Math.max(0, Math.floor(patch.dailyTokenLimit)) : current.dailyTokenLimit,
        patch.maxSessions !== undefined ? Math.max(0, Math.floor(patch.maxSessions)) : current.maxSessions,
        patch.mustChangePassword !== undefined ? (patch.mustChangePassword ? 1 : 0) : existing.must_change_password,
        patch.passwordHash ?? existing.password_hash,
        patch.expiresAt !== undefined
          ? patch.expiresAt !== null && patch.expiresAt > 0
            ? Math.floor(patch.expiresAt)
            : null
          : current.expiresAt,
        patch.lastLoginAt !== undefined ? patch.lastLoginAt : current.lastLoginAt,
        patch.sandboxPolicy !== undefined ? JSON.stringify(patch.sandboxPolicy) : JSON.stringify(current.sandboxPolicy),
        patch.deniedPlugins !== undefined
          ? JSON.stringify(Array.from(new Set(patch.deniedPlugins)))
          : JSON.stringify(current.deniedPlugins),
        patch.note !== undefined ? patch.note.trim() : current.note,
        now,
        id,
      );
    return this.getUserById(id);
  }

  deleteUser(id: string): boolean {
    const info = this.db.prepare('DELETE FROM users WHERE id = ?').run(id);
    return Number(info.changes) > 0;
  }

  // ---- Effective Permission Resolution (Groups + User Overrides) ----

  getGroupsForUser(user: PublicUser): RoleGroup[] {
    const ids = new Set<string>();
    if (user.groupId) ids.add(user.groupId);
    for (const gid of user.extraGroupIds) {
      if (gid) ids.add(gid);
    }
    if (ids.size === 0) return [];
    const out: RoleGroup[] = [];
    for (const gid of ids) {
      const grp = this.getRoleGroup(gid);
      if (grp) out.push(grp);
    }
    return out;
  }

  resolveEffectivePermissions(
    userId: string,
    baseConfig: ResolvedMultiuserConfig = DEFAULT_FALLBACK_CONFIG,
    nowMs: number = Date.now(),
  ): EffectiveUserPermissions {
    const user = this.getUserById(userId);
    if (!user) {
      return {
        userId,
        isAccountActive: false,
        inactiveReason: 'not_found',
        groups: [],
        dailyTokenLimit: 0,
        maxSessions: baseConfig.defaultMaxSessionsPerUser,
        modelGrants: [],
        pluginGrants: [],
        deniedPlugins: [],
        sandboxPolicy: computeEffectiveSandboxPolicy({ ...baseConfig, sandboxEnabled: false }, [], {}),
      };
    }

    const activeState = isUserCurrentlyActive(user, nowMs);
    const groups = this.getGroupsForUser(user);

    // Effective daily token limit: user explicit (>0) overrides group; otherwise if any group has 0 (unlimited) vs positive limits
    let dailyTokenLimit = user.dailyTokenLimit;
    if (dailyTokenLimit <= 0 && groups.length > 0) {
      const groupLimits = groups.map((g) => g.dailyTokenLimit).filter((l) => l > 0);
      const anyUnlimited = groups.some((g) => g.dailyTokenLimit === 0);
      if (!anyUnlimited && groupLimits.length > 0) {
        dailyTokenLimit = Math.max(...groupLimits);
      }
    }

    // Effective max concurrent sessions
    let maxSessions = user.maxSessions;
    if (maxSessions <= 0) {
      const groupSess = groups.map((g) => g.maxSessions).filter((m) => m > 0);
      maxSessions = groupSess.length > 0 ? Math.max(...groupSess) : baseConfig.defaultMaxSessionsPerUser;
    }

    // Effective Model Grants: user direct grants + group model grants (deduplicated, user default takes priority)
    const directModels = this.listModelGrants(userId);
    const modelMap = new Map<string, ModelGrant>();
    let hasDefault = directModels.some((m) => m.isDefault);
    for (const dm of directModels) {
      modelMap.set(`${dm.providerId}::${dm.modelId}`, { ...dm, source: 'user' });
    }
    let syntheticId = -1;
    for (const grp of groups) {
      for (const gm of grp.modelGrants) {
        const key = `${gm.providerId}::${gm.modelId}`;
        if (modelMap.has(key)) continue;
        const isDef = Boolean(gm.isDefault) && !hasDefault;
        if (isDef) hasDefault = true;
        modelMap.set(key, {
          id: syntheticId--,
          userId,
          providerId: gm.providerId,
          modelId: gm.modelId,
          isDefault: isDef,
          source: 'group',
          sourceGroupId: grp.id,
        });
      }
    }

    // Effective Plugin Grants: group plugin grants + user direct plugin grants - deniedPlugins - hardBlocked
    const deniedNorm = new Set(user.deniedPlugins.map((p) => stripIncludePrefix(p)));
    const pluginMap = new Map<string, PluginGrant>();
    let pSynId = -1;

    for (const grp of groups) {
      for (const gp of grp.pluginGrants) {
        const norm = stripIncludePrefix(gp.pluginId);
        if (deniedNorm.has(norm) || isHardBlockedPlugin(gp.pluginId)) continue;
        const existing = pluginMap.get(norm);
        if (!existing) {
          pluginMap.set(norm, {
            id: pSynId--,
            userId,
            pluginId: gp.pluginId,
            allowedTools: gp.allowedTools === '*' ? '*' : [...gp.allowedTools],
            source: 'group',
            sourceGroupId: grp.id,
          });
        } else if (existing.allowedTools !== '*') {
          if (gp.allowedTools === '*') {
            pluginMap.set(norm, { ...existing, allowedTools: '*' });
          } else {
            pluginMap.set(norm, {
              ...existing,
              allowedTools: Array.from(new Set([...existing.allowedTools, ...gp.allowedTools])),
            });
          }
        }
      }
    }

    // Direct user grants override/extend group grants unless in deniedPlugins
    for (const dp of this.listPluginGrants(userId)) {
      const norm = stripIncludePrefix(dp.pluginId);
      if (deniedNorm.has(norm) || isHardBlockedPlugin(dp.pluginId)) continue;
      pluginMap.set(norm, { ...dp, source: 'user' });
    }

    const sandboxPolicy = computeEffectiveSandboxPolicy(baseConfig, groups, user.sandboxPolicy);

    return {
      userId,
      isAccountActive: activeState.active,
      inactiveReason: activeState.reason,
      groups,
      dailyTokenLimit,
      maxSessions,
      modelGrants: [...modelMap.values()],
      pluginGrants: [...pluginMap.values()],
      deniedPlugins: user.deniedPlugins,
      sandboxPolicy,
    };
  }

  // ---- Auth Sessions ----

  createAuthSession(input: {
    tokenHash: string;
    userId: string;
    ipAddress?: string | null;
    userAgent?: string | null;
    authSource?: AuthSource;
    expiresAt: number;
  }): void {
    const now = Date.now();
    this.db
      .prepare(
        `INSERT INTO auth_sessions (token_hash, user_id, ip_address, user_agent, auth_source, last_seen_at, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        input.tokenHash,
        input.userId,
        input.ipAddress ?? null,
        input.userAgent ?? null,
        input.authSource ?? 'local',
        now,
        input.expiresAt,
        now,
      );
  }

  /**
   * Enforce per-user concurrent session limit; evicts oldest sessions beyond `maxSessions`
   * and returns the evicted `tokenHash` strings so live sockets can be closed.
   */
  enforceMaxSessionsForUser(userId: string, maxSessions: number): string[] {
    if (!Number.isFinite(maxSessions) || maxSessions <= 0) return [];
    const rows = this.db
      .prepare(
        `SELECT token_hash FROM auth_sessions
         WHERE user_id = ?
         ORDER BY created_at DESC`,
      )
      .all(userId) as unknown as Array<{ token_hash: string }>;
    if (rows.length <= maxSessions) return [];
    const evicted = rows.slice(maxSessions).map((r) => r.token_hash);
    const delStmt = this.db.prepare('DELETE FROM auth_sessions WHERE token_hash = ?');
    for (const th of evicted) {
      delStmt.run(th);
    }
    return evicted;
  }

  listSessionsForUser(userId: string, currentTokenHash?: string, nowMs: number = Date.now()): PublicAuthSession[] {
    const rows = this.db
      .prepare(
        `SELECT token_hash, user_id, ip_address, user_agent, auth_source, last_seen_at, expires_at, created_at
         FROM auth_sessions
         WHERE user_id = ? AND expires_at > ?
         ORDER BY created_at DESC`,
      )
      .all(userId, nowMs) as unknown as SessionRow[];
    return rows.map((r) => ({
      sessionId: r.token_hash.slice(0, 16),
      userId: r.user_id,
      ipAddress: r.ip_address,
      userAgent: r.user_agent,
      authSource: r.auth_source === 'ldap' ? 'ldap' : 'local',
      createdAt: Number(r.created_at),
      lastSeenAt: Number(r.last_seen_at || r.created_at),
      expiresAt: Number(r.expires_at),
      isCurrent: currentTokenHash ? r.token_hash === currentTokenHash : undefined,
    }));
  }

  countActiveSessions(nowMs: number = Date.now()): number {
    const row = this.db
      .prepare('SELECT COUNT(*) AS cnt FROM auth_sessions WHERE expires_at > ?')
      .get(nowMs) as { cnt: number };
    return Number(row.cnt);
  }

  deleteSessionByPrefixForUser(userId: string, sessionIdPrefix: string): string | undefined {
    if (!sessionIdPrefix || sessionIdPrefix.length < 8) return undefined;
    const rows = this.db
      .prepare('SELECT token_hash FROM auth_sessions WHERE user_id = ?')
      .all(userId) as unknown as Array<{ token_hash: string }>;
    const matched = rows.find((r) => r.token_hash.startsWith(sessionIdPrefix));
    if (!matched) return undefined;
    this.deleteAuthSession(matched.token_hash);
    return matched.token_hash;
  }

  getActiveSessionWithUser(tokenHash: string, nowMs: number = Date.now()): { session: SessionRow; user: PublicUser } | undefined {
    const row = this.db
      .prepare(
        `SELECT s.token_hash, s.user_id, s.ip_address, s.user_agent, s.auth_source AS s_auth_source,
                s.last_seen_at, s.expires_at AS s_expires_at, s.created_at AS s_created_at,
                u.*
         FROM auth_sessions s
         JOIN users u ON u.id = s.user_id
         WHERE s.token_hash = ?`,
      )
      .get(tokenHash) as (UserRow & {
      token_hash: string;
      user_id: string;
      ip_address: string | null;
      user_agent: string | null;
      s_auth_source: AuthSource;
      last_seen_at: number;
      s_expires_at: number;
      s_created_at: number;
    }) | undefined;

    if (!row) return undefined;
    if (row.s_expires_at <= nowMs) {
      this.deleteAuthSession(tokenHash);
      return undefined;
    }
    const user = toPublicUser(row);
    if (!isUserCurrentlyActive(user, nowMs).active) {
      return undefined;
    }

    // Throttle last_seen_at DB writes to at most once every 60s
    if (nowMs - Number(row.last_seen_at || 0) > 60_000) {
      try {
        this.db
          .prepare('UPDATE auth_sessions SET last_seen_at = ? WHERE token_hash = ?')
          .run(nowMs, tokenHash);
      } catch {
        // Non-fatal
      }
    }

    return {
      session: {
        token_hash: row.token_hash,
        user_id: row.user_id,
        ip_address: row.ip_address,
        user_agent: row.user_agent,
        auth_source: row.s_auth_source === 'ldap' ? 'ldap' : 'local',
        last_seen_at: Number(row.last_seen_at || row.s_created_at),
        expires_at: Number(row.s_expires_at),
        created_at: Number(row.s_created_at),
      },
      user,
    };
  }

  deleteAuthSession(tokenHash: string): boolean {
    const info = this.db.prepare('DELETE FROM auth_sessions WHERE token_hash = ?').run(tokenHash);
    return Number(info.changes) > 0;
  }

  deleteSessionsForUser(userId: string): number {
    const info = this.db.prepare('DELETE FROM auth_sessions WHERE user_id = ?').run(userId);
    return Number(info.changes);
  }

  pruneExpiredSessions(nowMs: number = Date.now()): number {
    const info = this.db.prepare('DELETE FROM auth_sessions WHERE expires_at <= ?').run(nowMs);
    return Number(info.changes);
  }

  // ---- Model Grants (Direct + Group-Aware Check) ----

  listModelGrants(userId: string): ModelGrant[] {
    const rows = this.db
      .prepare('SELECT id, user_id, provider_id, model_id, is_default FROM user_model_grants WHERE user_id = ? ORDER BY is_default DESC, id ASC')
      .all(userId) as unknown as Array<{
      id: number;
      user_id: string;
      provider_id: string;
      model_id: string;
      is_default: number;
    }>;
    return rows.map((r) => ({
      id: Number(r.id),
      userId: r.user_id,
      providerId: r.provider_id,
      modelId: r.model_id,
      isDefault: r.is_default === 1,
      source: 'user',
    }));
  }

  replaceModelGrants(
    userId: string,
    grants: readonly { providerId: string; modelId: string; isDefault?: boolean }[],
  ): ModelGrant[] {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      this.db.prepare('DELETE FROM user_model_grants WHERE user_id = ?').run(userId);
      const stmt = this.db.prepare(
        `INSERT INTO user_model_grants (user_id, provider_id, model_id, is_default)
         VALUES (?, ?, ?, ?)`,
      );
      let defaultAssigned = false;
      for (const grant of grants) {
        const isDef = Boolean(grant.isDefault) && !defaultAssigned;
        if (isDef) defaultAssigned = true;
        stmt.run(userId, grant.providerId.trim(), grant.modelId.trim(), isDef ? 1 : 0);
      }
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
    return this.listModelGrants(userId);
  }

  /**
   * Checks whether `userId` is authorized to use `providerId/modelId` via EITHER
   * direct `user_model_grants` OR any assigned `RoleGroup` model grants (supporting `*` wildcards).
   */
  hasModelGrant(userId: string, providerId: string, modelId: string): boolean {
    const row = this.db
      .prepare(
        `SELECT 1 FROM user_model_grants
         WHERE user_id = ? AND (provider_id = ? OR provider_id = '*') AND (model_id = ? OR model_id = '*')
         LIMIT 1`,
      )
      .get(userId, providerId, modelId);
    if (row) return true;

    const user = this.getUserById(userId);
    if (!user) return false;
    if (user.role === 'admin') return true;
    const groups = this.getGroupsForUser(user);
    for (const grp of groups) {
      for (const gm of grp.modelGrants) {
        const pOk = gm.providerId === providerId || gm.providerId === '*';
        const mOk = gm.modelId === modelId || gm.modelId === '*';
        if (pOk && mOk) return true;
      }
    }
    return false;
  }

  // ---- Plugin Grants (Direct & Effective) ----

  listPluginGrants(userId: string): PluginGrant[] {
    const rows = this.db
      .prepare('SELECT id, user_id, plugin_id, allowed_tools_json FROM user_plugin_grants WHERE user_id = ? ORDER BY id ASC')
      .all(userId) as unknown as Array<{
      id: number;
      user_id: string;
      plugin_id: string;
      allowed_tools_json: string;
    }>;
    return rows.map((r) => ({
      id: Number(r.id),
      userId: r.user_id,
      pluginId: r.plugin_id,
      allowedTools: parseAllowedTools(r.allowed_tools_json),
      source: 'user',
    }));
  }

  listEffectivePluginGrants(userId: string): PluginGrant[] {
    return [...this.resolveEffectivePermissions(userId).pluginGrants];
  }

  replacePluginGrants(
    userId: string,
    grants: readonly { pluginId: string; allowedTools: '*' | readonly string[] }[],
  ): PluginGrant[] {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      this.db.prepare('DELETE FROM user_plugin_grants WHERE user_id = ?').run(userId);
      const stmt = this.db.prepare(
        `INSERT INTO user_plugin_grants (user_id, plugin_id, allowed_tools_json)
         VALUES (?, ?, ?)`,
      );
      for (const grant of grants) {
        const serialized =
          grant.allowedTools === '*' ? '*' : JSON.stringify(Array.from(new Set(grant.allowedTools)));
        stmt.run(userId, grant.pluginId.trim(), serialized);
      }
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
    return this.listPluginGrants(userId);
  }

  // ---- Sessions ACL ----

  assignSessionOwner(sessionId: string, ownerUserId: string): void {
    const existing = this.getSessionOwner(sessionId);
    if (existing !== undefined) {
      if (existing !== ownerUserId) {
        throw new Error(`multiuser: session "${sessionId}" is already owned by another user`);
      }
      return;
    }
    this.db
      .prepare('INSERT INTO sessions_acl (session_id, owner_user_id, created_at) VALUES (?, ?, ?)')
      .run(sessionId, ownerUserId, Date.now());
  }

  getSessionOwner(sessionId: string): string | undefined {
    const row = this.db
      .prepare('SELECT owner_user_id FROM sessions_acl WHERE session_id = ?')
      .get(sessionId) as { owner_user_id: string } | undefined;
    return row?.owner_user_id;
  }

  listSessionIdsForUser(ownerUserId: string): string[] {
    const rows = this.db
      .prepare('SELECT session_id FROM sessions_acl WHERE owner_user_id = ? ORDER BY created_at DESC')
      .all(ownerUserId) as unknown as Array<{ session_id: string }>;
    return rows.map((r) => r.session_id);
  }

  deleteSessionAcl(sessionId: string): boolean {
    const info = this.db.prepare('DELETE FROM sessions_acl WHERE session_id = ?').run(sessionId);
    return Number(info.changes) > 0;
  }

  // ---- Token Usage ----

  addTokenUsage(userId: string, promptTokens: number, completionTokens: number, dateStr = formatUtcDate()): void {
    const p = Math.max(0, Math.floor(promptTokens));
    const c = Math.max(0, Math.floor(completionTokens));
    if (p === 0 && c === 0) return;
    this.db
      .prepare(
        `INSERT INTO token_usage_daily (user_id, usage_date, prompt_tokens, completion_tokens)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(user_id, usage_date) DO UPDATE SET
           prompt_tokens = prompt_tokens + excluded.prompt_tokens,
           completion_tokens = completion_tokens + excluded.completion_tokens`,
      )
      .run(userId, dateStr, p, c);
  }

  getDailyTokenUsage(userId: string, dateStr = formatUtcDate()): DailyUsageRecord {
    const row = this.db
      .prepare(
        'SELECT user_id, usage_date, prompt_tokens, completion_tokens FROM token_usage_daily WHERE user_id = ? AND usage_date = ?',
      )
      .get(userId, dateStr) as
      | { user_id: string; usage_date: string; prompt_tokens: number; completion_tokens: number }
      | undefined;
    const promptTokens = Number(row?.prompt_tokens ?? 0);
    const completionTokens = Number(row?.completion_tokens ?? 0);
    return {
      userId,
      usageDate: dateStr,
      promptTokens,
      completionTokens,
      totalTokens: promptTokens + completionTokens,
    };
  }

  listDailyUsageRanking(dateStr = formatUtcDate(), limit = 100): DailyUsageRecord[] {
    const rows = this.db
      .prepare(
        `SELECT t.user_id, u.username, u.display_name, t.usage_date, t.prompt_tokens, t.completion_tokens
         FROM token_usage_daily t
         LEFT JOIN users u ON u.id = t.user_id
         WHERE t.usage_date = ?
         ORDER BY (t.prompt_tokens + t.completion_tokens) DESC
         LIMIT ?`,
      )
      .all(dateStr, Math.max(1, Math.min(500, limit))) as unknown as Array<{
      user_id: string;
      username: string | null;
      display_name: string | null;
      usage_date: string;
      prompt_tokens: number;
      completion_tokens: number;
    }>;
    return rows.map((r) => {
      const promptTokens = Number(r.prompt_tokens);
      const completionTokens = Number(r.completion_tokens);
      return {
        userId: r.user_id,
        username: r.username ?? undefined,
        displayName: r.display_name || r.username || undefined,
        usageDate: r.usage_date,
        promptTokens,
        completionTokens,
        totalTokens: promptTokens + completionTokens,
      };
    });
  }

  // ---- Audit Logs ----

  writeAuditLog(entry: {
    userId?: string | null;
    action: string;
    target?: string | null;
    result: AuditResult;
    meta?: Record<string, unknown> | null;
  }): void {
    this.db
      .prepare(
        `INSERT INTO audit_logs (timestamp, user_id, action, target, result, meta_json)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .run(
        Date.now(),
        entry.userId ?? null,
        entry.action,
        entry.target ?? null,
        entry.result,
        entry.meta ? JSON.stringify(entry.meta) : null,
      );
  }

  listAuditLogs(options: {
    userId?: string;
    action?: string;
    actionPrefix?: string;
    result?: AuditResult;
    query?: string;
    limit?: number;
    offset?: number;
  } = {}): AuditLogRecord[] {
    const clauses: string[] = [];
    const params: (string | number)[] = [];
    if (options.userId) {
      clauses.push('a.user_id = ?');
      params.push(options.userId);
    }
    if (options.action) {
      clauses.push('a.action = ?');
      params.push(options.action);
    }
    if (options.actionPrefix) {
      clauses.push('a.action LIKE ?');
      params.push(`${options.actionPrefix}%`);
    }
    if (options.result) {
      clauses.push('a.result = ?');
      params.push(options.result);
    }
    if (options.query && options.query.trim()) {
      const like = `%${options.query.trim()}%`;
      clauses.push('(a.action LIKE ? OR a.target LIKE ? OR u.username LIKE ? OR a.meta_json LIKE ?)');
      params.push(like, like, like, like);
    }
    const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
    const limit = Math.max(1, Math.min(1000, options.limit ?? 100));
    const offset = Math.max(0, options.offset ?? 0);
    params.push(limit, offset);

    const rows = this.db
      .prepare(
        `SELECT a.id, a.timestamp, a.user_id, u.username, a.action, a.target, a.result, a.meta_json
         FROM audit_logs a
         LEFT JOIN users u ON u.id = a.user_id
         ${where}
         ORDER BY a.timestamp DESC, a.id DESC
         LIMIT ? OFFSET ?`,
      )
      .all(...params) as unknown as Array<{
      id: number;
      timestamp: number;
      user_id: string | null;
      username: string | null;
      action: string;
      target: string | null;
      result: AuditResult;
      meta_json: string | null;
    }>;

    return rows.map((r) => {
      let meta: Record<string, unknown> | null = null;
      if (r.meta_json) {
        try {
          meta = JSON.parse(r.meta_json) as Record<string, unknown>;
        } catch {
          meta = { raw: r.meta_json };
        }
      }
      return {
        id: Number(r.id),
        timestamp: Number(r.timestamp),
        userId: r.user_id,
        username: r.username ?? undefined,
        action: r.action,
        target: r.target,
        result: r.result,
        meta,
      };
    });
  }

  // ---- System Settings & Encrypted LDAP Config ----

  getSystemSetting<T>(key: string): T | undefined {
    const row = this.db
      .prepare('SELECT value_json FROM system_settings WHERE key = ?')
      .get(key) as { value_json: string } | undefined;
    if (!row) return undefined;
    try {
      return JSON.parse(row.value_json) as T;
    } catch {
      return undefined;
    }
  }

  setSystemSetting(key: string, value: unknown): void {
    this.db
      .prepare(
        `INSERT INTO system_settings (key, value_json, updated_at)
         VALUES (?, ?, ?)
         ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at`,
      )
      .run(key, JSON.stringify(value), Date.now());
  }

  /**
   * Load active LDAP configuration by merging stored DB overrides over `config.ldapDefaults`.
   * Decrypts `bindPassword` on the fly using `sessionKey`.
   */
  getLdapConfig(defaults: LdapConfig, sessionKey?: string): LdapConfig {
    const stored = this.getSystemSetting<
      Partial<LdapConfig> & { encryptedBindPassword?: string; clearBindPassword?: boolean }
    >('ldap.config');
    if (!stored) {
      return defaults;
    }

    let bindPassword = defaults.bindPassword;
    if (stored.clearBindPassword) {
      bindPassword = undefined;
    } else if (stored.encryptedBindPassword) {
      if (isEncryptedSecret(stored.encryptedBindPassword) && sessionKey) {
        bindPassword = decryptSecret(stored.encryptedBindPassword, sessionKey) || undefined;
      }
    }

    return resolveLdapDefaults(
      {
        ...defaults,
        ...stored,
        bindPassword,
        allowedGroups: Array.isArray(stored.allowedGroups) ? stored.allowedGroups : defaults.allowedGroups,
        adminGroups: Array.isArray(stored.adminGroups) ? stored.adminGroups : defaults.adminGroups,
        groupMappings: Array.isArray(stored.groupMappings)
          ? (stored.groupMappings as LdapGroupMappingRule[])
          : defaults.groupMappings,
      },
      {}, // do not re-override saved DB settings with process.env
    );
  }

  getPublicLdapConfig(defaults: LdapConfig, sessionKey?: string): PublicLdapConfig {
    const full = this.getLdapConfig(defaults, sessionKey);
    const { bindPassword, ...rest } = full;
    return {
      ...rest,
      hasBindPassword: Boolean(bindPassword && bindPassword.length > 0),
    };
  }

  /**
   * Persist updated LDAP configuration in SQLite, encrypting `bindPassword` via AES-256-GCM.
   * If `input.bindPassword` is omitted (`undefined`), preserves the existing stored password.
   * If `input.clearBindPassword` is `true` or `input.bindPassword === ''`, clears it.
   */
  saveLdapConfig(
    input: Partial<LdapConfig> & { clearBindPassword?: boolean },
    defaults: LdapConfig,
    sessionKey: string,
  ): PublicLdapConfig {
    const current = this.getLdapConfig(defaults, sessionKey);
    let nextPlainPassword = current.bindPassword;
    let clearBindPassword = false;
    if (input.clearBindPassword || input.bindPassword === '') {
      nextPlainPassword = undefined;
      clearBindPassword = true;
    } else if (typeof input.bindPassword === 'string' && input.bindPassword.length > 0) {
      nextPlainPassword = input.bindPassword;
    }

    const merged = resolveLdapDefaults(
      {
        ...current,
        ...input,
        bindPassword: nextPlainPassword,
      },
      {},
    );

    const { bindPassword, ...storable } = merged;
    const payload = {
      ...storable,
      clearBindPassword,
      encryptedBindPassword:
        bindPassword && bindPassword.length > 0 ? encryptSecret(bindPassword, sessionKey) : undefined,
    };
    this.setSystemSetting('ldap.config', payload);
    return this.getPublicLdapConfig(defaults, sessionKey);
  }
}
