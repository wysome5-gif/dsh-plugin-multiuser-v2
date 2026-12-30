import { stripIncludePrefix } from '../../shared/localize.js';
import type { ResolvedMultiuserConfig } from '../../shared/types.js';
import type { MultiuserRepository } from '../db/repository.js';
import { isUserCurrentlyActive } from '../db/repository.js';
import type { DshAgentLike, DshToolEntry } from '../types/dsh-ambient.js';
import { DEFAULT_BUILTIN_BASIC_AND_SANDBOX_PLUGIN_IDS } from './builtin-plugin-catalog.js';

/**
 * Tools unconditionally stripped from regular users regardless of plugin grants.
 * Protects host plugin management, shared MCP configuration, scheduling, and global settings.
 */
export const MANDATORY_DENY_TOOLS: ReadonlySet<string> = new Set([
  'plugin_manager',
  'plugin_market',
  'plugin_install',
  'plugin_uninstall',
  'dsh_plugin_manager',
  'dsh_config_write',
  'mcp_install',
  'mcp_config_write',
  'mcp_server_add',
  'mcp_server_remove',
  'settings_mutate',
  'schedule_host',
  'system_cron',
  'cordis_eval',
  'exec_host_switch',
  // DSH 0.4.0-rc.1 high-risk host/scheduling/control tools
  'schedule_create',
  'schedule_list',
  'schedule_view',
  'schedule_edit',
  'cordis_inspect',
  'cua_run_code',
  'terminal_open',
  'terminal_send',
  'terminal_read',
  'terminal_signal',
  'terminal_close',
  'terminal_list',
  'session_send_message',
  'load_workspace_dependencies',
]);

/**
 * Host execution & filesystem tools disabled when `sandboxEnabled === false`
 * or when the user's effective sandbox policy `executionMode === 'disabled'`.
 */
export const HOST_EXEC_TOOLS: ReadonlySet<string> = new Set([
  'bash',
  'sh',
  'pwsh',
  'powershell',
  'shell',
  'exec',
  'terminal',
  'read',
  'read_image',
  'write',
  'edit',
  'str_replace_editor',
  'apply_patch',
  'glob',
  'grep',
  'ls',
  'fs_read',
  'fs_write',
  'fs_edit',
]);

const MUTATING_EXEC_FS_TOOLS: ReadonlySet<string> = new Set([
  'write',
  'edit',
  'str_replace_editor',
  'fs_write',
  'fs_edit',
  'apply_patch',
]);

/**
 * Default safe base plugin grants automatically assigned to newly created
 * regular users (`role: 'user'`) when no role group is used: all built-in
 * `basic_chat` + `sandbox_exec` plugins (excluding standalone web search and
 * third-party/MCP plugins).
 */
export const DEFAULT_BASE_PLUGIN_GRANTS: readonly { pluginId: string; allowedTools: '*' | string[] }[] = Object.freeze(
  DEFAULT_BUILTIN_BASIC_AND_SANDBOX_PLUGIN_IDS.map((pluginId) => ({
    pluginId,
    allowedTools: '*' as const,
  })),
);

/** Assign default base plugin grants to a user (idempotent if called on empty grants). */
export function ensureDefaultPluginGrants(
  repo: MultiuserRepository,
  userId: string,
  overwrite = false,
): void {
  if (!overwrite && repo.listPluginGrants(userId).length > 0) return;
  repo.replacePluginGrants(userId, DEFAULT_BASE_PLUGIN_GRANTS);
}

/** Built-in safe interactive tools always visible for regular chat. */
export const ALWAYS_ALLOWED_BASE_TOOLS: ReadonlySet<string> = new Set([
  'todo',
  'todo_read',
  'todo_write',
  'todoread',
  'todowrite',
  'goal',
  'goal_get',
  'goal_create',
  'goal_update',
  'get_goal',
  'create_goal',
  'update_goal',
  'think',
  'ask_user',
  'ask_question',
  'ask_user_question',
  'user_question',
]);

export interface ToolDecision {
  readonly allowed: boolean;
  readonly reason?: string;
}

/**
 * Decide whether a specific tool should be visible to a regular user.
 * Honors Role Group + Direct User effective plugin grants, explicit `deniedPlugins`,
 * and per-user `sandboxEnabled` / `readonly` mode.
 */
export function evaluateToolPermission(
  tool: DshToolEntry,
  userId: string,
  repo: MultiuserRepository,
  sandboxEnabled: boolean,
  sandboxReadonly = false,
): ToolDecision {
  const name = tool.name.trim();
  if (MANDATORY_DENY_TOOLS.has(name)) {
    return { allowed: false, reason: 'mandatory-blacklist' };
  }
  if (!sandboxEnabled && HOST_EXEC_TOOLS.has(name)) {
    return { allowed: false, reason: 'sandbox-disabled-phase1-lockdown' };
  }
  if (sandboxEnabled && sandboxReadonly && MUTATING_EXEC_FS_TOOLS.has(name)) {
    return { allowed: false, reason: 'sandbox-readonly-policy' };
  }
  if (ALWAYS_ALLOWED_BASE_TOOLS.has(name)) {
    return { allowed: true };
  }
  if (sandboxEnabled && HOST_EXEC_TOOLS.has(name)) {
    return { allowed: true };
  }

  const grants = repo.listEffectivePluginGrants(userId);
  if (grants.length === 0) {
    return { allowed: false, reason: 'no-plugin-grant' };
  }

  const pluginId = tool.pluginId ?? tool.source;
  if (!pluginId) {
    return { allowed: false, reason: 'unknown-plugin-origin' };
  }

  const normPluginId = stripIncludePrefix(pluginId);
  for (const grant of grants) {
    if (stripIncludePrefix(grant.pluginId) !== normPluginId) continue;
    if (grant.allowedTools === '*') return { allowed: true };
    if (grant.allowedTools.includes(name)) return { allowed: true };
  }

  return { allowed: false, reason: `plugin-not-granted:${pluginId}` };
}

/** Enforce sandboxPolicy lockdown so regular users cannot escalate to `danger-full-access`. */
export function clampSandboxModeForUser(requestedMode: string): 'read-only' | 'workspace-write' {
  if (requestedMode === 'workspace-write') return 'workspace-write';
  return 'read-only';
}

export interface AgentGuardOptions {
  repo: MultiuserRepository;
  sandboxEnabled: boolean;
  config?: ResolvedMultiuserConfig;
  resolveOwnerByCwd?: (cwd: string | undefined) => string | undefined;
  onSessionClaimed?: (userId: string) => void;
  onBindSandbox?: (agent: DshAgentLike, userId: string) => Promise<void> | void;
}

/**
 * Apply runtime tool/skill pruning, sandbox policy lock, and container binding
 * whenever an Agent instance is created for a regular user.
 */
export async function applyAgentGuard(
  agent: DshAgentLike,
  options: AgentGuardOptions,
): Promise<{ prunedTools: string[]; prunedSkills: string[]; ownerUserId?: string; skippedReason?: string }> {
  const { repo, sandboxEnabled, config, resolveOwnerByCwd, onSessionClaimed, onBindSandbox } = options;
  const sessionId = agent.sessionId || agent.id || agent.session?.id;
  if (!sessionId) {
    return { prunedTools: [], prunedSkills: [], skippedReason: 'no-session-id' };
  }

  let ownerUserId = repo.getSessionOwner(sessionId);
  if (!ownerUserId && resolveOwnerByCwd) {
    const cwd = typeof agent.session?.meta?.cwd === 'string' ? agent.session.meta.cwd : undefined;
    const matched = resolveOwnerByCwd(cwd);
    if (matched) {
      try {
        repo.assignSessionOwner(sessionId, matched);
        ownerUserId = matched;
        onSessionClaimed?.(matched);
      } catch {
        ownerUserId = repo.getSessionOwner(sessionId);
      }
    }
  }
  if (!ownerUserId) {
    return { prunedTools: [], prunedSkills: [], skippedReason: 'no-acl-owner' };
  }

  const user = repo.getUserById(ownerUserId);
  if (!user || user.role === 'admin') {
    return { prunedTools: [], prunedSkills: [], ownerUserId, skippedReason: 'admin-unrestricted' };
  }

  const prunedTools: string[] = [];
  const prunedSkills: string[] = [];

  // Defense-in-depth: if user is disabled or expired, strip all tools & skills
  if (!isUserCurrentlyActive(user).active) {
    if (agent.tools?.list) {
      for (const tool of [...agent.tools.list()]) {
        if (agent.tools.unregister) agent.tools.unregister(tool.name);
        else if (agent.tools.delete) agent.tools.delete(tool.name);
        prunedTools.push(tool.name);
      }
      agent.tools.restrict?.([]);
    }
    if (agent.skills?.list) {
      for (const skill of [...agent.skills.list()]) {
        if (agent.skills.unregister) agent.skills.unregister(skill.name);
        else if (agent.skills.delete) agent.skills.delete(skill.name);
        prunedSkills.push(skill.name);
      }
    }
    return { prunedTools, prunedSkills, ownerUserId, skippedReason: 'account-inactive' };
  }

  const effective = repo.resolveEffectivePermissions(ownerUserId, config);
  const effectiveSbxEnabled =
    sandboxEnabled && effective.sandboxPolicy.executionMode !== 'disabled';
  const effectiveSbxReadonly = effective.sandboxPolicy.executionMode === 'readonly';

  // 1. Prune unauthorized / blacklisted tools
  if (agent.tools?.list) {
    const entries = [...agent.tools.list()];
    const keptNames: string[] = [];
    for (const tool of entries) {
      const decision = evaluateToolPermission(
        tool,
        ownerUserId,
        repo,
        effectiveSbxEnabled,
        effectiveSbxReadonly,
      );
      if (!decision.allowed) {
        if (agent.tools.unregister) agent.tools.unregister(tool.name);
        else if (agent.tools.delete) agent.tools.delete(tool.name);
        prunedTools.push(tool.name);
      } else {
        keptNames.push(tool.name);
      }
    }
    if (agent.tools.restrict) {
      agent.tools.restrict(keptNames);
    }
  }

  // 2. Prune unauthorized skills (normalizing `include:` prefixes on both sides!)
  if (agent.skills?.list) {
    const grantedNormPluginIds = new Set(
      effective.pluginGrants.map((g) => stripIncludePrefix(g.pluginId)),
    );
    for (const skill of [...agent.skills.list()]) {
      const allowed = skill.pluginId
        ? grantedNormPluginIds.has(stripIncludePrefix(skill.pluginId))
        : false;
      if (!allowed) {
        if (agent.skills.unregister) agent.skills.unregister(skill.name);
        else if (agent.skills.delete) agent.skills.delete(skill.name);
        prunedSkills.push(skill.name);
      }
    }
  }

  // 3. Lock sandbox policy away from `danger-full-access`
  if (agent.session?.append) {
    const safeMode =
      effectiveSbxEnabled && !effectiveSbxReadonly ? 'workspace-write' : 'read-only';
    try {
      agent.session.append('sandbox/mode', { mode: safeMode, source: 'delegation' });
    } catch {
      // Non-fatal if session log is read-only during replay
    }
  }

  // 4. Bind per-user container sandbox if enabled
  if (effectiveSbxEnabled && onBindSandbox) {
    await onBindSandbox(agent, ownerUserId);
  }

  if (prunedTools.length > 0 || prunedSkills.length > 0) {
    repo.writeAuditLog({
      userId: ownerUserId,
      action: 'agent.prune',
      target: sessionId,
      result: 'allow',
      meta: { prunedTools, prunedSkills, sandboxEnabled: effectiveSbxEnabled },
    });
  }

  return { prunedTools, prunedSkills, ownerUserId };
}
