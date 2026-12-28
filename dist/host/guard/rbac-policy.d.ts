import type { MultiuserRepository } from '../db/repository.js';
import type { DshRemoteAccessDecision, DshRemoteAccessPolicy } from '../types/dsh-ambient.js';
import type { QuotaGuard } from './quota-guard.js';
import type { UserWorkspaceService } from './workspace-service.js';
/** Safe read-only metadata actions allowed even inside otherwise restricted namespaces. */
export declare const ALLOWED_METADATA_ACTIONS: ReadonlySet<string>;
/**
 * Namespaces completely forbidden for regular (`dsh-user`) peers (except ALLOWED_METADATA_ACTIONS).
 *
 * Security boundary: regular members are strictly prohibited from installing third-party
 * plugins or modifying shared host MCP configurations, because host-loaded plugins and
 * shared MCP servers execute outside the per-user subprocess sandbox (`bwrap` / `landlock`).
 */
export declare const BLOCKED_NAMESPACES_FOR_USER: readonly string[];
/** Specific RPC actions forbidden for regular users even inside otherwise allowed namespaces. */
export declare const BLOCKED_ACTIONS_FOR_USER: ReadonlySet<string>;
/**
 * Verified baseline global actions required for DSH 0.3.x – 0.4.0-rc.1 Web UI
 * to boot cleanly for regular (`dsh-user`) peers.
 */
export declare const GLOBAL_USER_ACTIONS: readonly string[];
/**
 * Baseline actions & forwarded events allowed on a session owned by the user
 * (verified against `sessions_acl`). Covers full chat streaming, attachments,
 * interactive questions, goals, background jobs, confined workspace file
 * previews, and live status events.
 */
export declare const OWNED_SESSION_ACTIONS: readonly string[];
/**
 * Actions allowed on a regular user's own default cloud/sandbox workspace.
 * Explicitly EXCLUDES `workspace/create`, `workspace/delete`, `workspace/rename`,
 * `workspace/initializeDefault`, and `directoryPicker/*` so users cannot mount
 * arbitrary host directories.
 */
export declare const OWNED_WORKSPACE_ACTIONS: readonly string[];
/**
 * Strictly confine DSH 0.4.0-rc.1 `workspaceFiles/*` and `officeKit/render` RPC
 * calls to the user's own sandbox workspace. Upstream `dsh-api-workspace-files`
 * only checks that single-file paths are absolute, NOT that they stay inside
 * the session's workspace root.
 */
export declare function validateWorkspaceFileRpcArgs(action: string, args: Readonly<Record<string, unknown>> | undefined, userWorkspacePath: string): DshRemoteAccessDecision;
/**
 * Native DSH 0.3.x – 0.4.0-rc.1 `remoteAccess.registerPolicy('dsh-user', ...)` implementation.
 * Fail-closed: any action not explicitly granted by a binding is denied.
 */
export declare function createMultiuserRemoteAccessPolicy(repo: MultiuserRepository, quotaGuard: QuotaGuard, workspaceService?: UserWorkspaceService): DshRemoteAccessPolicy;
