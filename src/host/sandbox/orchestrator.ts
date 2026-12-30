import fs from 'node:fs';
import type {
  EffectiveSandboxPolicy,
  ResolvedMultiuserConfig,
  SandboxProviderName,
  UserDirectories,
  UserSandboxRuntimeStatus,
  UserStorageStats,
} from '../../shared/types.js';
import type { MultiuserRepository } from '../db/repository.js';
import { ensureUserDirectories, validateUserId } from '../storage/paths.js';
import type { UserSandboxManager } from './manager.js';
import { detectPrlimit } from './process-runner.js';
import {
  resolveUserSandboxDirs,
  type SandboxExecuteOptions,
  type SandboxExecuteResult,
  type SandboxProvider,
} from './provider.js';
import type { SandboxProviderResolver } from './resolver.js';
import { scanUserStorageStats } from './storage-quota.js';

export class SandboxConcurrencyError extends Error {
  readonly code = 'SANDBOX_CONCURRENCY_LIMIT';

  constructor(message: string) {
    super(message);
    this.name = 'SandboxConcurrencyError';
  }
}

interface UserTelemetry {
  activeControllers: Set<AbortController>;
  totalExecutions: number;
  totalFailures: number;
  totalTimeouts: number;
  lastActiveAt: number | null;
  lastCommandPreview?: string;
}

export interface HostSandboxDiagnostics {
  readonly sandboxEnabled: boolean;
  readonly configuredProvider: string;
  readonly activeProvider: SandboxProviderName | 'disabled' | 'unavailable';
  readonly prlimitAvailable: boolean;
  readonly allowUnsafeLocalExec: boolean;
  readonly activeGlobalExecutions: number;
  readonly maxGlobalExecutions: number;
  readonly trackedUsers: number;
  readonly totalDiskBytes: number;
}

const STORAGE_CACHE_TTL_MS = 5_000;

/**
 * Unified Multi-User Sandbox Orchestrator (`v0.2`):
 * - Resolves effective per-user / per-group `EffectiveSandboxPolicy`.
 * - Enforces per-user & global concurrency limits so no single user can exhaust host processes.
 * - Tracks live `AbortController`s per user for instant `SIGKILL` when a user is kicked/disabled/reset.
 * - Caches & refreshes per-user workspace/venv/tmp disk usage (`UserStorageStats`).
 * - Exposes unified `UserSandboxRuntimeStatus` & `HostSandboxDiagnostics` across `bwrap`, `landlock`, and containers.
 */
export class SandboxOrchestrator {
  private readonly telemetry = new Map<string, UserTelemetry>();
  private readonly storageCache = new Map<string, UserStorageStats>();
  private activeGlobalCount = 0;

  constructor(
    private readonly deps: {
      readonly config: ResolvedMultiuserConfig;
      readonly repo: MultiuserRepository;
      readonly resolver?: SandboxProviderResolver;
      readonly legacyContainerManager?: UserSandboxManager;
    },
  ) {}

  private getOrCreateTelemetry(userId: string): UserTelemetry {
    let entry = this.telemetry.get(userId);
    if (!entry) {
      entry = {
        activeControllers: new Set<AbortController>(),
        totalExecutions: 0,
        totalFailures: 0,
        totalTimeouts: 0,
        lastActiveAt: null,
      };
      this.telemetry.set(userId, entry);
    }
    return entry;
  }

  resolveUserDirs(userId: string, createVenv = false): UserDirectories {
    const { config, repo } = this.deps;
    const safeId = validateUserId(userId);
    const user = repo.getUserById(safeId);
    return resolveUserSandboxDirs(
      {
        usersDir: config.usersDir,
        workspacesDir: config.workspacesDir,
        explicitWorkspacesDir: config.explicitWorkspacesDir,
        workspaceDirOverride: user?.workspacePath,
        createVenv,
      },
      safeId,
    );
  }

  resolveEffectivePolicy(userId: string): EffectiveSandboxPolicy {
    return this.deps.repo.resolveEffectivePermissions(userId, this.deps.config).sandboxPolicy;
  }

  getUserStorage(userId: string, forceRefresh = false): UserStorageStats {
    const safeId = validateUserId(userId);
    const cached = this.storageCache.get(safeId);
    const now = Date.now();
    if (!forceRefresh && cached && now - cached.scannedAt < STORAGE_CACHE_TTL_MS) {
      return cached;
    }
    const dirs = this.resolveUserDirs(safeId, false);
    const fresh = scanUserStorageStats(dirs);
    this.storageCache.set(safeId, fresh);
    return fresh;
  }

  invalidateStorageCache(userId: string): void {
    this.storageCache.delete(userId);
  }

  async resolveActiveProvider(): Promise<SandboxProvider> {
    if (!this.deps.resolver) {
      throw new Error('sandbox: no sandbox resolver configured');
    }
    return this.deps.resolver.requireProvider();
  }

  getActiveProviderLabel(): SandboxProviderName | 'disabled' | 'unavailable' {
    if (!this.deps.config.sandboxEnabled) return 'disabled';
    const cached = this.deps.resolver?.getCachedName() as SandboxProviderName | undefined;
    return cached ?? 'unavailable';
  }

  /**
   * Execute a command inside the user's isolated sandbox under full policy,
   * concurrency, resource-limit, and live-cancellation orchestration.
   */
  async executeForUser(
    userId: string,
    execOpts: Omit<SandboxExecuteOptions, 'userId'>,
    policyOverride?: EffectiveSandboxPolicy,
  ): Promise<SandboxExecuteResult> {
    const safeId = validateUserId(userId);
    const policy = policyOverride ?? this.resolveEffectivePolicy(safeId);

    if (policy.executionMode === 'disabled') {
      throw new Error('sandbox: 当前账号所属权限策略已禁用沙箱命令执行');
    }

    const telem = this.getOrCreateTelemetry(safeId);
    if (telem.activeControllers.size >= policy.maxConcurrentExecs) {
      throw new SandboxConcurrencyError(
        `sandbox: 当前用户并发执行的沙箱任务数已达上限 (${policy.maxConcurrentExecs})，请等待前序任务完成或终止后再试`,
      );
    }
    if (this.activeGlobalCount >= this.deps.config.sandboxMaxConcurrentGlobal) {
      throw new SandboxConcurrencyError(
        `sandbox: 系统全局沙箱并发池已满 (${this.deps.config.sandboxMaxConcurrentGlobal})，请稍后重试`,
      );
    }

    const provider = await this.resolveActiveProvider();

    // Link external caller signal + per-user kill switch into one combined AbortController
    const execController = new AbortController();
    const onExternalAbort = (): void => execController.abort();
    if (execOpts.signal) {
      if (execOpts.signal.aborted) {
        execController.abort();
      } else {
        execOpts.signal.addEventListener('abort', onExternalAbort, { once: true });
      }
    }

    telem.activeControllers.add(execController);
    this.activeGlobalCount++;
    telem.totalExecutions++;
    telem.lastActiveAt = Date.now();
    const previewSrc = execOpts.command ?? (execOpts.argv ? execOpts.argv.join(' ') : '');
    if (previewSrc) {
      telem.lastCommandPreview = previewSrc.slice(0, 120);
    }

    const allowNetwork =
      execOpts.allowNetwork !== undefined
        ? execOpts.allowNetwork
        : policy.networkPolicy === 'allow' || policy.networkPolicy === 'restricted-proxy';
    const proxyUrl =
      policy.networkPolicy === 'restricted-proxy' ? policy.proxyUrl : undefined;
    const readOnlyWorkspace =
      execOpts.readOnlyWorkspace !== undefined
        ? execOpts.readOnlyWorkspace
        : policy.executionMode === 'readonly';

    const user = this.deps.repo.getUserById(safeId);
    const workspaceDirOverride = execOpts.workspaceDirOverride ?? user?.workspacePath;

    try {
      const res = await provider.execute({
        ...execOpts,
        userId: safeId,
        workspaceDirOverride,
        allowNetwork,
        proxyUrl,
        readOnlyWorkspace,
        timeoutMs: Math.min(execOpts.timeoutMs ?? policy.timeoutMs, policy.timeoutMs),
        maxOutputBytes: execOpts.maxOutputBytes ?? policy.maxOutputBytes,
        resourceLimits: {
          memoryLimitBytes: policy.memoryLimitBytes,
          maxProcs: policy.maxProcs,
          cpuLimitSec: policy.cpuLimitSec,
          maxSingleFileBytes: policy.maxSingleFileBytes,
          maxOpenFiles: 256,
        },
        signal: execController.signal,
      });
      if (res.timedOut) telem.totalTimeouts++;
      if (res.exitCode !== 0) telem.totalFailures++;
      if (!readOnlyWorkspace) {
        this.invalidateStorageCache(safeId);
      }
      return res;
    } catch (err) {
      telem.totalFailures++;
      throw err;
    } finally {
      execOpts.signal?.removeEventListener('abort', onExternalAbort);
      telem.activeControllers.delete(execController);
      this.activeGlobalCount = Math.max(0, this.activeGlobalCount - 1);
    }
  }

  /**
   * Immediately abort & SIGKILL all in-flight sandbox processes belonging to `userId`.
   */
  killUserProcesses(userId: string): number {
    const telem = this.telemetry.get(userId);
    if (!telem || telem.activeControllers.size === 0) return 0;
    const controllers = [...telem.activeControllers];
    for (const ctrl of controllers) {
      try {
        ctrl.abort();
      } catch {
        // ignore
      }
    }
    return controllers.length;
  }

  killAllProcesses(): number {
    let killed = 0;
    for (const uid of this.telemetry.keys()) {
      killed += this.killUserProcesses(uid);
    }
    return killed;
  }

  /**
   * Clean up / reset a user's sandbox environment:
   * - `'kill'`: abort active processes only
   * - `'tmp_venv'`: abort processes + wipe `tmp/` & `venv/` (and container if legacy docker/podman)
   * - `'full_wipe'`: abort processes + wipe `tmp/`, `venv/`, and `workspace/`
   */
  async cleanupUserSandbox(
    userId: string,
    mode: 'kill' | 'tmp_venv' | 'full_wipe' = 'tmp_venv',
  ): Promise<{ killedProcesses: number }> {
    const safeId = validateUserId(userId);
    const killedProcesses = this.killUserProcesses(safeId);
    if (mode === 'kill') {
      return { killedProcesses };
    }

    const wipeWorkspace = mode === 'full_wipe';
    if (this.deps.legacyContainerManager) {
      await this.deps.legacyContainerManager.destroy(safeId, wipeWorkspace).catch(() => {});
    }

    const dirs = this.resolveUserDirs(safeId, false);
    if (fs.existsSync(dirs.tmpDir)) {
      fs.rmSync(dirs.tmpDir, { recursive: true, force: true });
    }
    if (fs.existsSync(dirs.venvDir)) {
      fs.rmSync(dirs.venvDir, { recursive: true, force: true });
    }
    if (wipeWorkspace && fs.existsSync(dirs.workspaceDir)) {
      fs.rmSync(dirs.workspaceDir, { recursive: true, force: true });
    }

    // Re-ensure clean 0700 isolated directory tree (honoring legacy workspacePath if set)
    this.resolveUserDirs(safeId, false);
    this.invalidateStorageCache(safeId);
    return { killedProcesses };
  }

  getUserStatus(userId: string, forceStorageScan = false): UserSandboxRuntimeStatus {
    const safeId = validateUserId(userId);
    const user = this.deps.repo.getUserById(safeId);
    const policy = this.resolveEffectivePolicy(safeId);
    const providerLabel = this.getActiveProviderLabel();
    const telem = this.telemetry.get(safeId);
    const storage = this.getUserStorage(safeId, forceStorageScan);
    const legacySnap = this.deps.legacyContainerManager?.getStatusSnapshot(safeId);

    const activeCount = telem?.activeControllers.size ?? 0;
    let state: UserSandboxRuntimeStatus['state'];
    if (policy.executionMode === 'disabled' || providerLabel === 'disabled') {
      state = 'disabled';
    } else if (providerLabel === 'unavailable') {
      state = 'unavailable';
    } else if (legacySnap) {
      state = activeCount > 0 ? 'running' : legacySnap.state === 'running' ? 'idle' : legacySnap.state === 'stopped' ? 'stopped' : 'idle';
    } else {
      state = activeCount > 0 ? 'running' : 'idle';
    }

    return {
      userId: safeId,
      provider: policy.executionMode === 'disabled' ? 'disabled' : providerLabel,
      state,
      containerName: legacySnap?.containerName,
      workspacePath: user?.workspacePath ?? this.resolveUserDirs(safeId, false).workspaceDir,
      activeExecutions: activeCount,
      totalExecutions: telem?.totalExecutions ?? 0,
      totalFailures: telem?.totalFailures ?? 0,
      totalTimeouts: telem?.totalTimeouts ?? 0,
      lastActiveAt: telem?.lastActiveAt ?? legacySnap?.lastActiveAt ?? null,
      lastCommandPreview: telem?.lastCommandPreview,
      policy,
      storage,
    };
  }

  listAllUserStatuses(): UserSandboxRuntimeStatus[] {
    return this.deps.repo
      .listUsers()
      .filter((u) => u.role === 'user')
      .map((u) => this.getUserStatus(u.id));
  }

  getHostDiagnostics(): HostSandboxDiagnostics {
    const statuses = this.listAllUserStatuses();
    const totalDiskBytes = statuses.reduce((acc, s) => acc + s.storage.totalBytes, 0);
    return {
      sandboxEnabled: this.deps.config.sandboxEnabled,
      configuredProvider: this.deps.config.sandboxProvider,
      activeProvider: this.getActiveProviderLabel(),
      prlimitAvailable: detectPrlimit(),
      allowUnsafeLocalExec: this.deps.config.allowUnsafeLocalExec,
      activeGlobalExecutions: this.activeGlobalCount,
      maxGlobalExecutions: this.deps.config.sandboxMaxConcurrentGlobal,
      trackedUsers: statuses.length,
      totalDiskBytes,
    };
  }
}
