import fs from 'node:fs';
import { validateUserId } from '../storage/paths.js';
import { detectPrlimit } from './process-runner.js';
import { resolveUserSandboxDirs, } from './provider.js';
import { scanUserStorageStats } from './storage-quota.js';
export class SandboxConcurrencyError extends Error {
    code = 'SANDBOX_CONCURRENCY_LIMIT';
    constructor(message) {
        super(message);
        this.name = 'SandboxConcurrencyError';
    }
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
    deps;
    telemetry = new Map();
    storageCache = new Map();
    activeGlobalCount = 0;
    constructor(deps) {
        this.deps = deps;
    }
    getOrCreateTelemetry(userId) {
        let entry = this.telemetry.get(userId);
        if (!entry) {
            entry = {
                activeControllers: new Set(),
                totalExecutions: 0,
                totalFailures: 0,
                totalTimeouts: 0,
                lastActiveAt: null,
            };
            this.telemetry.set(userId, entry);
        }
        return entry;
    }
    resolveUserDirs(userId, createVenv = false) {
        const { config, repo } = this.deps;
        const safeId = validateUserId(userId);
        const user = repo.getUserById(safeId);
        return resolveUserSandboxDirs({
            usersDir: config.usersDir,
            workspacesDir: config.workspacesDir,
            explicitWorkspacesDir: config.explicitWorkspacesDir,
            workspaceDirOverride: user?.workspacePath,
            createVenv,
        }, safeId);
    }
    resolveEffectivePolicy(userId) {
        return this.deps.repo.resolveEffectivePermissions(userId, this.deps.config).sandboxPolicy;
    }
    getUserStorage(userId, forceRefresh = false) {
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
    invalidateStorageCache(userId) {
        this.storageCache.delete(userId);
    }
    async resolveActiveProvider() {
        if (!this.deps.resolver) {
            throw new Error('sandbox: no sandbox resolver configured');
        }
        return this.deps.resolver.requireProvider();
    }
    getActiveProviderLabel() {
        if (!this.deps.config.sandboxEnabled)
            return 'disabled';
        const cached = this.deps.resolver?.getCachedName();
        return cached ?? 'unavailable';
    }
    /**
     * Execute a command inside the user's isolated sandbox under full policy,
     * concurrency, resource-limit, and live-cancellation orchestration.
     */
    async executeForUser(userId, execOpts, policyOverride) {
        const safeId = validateUserId(userId);
        const policy = policyOverride ?? this.resolveEffectivePolicy(safeId);
        if (policy.executionMode === 'disabled') {
            throw new Error('sandbox: 当前账号所属权限策略已禁用沙箱命令执行');
        }
        const telem = this.getOrCreateTelemetry(safeId);
        if (telem.activeControllers.size >= policy.maxConcurrentExecs) {
            throw new SandboxConcurrencyError(`sandbox: 当前用户并发执行的沙箱任务数已达上限 (${policy.maxConcurrentExecs})，请等待前序任务完成或终止后再试`);
        }
        if (this.activeGlobalCount >= this.deps.config.sandboxMaxConcurrentGlobal) {
            throw new SandboxConcurrencyError(`sandbox: 系统全局沙箱并发池已满 (${this.deps.config.sandboxMaxConcurrentGlobal})，请稍后重试`);
        }
        const provider = await this.resolveActiveProvider();
        // Link external caller signal + per-user kill switch into one combined AbortController
        const execController = new AbortController();
        const onExternalAbort = () => execController.abort();
        if (execOpts.signal) {
            if (execOpts.signal.aborted) {
                execController.abort();
            }
            else {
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
        const allowNetwork = execOpts.allowNetwork !== undefined
            ? execOpts.allowNetwork
            : policy.networkPolicy === 'allow' || policy.networkPolicy === 'restricted-proxy';
        const proxyUrl = policy.networkPolicy === 'restricted-proxy' ? policy.proxyUrl : undefined;
        const readOnlyWorkspace = execOpts.readOnlyWorkspace !== undefined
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
            if (res.timedOut)
                telem.totalTimeouts++;
            if (res.exitCode !== 0)
                telem.totalFailures++;
            if (!readOnlyWorkspace) {
                this.invalidateStorageCache(safeId);
            }
            return res;
        }
        catch (err) {
            telem.totalFailures++;
            throw err;
        }
        finally {
            execOpts.signal?.removeEventListener('abort', onExternalAbort);
            telem.activeControllers.delete(execController);
            this.activeGlobalCount = Math.max(0, this.activeGlobalCount - 1);
        }
    }
    /**
     * Immediately abort & SIGKILL all in-flight sandbox processes belonging to `userId`.
     */
    killUserProcesses(userId) {
        const telem = this.telemetry.get(userId);
        if (!telem || telem.activeControllers.size === 0)
            return 0;
        const controllers = [...telem.activeControllers];
        for (const ctrl of controllers) {
            try {
                ctrl.abort();
            }
            catch {
                // ignore
            }
        }
        return controllers.length;
    }
    killAllProcesses() {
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
    async cleanupUserSandbox(userId, mode = 'tmp_venv') {
        const safeId = validateUserId(userId);
        const killedProcesses = this.killUserProcesses(safeId);
        if (mode === 'kill') {
            return { killedProcesses };
        }
        const wipeWorkspace = mode === 'full_wipe';
        if (this.deps.legacyContainerManager) {
            await this.deps.legacyContainerManager.destroy(safeId, wipeWorkspace).catch(() => { });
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
    getUserStatus(userId, forceStorageScan = false) {
        const safeId = validateUserId(userId);
        const user = this.deps.repo.getUserById(safeId);
        const policy = this.resolveEffectivePolicy(safeId);
        const providerLabel = this.getActiveProviderLabel();
        const telem = this.telemetry.get(safeId);
        const storage = this.getUserStorage(safeId, forceStorageScan);
        const legacySnap = this.deps.legacyContainerManager?.getStatusSnapshot(safeId);
        const activeCount = telem?.activeControllers.size ?? 0;
        let state;
        if (policy.executionMode === 'disabled' || providerLabel === 'disabled') {
            state = 'disabled';
        }
        else if (providerLabel === 'unavailable') {
            state = 'unavailable';
        }
        else if (legacySnap) {
            state = activeCount > 0 ? 'running' : legacySnap.state === 'running' ? 'idle' : legacySnap.state === 'stopped' ? 'stopped' : 'idle';
        }
        else {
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
    listAllUserStatuses() {
        return this.deps.repo
            .listUsers()
            .filter((u) => u.role === 'user')
            .map((u) => this.getUserStatus(u.id));
    }
    getHostDiagnostics() {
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
//# sourceMappingURL=orchestrator.js.map