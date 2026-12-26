import type { EffectiveSandboxPolicy, ResolvedMultiuserConfig, SandboxProviderName, UserDirectories, UserSandboxRuntimeStatus, UserStorageStats } from '../../shared/types.js';
import type { MultiuserRepository } from '../db/repository.js';
import type { UserSandboxManager } from './manager.js';
import { type SandboxExecuteOptions, type SandboxExecuteResult, type SandboxProvider } from './provider.js';
import type { SandboxProviderResolver } from './resolver.js';
export declare class SandboxConcurrencyError extends Error {
    readonly code = "SANDBOX_CONCURRENCY_LIMIT";
    constructor(message: string);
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
/**
 * Unified Multi-User Sandbox Orchestrator (`v0.2`):
 * - Resolves effective per-user / per-group `EffectiveSandboxPolicy`.
 * - Enforces per-user & global concurrency limits so no single user can exhaust host processes.
 * - Tracks live `AbortController`s per user for instant `SIGKILL` when a user is kicked/disabled/reset.
 * - Caches & refreshes per-user workspace/venv/tmp disk usage (`UserStorageStats`).
 * - Exposes unified `UserSandboxRuntimeStatus` & `HostSandboxDiagnostics` across `bwrap`, `landlock`, and containers.
 */
export declare class SandboxOrchestrator {
    private readonly deps;
    private readonly telemetry;
    private readonly storageCache;
    private activeGlobalCount;
    constructor(deps: {
        readonly config: ResolvedMultiuserConfig;
        readonly repo: MultiuserRepository;
        readonly resolver?: SandboxProviderResolver;
        readonly legacyContainerManager?: UserSandboxManager;
    });
    private getOrCreateTelemetry;
    resolveUserDirs(userId: string, createVenv?: boolean): UserDirectories;
    resolveEffectivePolicy(userId: string): EffectiveSandboxPolicy;
    getUserStorage(userId: string, forceRefresh?: boolean): UserStorageStats;
    invalidateStorageCache(userId: string): void;
    resolveActiveProvider(): Promise<SandboxProvider>;
    getActiveProviderLabel(): SandboxProviderName | 'disabled' | 'unavailable';
    /**
     * Execute a command inside the user's isolated sandbox under full policy,
     * concurrency, resource-limit, and live-cancellation orchestration.
     */
    executeForUser(userId: string, execOpts: Omit<SandboxExecuteOptions, 'userId'>, policyOverride?: EffectiveSandboxPolicy): Promise<SandboxExecuteResult>;
    /**
     * Immediately abort & SIGKILL all in-flight sandbox processes belonging to `userId`.
     */
    killUserProcesses(userId: string): number;
    killAllProcesses(): number;
    /**
     * Clean up / reset a user's sandbox environment:
     * - `'kill'`: abort active processes only
     * - `'tmp_venv'`: abort processes + wipe `tmp/` & `venv/` (and container if legacy docker/podman)
     * - `'full_wipe'`: abort processes + wipe `tmp/`, `venv/`, and `workspace/`
     */
    cleanupUserSandbox(userId: string, mode?: 'kill' | 'tmp_venv' | 'full_wipe'): Promise<{
        killedProcesses: number;
    }>;
    getUserStatus(userId: string, forceStorageScan?: boolean): UserSandboxRuntimeStatus;
    listAllUserStatuses(): UserSandboxRuntimeStatus[];
    getHostDiagnostics(): HostSandboxDiagnostics;
}
