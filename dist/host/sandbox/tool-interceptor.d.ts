import type { EffectiveSandboxPolicy, ResolvedMultiuserConfig } from '../../shared/types.js';
import type { MultiuserRepository } from '../db/repository.js';
import type { DshAgentLike } from '../types/dsh-ambient.js';
import type { UserAttachmentMirror } from './attachment-mirror.js';
import type { ContainerExecHandle, ContainerExecHostProvider } from './exec-host.js';
import { type SandboxOrchestrator } from './orchestrator.js';
import { type SandboxProvider } from './provider.js';
import type { SandboxProviderResolver } from './resolver.js';
export interface DshToolExecutionInputLike {
    readonly name: string;
    readonly arguments: unknown;
    readonly agent?: DshAgentLike;
    readonly signal?: AbortSignal;
}
export type DshPreToolDecision = {
    readonly kind: 'allow';
} | {
    readonly kind: 'deny';
    readonly reason: string;
};
export interface DshToolExecutionResult {
    readonly isError: boolean;
    readonly value?: unknown;
    readonly error?: {
        readonly message: string;
        readonly code: string;
    };
    readonly content: Array<{
        readonly type: 'text';
        readonly text: string;
    }>;
}
/** Tools routed directly into the user's isolated sandbox (`bwrap` / `landlock` / optional container). */
export declare const SANDBOX_ROUTED_TOOLS: ReadonlySet<string>;
/**
 * Translate a model-supplied path into a strict container `/workspace/...` path.
 */
export declare function translatePathToContainer(rawPath: string | undefined, hostWorkspacePath: string): string;
/**
 * Translate a model-supplied path into a strict path inside `sandboxWsRoot`.
 */
export declare function translatePathForSandbox(rawPath: string | undefined, hostWorkspacePath: string, sandboxMountPath?: string): string;
/**
 * Execute a single tool call strictly inside the user's isolated sandbox.
 */
export declare function executeToolInSandbox(options: {
    name: string;
    args: unknown;
    hostWorkspacePath: string;
    userId?: string;
    provider?: SandboxProvider;
    orchestrator?: SandboxOrchestrator;
    policy?: EffectiveSandboxPolicy;
    handle?: ContainerExecHandle;
    attachmentMirror?: UserAttachmentMirror;
    signal?: AbortSignal;
}): Promise<DshToolExecutionResult>;
export interface SandboxToolGuardDeps {
    repo: MultiuserRepository;
    config: ResolvedMultiuserConfig;
    orchestrator?: SandboxOrchestrator;
    sandboxResolver?: SandboxProviderResolver;
    execHostProvider?: ContainerExecHostProvider;
    attachmentMirror?: UserAttachmentMirror;
    resolveOwnerByCwd?: (cwd: string | undefined) => string | undefined;
}
/**
 * Official DSH `tools/pre-execute` and `tools/execute` waterfall guards.
 */
export declare function createSandboxToolGuards(deps: SandboxToolGuardDeps): {
    preExecute: (exec: DshToolExecutionInputLike, next: () => Promise<DshPreToolDecision>) => Promise<DshPreToolDecision>;
    aroundExecute: (exec: DshToolExecutionInputLike, next: () => Promise<DshToolExecutionResult>) => Promise<DshToolExecutionResult>;
};
