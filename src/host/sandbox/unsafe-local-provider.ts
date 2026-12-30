import fs from 'node:fs';
import path from 'node:path';
import type { ResolvedMultiuserConfig, UserDirectories } from '../../shared/types.js';
import { resolveSafeUserPath, validateUserId } from '../storage/paths.js';
import { buildLandlockEnv } from './landlock-provider.js';
import { spawnWithLimits } from './process-runner.js';
import {
  resolveExecutionArgv,
  resolveUserSandboxDirs,
  type SandboxExecuteOptions,
  type SandboxExecuteResult,
  type SandboxProvider,
} from './provider.js';
import { commandNeedsPythonVenv, ensureUserPythonVenv } from './venv.js';

/**
 * Dev-only unsafe local execution provider.
 * Available ONLY when `ALLOW_UNSAFE_LOCAL_EXEC=true` is explicitly set.
 * Still enforces `userId` validation, scrubbed environment, per-user venv/cwd/tmp,
 * hard timeouts, process-group kill, and output byte truncation — but provides
 * NO kernel/namespace filesystem or network isolation.
 */
export class UnsafeLocalSandboxProvider implements SandboxProvider {
  readonly name = 'unsafe-local' as const;
  readonly workspaceMountPath = undefined;

  constructor(
    private readonly options: {
      readonly allowUnsafeLocalExec: boolean;
      readonly usersDir: string;
      readonly workspacesDir?: string;
      readonly explicitWorkspacesDir?: boolean;
      readonly defaultTimeoutMs?: number;
      readonly defaultMaxOutputBytes?: number;
    },
  ) {}

  static fromConfig(config: ResolvedMultiuserConfig): UnsafeLocalSandboxProvider {
    return new UnsafeLocalSandboxProvider({
      allowUnsafeLocalExec: config.allowUnsafeLocalExec,
      usersDir: config.usersDir,
      workspacesDir: config.workspacesDir,
      explicitWorkspacesDir: config.explicitWorkspacesDir,
      defaultTimeoutMs: config.sandboxTimeoutMs,
      defaultMaxOutputBytes: config.sandboxMaxOutputBytes,
    });
  }

  async isAvailable(): Promise<boolean> {
    return this.options.allowUnsafeLocalExec === true;
  }

  private resolveSafeCwd(
    rawCwd: string | undefined,
    dirs: UserDirectories,
    safeUserId: string,
    useCustomWorkspace = false,
  ): string {
    if (!rawCwd || !rawCwd.trim()) return dirs.workspaceDir;
    const trimmed = rawCwd.trim();
    const wsReal = fs.realpathSync(dirs.workspaceDir);
    if (trimmed === dirs.workspaceDir || trimmed === wsReal || trimmed === '/workspace') {
      return wsReal;
    }
    const wsResolved = path.resolve(dirs.workspaceDir);
    let rel: string | undefined;
    if (trimmed.startsWith('/workspace/')) {
      rel = trimmed.slice('/workspace/'.length);
    } else if (path.isAbsolute(trimmed)) {
      const norm = path.resolve(trimmed);
      for (const prefix of new Set([wsReal, wsResolved])) {
        if (norm === prefix) return wsReal;
        if (norm.startsWith(prefix + path.sep)) {
          rel = path.relative(prefix, norm);
          break;
        }
      }
      if (rel === undefined) {
        throw new Error(
          `sandbox: access denied outside workspace (${rawCwd}); only paths under your isolated workspace (${wsReal}) are accessible`,
        );
      }
    } else {
      rel = trimmed;
    }
    if (useCustomWorkspace) {
      const candidate = path.resolve(wsReal, rel);
      if (candidate !== wsReal && !candidate.startsWith(wsReal + path.sep)) {
        throw new Error(`sandbox: path traversal denied (${rawCwd})`);
      }
      if (fs.existsSync(candidate)) {
        const real = fs.realpathSync(candidate);
        if (real !== wsReal && !real.startsWith(wsReal + path.sep)) {
          throw new Error(`sandbox: symlink escape denied (${rawCwd})`);
        }
        return real;
      }
      let ancestor = path.dirname(candidate);
      const suffix: string[] = [path.basename(candidate)];
      while (!fs.existsSync(ancestor)) {
        const parent = path.dirname(ancestor);
        if (parent === ancestor) break;
        suffix.push(path.basename(ancestor));
        ancestor = parent;
      }
      if (fs.existsSync(ancestor)) {
        const ancestorReal = fs.realpathSync(ancestor);
        if (ancestorReal !== wsReal && !ancestorReal.startsWith(wsReal + path.sep)) {
          throw new Error(`sandbox: symlink escape denied (${rawCwd})`);
        }
        const finalPath = path.resolve(ancestorReal, ...suffix.reverse());
        if (finalPath !== wsReal && !finalPath.startsWith(wsReal + path.sep)) {
          throw new Error(`sandbox: path traversal denied (${rawCwd})`);
        }
        return finalPath;
      }
      return candidate;
    }
    return resolveSafeUserPath(this.options.usersDir, safeUserId, rel, 'workspace');
  }

  async execute(execOptions: SandboxExecuteOptions): Promise<SandboxExecuteResult> {
    if (!this.options.allowUnsafeLocalExec) {
      throw new Error('sandbox: UnsafeLocalSandboxProvider requires ALLOW_UNSAFE_LOCAL_EXEC=true');
    }
    const safeUserId = validateUserId(execOptions.userId);
    const argv = resolveExecutionArgv(execOptions);
    const dirs = resolveUserSandboxDirs(
      {
        usersDir: this.options.usersDir,
        workspacesDir: this.options.workspacesDir,
        explicitWorkspacesDir: this.options.explicitWorkspacesDir,
        workspaceDirOverride: execOptions.workspaceDirOverride,
        createVenv: true,
      },
      safeUserId,
    );

    if (execOptions.ensurePythonVenv === true || commandNeedsPythonVenv(execOptions.command, execOptions.argv)) {
      await ensureUserPythonVenv(this.options.usersDir, safeUserId, { venvDirOverride: dirs.venvDir });
    }

    const useCustomWorkspace = Boolean(
      this.options.explicitWorkspacesDir || (execOptions.workspaceDirOverride && execOptions.workspaceDirOverride.trim() !== ''),
    );
    const cwd = this.resolveSafeCwd(execOptions.cwd, dirs, safeUserId, useCustomWorkspace);
    const env = buildLandlockEnv(dirs, execOptions.extraEnv);
    const res = await spawnWithLimits({
      binary: argv[0]!,
      args: argv.slice(1),
      env,
      cwd,
      stdin: execOptions.stdin,
      timeoutMs: execOptions.timeoutMs ?? this.options.defaultTimeoutMs ?? 30_000,
      maxOutputBytes: execOptions.maxOutputBytes ?? this.options.defaultMaxOutputBytes ?? 512 * 1024,
      signal: execOptions.signal,
    });

    return {
      ...res,
      provider: this.name,
    };
  }
}
