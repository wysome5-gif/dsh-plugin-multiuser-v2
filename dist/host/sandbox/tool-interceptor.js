import fs from 'node:fs';
import path from 'node:path';
import { HOST_EXEC_TOOLS, MANDATORY_DENY_TOOLS, evaluateToolPermission, } from '../guard/agent-guard.js';
import { SandboxConcurrencyError } from './orchestrator.js';
import { SandboxUnavailableError, } from './provider.js';
import { SandboxDiskQuotaError, readSafeWorkspaceFile, writeSafeWorkspaceFile, } from './storage-quota.js';
/** Tools routed directly into the user's isolated sandbox (`bwrap` / `landlock` / optional container). */
export const SANDBOX_ROUTED_TOOLS = new Set([
    'bash',
    'sh',
    'shell',
    'exec',
    'pwsh',
    'powershell',
    'terminal',
    'read',
    'fs_read',
    'write',
    'fs_write',
    'edit',
    'fs_edit',
    'apply_patch',
    'glob',
    'grep',
    'ls',
]);
const MUTATING_FS_TOOLS = new Set([
    'write',
    'fs_write',
    'edit',
    'fs_edit',
    'apply_patch',
]);
function isRecord(v) {
    return typeof v === 'object' && v !== null && !Array.isArray(v);
}
function safeRealpath(p) {
    try {
        return fs.realpathSync(p);
    }
    catch {
        return path.resolve(p);
    }
}
/**
 * Translate a model-supplied path into a strict container `/workspace/...` path.
 */
export function translatePathToContainer(rawPath, hostWorkspacePath) {
    if (!rawPath || !rawPath.trim())
        return '/workspace';
    const trimmed = rawPath.trim();
    if (trimmed.includes('\0')) {
        throw new Error('sandbox: invalid path containing NUL byte');
    }
    const hostWs = path.resolve(hostWorkspacePath);
    const hostWsReal = safeRealpath(hostWs);
    for (const prefix of new Set([hostWs, hostWsReal])) {
        if (trimmed === prefix)
            return '/workspace';
        if (trimmed.startsWith(prefix + path.sep)) {
            const rel = trimmed.slice(prefix.length + 1).split(path.sep).join('/');
            const norm = path.posix.normalize(`/workspace/${rel}`);
            if (norm !== '/workspace' && !norm.startsWith('/workspace/')) {
                throw new Error(`sandbox: access denied outside /workspace (${rawPath})`);
            }
            return norm;
        }
    }
    const candidate = trimmed.startsWith('/')
        ? path.posix.normalize(trimmed)
        : path.posix.normalize(`/workspace/${trimmed}`);
    if (candidate !== '/workspace' && !candidate.startsWith('/workspace/')) {
        throw new Error(`sandbox: access denied outside /workspace (${rawPath})`);
    }
    return candidate;
}
/**
 * Translate a model-supplied path into a strict path inside `sandboxWsRoot`.
 */
export function translatePathForSandbox(rawPath, hostWorkspacePath, sandboxMountPath) {
    if (sandboxMountPath === '/workspace') {
        return translatePathToContainer(rawPath, hostWorkspacePath);
    }
    const root = safeRealpath(hostWorkspacePath);
    if (!rawPath || !rawPath.trim())
        return root;
    const trimmed = rawPath.trim();
    if (trimmed.includes('\0')) {
        throw new Error('sandbox: invalid path containing NUL byte');
    }
    if (trimmed === '/workspace')
        return root;
    if (trimmed.startsWith('/workspace/')) {
        const rel = trimmed.slice('/workspace/'.length);
        const norm = path.resolve(root, rel);
        if (norm !== root && !norm.startsWith(root + path.sep)) {
            throw new Error(`sandbox: access denied outside workspace (${rawPath})`);
        }
        return norm;
    }
    const hostWs = path.resolve(hostWorkspacePath);
    for (const prefix of new Set([hostWs, root])) {
        if (trimmed === prefix)
            return root;
        if (trimmed.startsWith(prefix + path.sep)) {
            const rel = trimmed.slice(prefix.length + 1);
            const norm = path.resolve(root, rel);
            if (norm !== root && !norm.startsWith(root + path.sep)) {
                throw new Error(`sandbox: access denied outside workspace (${rawPath})`);
            }
            return norm;
        }
    }
    const candidate = path.isAbsolute(trimmed) ? path.resolve(trimmed) : path.resolve(root, trimmed);
    if (candidate !== root && !candidate.startsWith(root + path.sep)) {
        throw new Error(`sandbox: access denied outside workspace (${rawPath})`);
    }
    return candidate;
}
function rewriteHostWorkspaceInCommand(cmd, hostWorkspacePath, sandboxMountPath) {
    if (!sandboxMountPath)
        return cmd;
    const hostWs = path.resolve(hostWorkspacePath);
    const hostWsReal = safeRealpath(hostWs);
    let out = cmd;
    for (const prefix of [...new Set([hostWsReal, hostWs])].sort((a, b) => b.length - a.length)) {
        if (prefix && prefix !== sandboxMountPath && out.includes(prefix)) {
            out = out.replaceAll(prefix, sandboxMountPath);
        }
    }
    return out;
}
function okResult(text, value) {
    const val = value ?? text;
    return {
        isError: false,
        value: val,
        content: [{ type: 'text', text }],
    };
}
function errResult(message, code = 'SANDBOX_ERROR') {
    return {
        isError: true,
        error: { message, code },
        content: [{ type: 'text', text: message }],
    };
}
function shellQuote(arg) {
    return `'${arg.replaceAll("'", "'\\''")}'`;
}
function createProviderExecutor(options) {
    const { provider, userId, hostWorkspacePath, orchestrator, policy } = options;
    const sandboxMountPath = provider.workspaceMountPath;
    const sandboxWsRoot = sandboxMountPath ?? safeRealpath(hostWorkspacePath);
    const isContainerRuntime = provider.name === 'docker' || provider.name === 'podman';
    const useDirectHostFs = !isContainerRuntime && fs.existsSync(hostWorkspacePath);
    const checkReadScript = 'rp=$(realpath -- "$2") || exit 1; case "$rp" in "$1"|"$1"/*) cat -- "$rp" ;; *) echo "symlink escape denied" >&2; exit 43 ;; esac';
    const checkWriteScript = 'mkdir -p -- "$2" && rp=$(realpath -- "$2") || exit 1; case "$rp" in "$1"|"$1"/*) cat > "$rp/$3" ;; *) echo "symlink escape denied" >&2; exit 43 ;; esac';
    const runExec = async (execInput) => {
        if (orchestrator) {
            return orchestrator.executeForUser(userId, {
                command: execInput.command,
                argv: execInput.argv,
                cwd: execInput.cwd ?? sandboxWsRoot,
                stdin: execInput.stdin,
                timeoutMs: execInput.timeoutMs,
                signal: execInput.signal,
            }, policy);
        }
        return provider.execute({
            userId,
            command: execInput.command,
            argv: execInput.argv,
            cwd: execInput.cwd ?? sandboxWsRoot,
            stdin: execInput.stdin,
            timeoutMs: execInput.timeoutMs,
            signal: execInput.signal,
        });
    };
    return {
        label: provider.name,
        sandboxMountPath,
        sandboxWsRoot,
        async execCommand(cmd, opts = {}) {
            const res = await runExec({
                command: cmd,
                cwd: opts.cwd ?? sandboxWsRoot,
                timeoutMs: opts.timeoutMs,
                signal: opts.signal,
            });
            return {
                exitCode: res.exitCode,
                signal: res.signal,
                stdout: res.stdout,
                stderr: res.stderr,
                timedOut: res.timedOut,
                aborted: res.aborted,
                truncatedStdout: res.truncatedStdout,
                truncatedStderr: res.truncatedStderr,
            };
        },
        async readFile(targetPath) {
            if (useDirectHostFs) {
                return readSafeWorkspaceFile(hostWorkspacePath, targetPath);
            }
            const res = await runExec({
                argv: ['/bin/sh', '-c', checkReadScript, '--', sandboxWsRoot, targetPath],
                cwd: sandboxWsRoot,
            });
            if (res.exitCode !== 0) {
                throw new Error(res.stderr.trim() || `sandbox: readFile failed (${res.exitCode})`);
            }
            if (res.truncatedStdout) {
                throw new Error(`sandbox: file "${targetPath}" exceeds output buffer cap and cannot be read/edited whole in memory`);
            }
            return res.stdout;
        },
        async writeFile(targetPath, content) {
            if (useDirectHostFs) {
                const currentStats = orchestrator ? orchestrator.getUserStorage(userId) : undefined;
                writeSafeWorkspaceFile({
                    hostWorkspaceDir: hostWorkspacePath,
                    targetPath,
                    content,
                    currentStats,
                    maxDiskBytes: policy?.maxDiskBytes,
                });
                orchestrator?.invalidateStorageCache(userId);
                return;
            }
            if (orchestrator && policy && policy.maxDiskBytes > 0) {
                const stats = orchestrator.getUserStorage(userId);
                const bytes = Buffer.byteLength(content, 'utf8');
                if (stats.totalBytes + bytes > policy.maxDiskBytes) {
                    throw new SandboxDiskQuotaError(stats.totalBytes, policy.maxDiskBytes, bytes);
                }
            }
            const dir = path.posix.dirname(targetPath);
            const base = path.posix.basename(targetPath);
            const res = await runExec({
                argv: ['/bin/sh', '-c', checkWriteScript, '--', sandboxWsRoot, dir, base],
                cwd: sandboxWsRoot,
                stdin: content,
            });
            if (res.exitCode !== 0) {
                throw new Error(res.stderr.trim() || `sandbox: writeFile failed (${res.exitCode})`);
            }
            orchestrator?.invalidateStorageCache(userId);
        },
    };
}
function createLegacyHandleExecutor(handle) {
    return {
        label: handle.containerName,
        sandboxMountPath: '/workspace',
        sandboxWsRoot: '/workspace',
        async execCommand(cmd, opts = {}) {
            const res = await handle.execCommand(cmd, {
                cwd: opts.cwd,
                timeoutMs: opts.timeoutMs,
                signal: opts.signal,
            });
            return {
                exitCode: res.exitCode,
                signal: null,
                stdout: res.stdout,
                stderr: res.stderr,
                timedOut: false,
                aborted: false,
                truncatedStdout: false,
                truncatedStderr: false,
            };
        },
        readFile: (p) => handle.readFile(p),
        writeFile: (p, c) => handle.writeFile(p, c),
    };
}
/**
 * Execute a single tool call strictly inside the user's isolated sandbox.
 */
export async function executeToolInSandbox(options) {
    const { name, args, hostWorkspacePath, signal, policy } = options;
    if (policy?.executionMode === 'disabled') {
        return errResult('sandbox: 当前用户策略已禁用沙箱执行能力', 'SANDBOX_DISABLED_BY_POLICY');
    }
    if (policy?.executionMode === 'readonly' && MUTATING_FS_TOOLS.has(name)) {
        return errResult(`sandbox: 当前用户处于只读沙箱策略 (readonly)，禁止执行文件写入或编辑工具 "${name}"`, 'SANDBOX_READONLY_POLICY');
    }
    const executor = options.provider
        ? createProviderExecutor({
            provider: options.provider,
            userId: options.userId ?? 'unknown',
            hostWorkspacePath,
            orchestrator: options.orchestrator,
            policy,
        })
        : options.handle
            ? createLegacyHandleExecutor(options.handle)
            : undefined;
    if (!executor) {
        return errResult('sandbox: no sandbox executor configured', 'SANDBOX_UNAVAILABLE');
    }
    const rec = isRecord(args) ? args : {};
    try {
        // ---- Shell execution tools ----
        if (name === 'bash' || name === 'sh' || name === 'shell' || name === 'exec' || name === 'pwsh' || name === 'powershell') {
            const rawCmd = typeof rec.command === 'string' ? rec.command : typeof rec.cmd === 'string' ? rec.cmd : '';
            if (!rawCmd.trim())
                return errResult('sandbox: empty command', 'INVALID_ARGS');
            if (rec.run_in_background === true) {
                return errResult('sandbox: run_in_background is not supported in sandbox mode yet', 'SANDBOX_UNSUPPORTED');
            }
            const rawWorkdir = typeof rec.workdir === 'string' ? rec.workdir : typeof rec.cwd === 'string' ? rec.cwd : undefined;
            const cwd = rawWorkdir
                ? translatePathForSandbox(rawWorkdir, hostWorkspacePath, executor.sandboxMountPath)
                : executor.sandboxWsRoot;
            const cmd = rewriteHostWorkspaceInCommand(rawCmd, hostWorkspacePath, executor.sandboxMountPath);
            const maxTimeout = policy?.timeoutMs ?? 300_000;
            const defaultTimeout = policy?.timeoutMs ?? 30_000;
            const timeoutMs = typeof rec.timeoutMs === 'number' && Number.isFinite(rec.timeoutMs) && rec.timeoutMs > 0
                ? Math.min(rec.timeoutMs, maxTimeout)
                : defaultTimeout;
            const res = await executor.execCommand(cmd, { cwd, timeoutMs, signal });
            const parts = [`[sandbox:${executor.label} cwd=${cwd} exit=${res.exitCode}${res.timedOut ? ' timedOut' : ''}]`];
            if (res.stdout)
                parts.push(res.stdout.replace(/\n$/, ''));
            if (res.stderr)
                parts.push(`[stderr]\n${res.stderr.replace(/\n$/, '')}`);
            const combined = parts.join('\n');
            return okResult(combined, {
                kind: 'foreground',
                cwd,
                exitCode: Number.isInteger(res.exitCode) ? res.exitCode : 1,
                signal: res.signal,
                timedOut: res.timedOut,
                aborted: res.aborted,
                timeoutMs,
                stdout: { text: res.stdout, truncated: res.truncatedStdout },
                stderr: { text: res.stderr, truncated: res.truncatedStderr },
            });
        }
        // ---- File Read ----
        if (name === 'read' || name === 'fs_read') {
            const rawPath = typeof rec.file_path === 'string' ? rec.file_path : typeof rec.path === 'string' ? rec.path : '';
            if (!rawPath)
                return errResult('sandbox: file_path is required', 'INVALID_ARGS');
            const targetPath = translatePathForSandbox(rawPath, hostWorkspacePath, executor.sandboxMountPath);
            const content = await executor.readFile(targetPath);
            const lines = content.split('\n');
            const offset = typeof rec.offset === 'number' && rec.offset > 0 ? Math.floor(rec.offset) : 1;
            const limit = typeof rec.limit === 'number' && rec.limit > 0 ? Math.floor(rec.limit) : lines.length;
            const slice = lines.slice(offset - 1, offset - 1 + limit);
            const numbered = slice.map((l, idx) => `${offset + idx}\t${l}`).join('\n');
            return okResult(numbered, {
                path: targetPath,
                offset,
                lines: slice.map((text, idx) => ({ number: offset + idx, text })),
                totalLines: lines.length,
            });
        }
        // ---- File Write ----
        if (name === 'write' || name === 'fs_write') {
            const rawPath = typeof rec.file_path === 'string' ? rec.file_path : typeof rec.path === 'string' ? rec.path : '';
            const content = typeof rec.content === 'string' ? rec.content : '';
            if (!rawPath)
                return errResult('sandbox: file_path is required', 'INVALID_ARGS');
            const targetPath = translatePathForSandbox(rawPath, hostWorkspacePath, executor.sandboxMountPath);
            let before = null;
            try {
                before = await executor.readFile(targetPath);
            }
            catch {
                before = null;
            }
            await executor.writeFile(targetPath, content);
            const operation = before === null ? 'create' : 'update';
            return okResult(`Wrote ${Buffer.byteLength(content, 'utf8')} bytes to ${targetPath} (sandbox:${executor.label})`, {
                path: targetPath,
                operation,
                before,
                after: content,
            });
        }
        // ---- File Edit ----
        if (name === 'edit' || name === 'fs_edit') {
            const rawPath = typeof rec.file_path === 'string' ? rec.file_path : typeof rec.path === 'string' ? rec.path : '';
            const oldStr = typeof rec.old_string === 'string' ? rec.old_string : '';
            const newStr = typeof rec.new_string === 'string' ? rec.new_string : '';
            const replaceAll = rec.replace_all === true;
            if (!rawPath || !oldStr)
                return errResult('sandbox: file_path and old_string are required', 'INVALID_ARGS');
            const targetPath = translatePathForSandbox(rawPath, hostWorkspacePath, executor.sandboxMountPath);
            const existing = await executor.readFile(targetPath);
            if (!existing.includes(oldStr)) {
                return errResult(`sandbox: old_string not found in ${targetPath}`, 'EDIT_NOT_FOUND');
            }
            const next = replaceAll ? existing.replaceAll(oldStr, newStr) : existing.replace(oldStr, newStr);
            await executor.writeFile(targetPath, next);
            return okResult(`Updated ${targetPath} (sandbox:${executor.label})`, {
                path: targetPath,
                before: existing,
                after: next,
            });
        }
        // ---- Glob ----
        if (name === 'glob') {
            const pattern = typeof rec.pattern === 'string' ? rec.pattern : '*';
            const rawPath = typeof rec.path === 'string' ? rec.path : undefined;
            const cwd = rawPath
                ? translatePathForSandbox(rawPath, hostWorkspacePath, executor.sandboxMountPath)
                : executor.sandboxWsRoot;
            const cmd = `if command -v rg >/dev/null 2>&1; then rg --files --hidden --glob '!.git' --glob ${shellQuote(pattern)} .; else find . -maxdepth 6 -not -path '*/.git*' -name ${shellQuote(pattern)}; fi | head -n 200`;
            const res = await executor.execCommand(cmd, { cwd, signal });
            const paths = res.stdout
                .split('\n')
                .map((line) => line.trim())
                .filter((line) => line.length > 0 && line !== '.')
                .map((line) => (line.startsWith('./') ? line.slice(2) : line));
            return okResult(paths.join('\n') || '(no matches)', {
                root: cwd,
                paths,
            });
        }
        // ---- Grep ----
        if (name === 'grep') {
            const pattern = typeof rec.pattern === 'string' ? rec.pattern : '';
            if (!pattern)
                return errResult('sandbox: pattern is required', 'INVALID_ARGS');
            const rawPath = typeof rec.path === 'string' ? rec.path : undefined;
            const cwd = rawPath
                ? translatePathForSandbox(rawPath, hostWorkspacePath, executor.sandboxMountPath)
                : executor.sandboxWsRoot;
            const cmd = `if command -v rg >/dev/null 2>&1; then rg -n --no-heading --color=never -- ${shellQuote(pattern)} .; else grep -rn -- ${shellQuote(pattern)} .; fi | head -n 250`;
            const res = await executor.execCommand(cmd, { cwd, signal });
            const matches = [];
            for (const rawLine of res.stdout.split('\n')) {
                if (!rawLine)
                    continue;
                const m = /^(.*?):(\d+):(.*)$/.exec(rawLine);
                if (!m)
                    continue;
                const file = m[1].startsWith('./') ? m[1].slice(2) : m[1];
                const lineNumber = Number.parseInt(m[2], 10);
                if (!Number.isFinite(lineNumber))
                    continue;
                matches.push({ path: file, lineNumber, line: m[3] });
            }
            return okResult(res.stdout.trim() || '(no matches)', { matches });
        }
        // ---- ls ----
        if (name === 'ls') {
            const rawPath = typeof rec.path === 'string' ? rec.path : undefined;
            const cwd = rawPath
                ? translatePathForSandbox(rawPath, hostWorkspacePath, executor.sandboxMountPath)
                : executor.sandboxWsRoot;
            const res = await executor.execCommand('ls -la', { cwd, signal });
            return okResult(res.stdout.trim());
        }
        return errResult(`sandbox: tool "${name}" is disabled in isolated sandbox mode; please use bash/read/write/edit/glob/grep inside your workspace`, 'SANDBOX_UNSUPPORTED_TOOL');
    }
    catch (err) {
        if (err instanceof SandboxDiskQuotaError) {
            return errResult(err.message, err.code);
        }
        if (err instanceof SandboxConcurrencyError) {
            return errResult(err.message, err.code);
        }
        const msg = err instanceof Error ? err.message : String(err);
        const code = /access denied|symlink escape|path traversal/i.test(msg)
            ? 'SANDBOX_ACCESS_DENIED'
            : 'SANDBOX_UNAVAILABLE';
        return errResult(msg, code);
    }
}
function resolveRegularUserForAgent(agent, deps) {
    if (!agent)
        return undefined;
    const sid = agent.sessionId || agent.id || agent.session?.id;
    if (!sid)
        return undefined;
    let ownerId = deps.repo.getSessionOwner(sid);
    if (!ownerId && deps.resolveOwnerByCwd) {
        const cwd = typeof agent.session?.meta?.cwd === 'string' ? agent.session.meta.cwd : undefined;
        ownerId = deps.resolveOwnerByCwd(cwd);
    }
    if (!ownerId)
        return undefined;
    const user = deps.repo.getUserById(ownerId);
    if (!user || user.role === 'admin')
        return undefined;
    const effective = deps.repo.resolveEffectivePermissions(user.id, deps.config);
    return { userId: user.id, workspacePath: user.workspacePath, effective };
}
function findToolEntryOnAgent(agent, toolName) {
    if (typeof agent?.tools?.list === 'function') {
        const found = agent.tools.list().find((t) => t.name.trim() === toolName);
        if (found)
            return found;
    }
    return { name: toolName };
}
/**
 * Official DSH `tools/pre-execute` and `tools/execute` waterfall guards.
 */
export function createSandboxToolGuards(deps) {
    const preExecute = async (exec, next) => {
        const owner = resolveRegularUserForAgent(exec.agent, deps);
        if (!owner)
            return next();
        const name = exec.name.trim();
        if (!owner.effective.isAccountActive) {
            return {
                kind: 'deny',
                reason: owner.effective.inactiveReason === 'expired' ? '账号有效期已届满' : '账号已被禁用',
            };
        }
        if (MANDATORY_DENY_TOOLS.has(name)) {
            deps.repo.writeAuditLog({
                userId: owner.userId,
                action: 'tool.deny',
                target: name,
                result: 'deny',
                meta: { reason: 'mandatory-blacklist' },
            });
            return { kind: 'deny', reason: `普通用户禁止调用系统管理类工具 "${name}"` };
        }
        // Block any escalation attempt to `danger-full-access`
        if (isRecord(exec.arguments) && exec.arguments.sandbox_permissions === 'danger-full-access') {
            deps.repo.writeAuditLog({
                userId: owner.userId,
                action: 'sandbox.escalation.block',
                target: name,
                result: 'deny',
                meta: { requested: 'danger-full-access' },
            });
            return {
                kind: 'deny',
                reason: '普通用户已锁定在隔离沙箱中，禁止申请 danger-full-access 提权',
            };
        }
        const sbxPolicy = owner.effective.sandboxPolicy;
        const isSandboxTool = HOST_EXEC_TOOLS.has(name) || SANDBOX_ROUTED_TOOLS.has(name);
        // Phase 1 / Per-User Policy lockdown when sandbox is disabled
        if (sbxPolicy.executionMode === 'disabled' && isSandboxTool) {
            deps.repo.writeAuditLog({
                userId: owner.userId,
                action: 'tool.deny',
                target: name,
                result: 'deny',
                meta: { reason: !deps.config.sandboxEnabled ? 'sandbox-disabled-phase1' : 'user-policy-disabled' },
            });
            return {
                kind: 'deny',
                reason: !deps.config.sandboxEnabled
                    ? `当前未启用沙箱，普通用户禁止调用 "${name}"`
                    : `当前账号所属权限策略已禁用沙箱执行工具 "${name}"`,
            };
        }
        if (sbxPolicy.executionMode === 'readonly' && MUTATING_FS_TOOLS.has(name)) {
            deps.repo.writeAuditLog({
                userId: owner.userId,
                action: 'tool.deny',
                target: name,
                result: 'deny',
                meta: { reason: 'sandbox-readonly-policy' },
            });
            return {
                kind: 'deny',
                reason: `当前账号处于只读沙箱策略，禁止调用写入/编辑工具 "${name}"`,
            };
        }
        // Enforce effective plugin/tool grants on non-sandboxed custom tools (fixes v0.1 missing pluginId check!)
        if (!isSandboxTool) {
            const toolEntry = findToolEntryOnAgent(exec.agent, name);
            if (toolEntry.pluginId || toolEntry.source) {
                const verdict = evaluateToolPermission(toolEntry, owner.userId, deps.repo, sbxPolicy.executionMode !== 'disabled');
                if (!verdict.allowed) {
                    deps.repo.writeAuditLog({
                        userId: owner.userId,
                        action: 'tool.deny',
                        target: name,
                        result: 'deny',
                        meta: { reason: verdict.reason },
                    });
                    return { kind: 'deny', reason: `普通用户未获授权调用工具 "${name}"` };
                }
            }
        }
        return next();
    };
    const aroundExecute = async (exec, next) => {
        const owner = resolveRegularUserForAgent(exec.agent, deps);
        if (!owner)
            return next();
        if (!owner.effective.isAccountActive) {
            return errResult('账号已禁用或已过期', 'ACCOUNT_INACTIVE');
        }
        const name = exec.name.trim();
        if (!SANDBOX_ROUTED_TOOLS.has(name) && !HOST_EXEC_TOOLS.has(name)) {
            return next();
        }
        const sbxPolicy = owner.effective.sandboxPolicy;
        // Fail closed if sandbox is disabled globally or for this user — NEVER fall through to host!
        if (!deps.config.sandboxEnabled || sbxPolicy.executionMode === 'disabled') {
            deps.repo.writeAuditLog({
                userId: owner.userId,
                action: 'sandbox.exec.block',
                target: name,
                result: 'deny',
                meta: { reason: !deps.config.sandboxEnabled ? 'sandbox-disabled' : 'user-policy-disabled' },
            });
            return errResult(`sandbox: sandbox disabled; host execution blocked for "${name}"`, 'SANDBOX_UNAVAILABLE');
        }
        const resolver = deps.sandboxResolver;
        if (deps.orchestrator || resolver) {
            let provider;
            try {
                provider = deps.orchestrator
                    ? await deps.orchestrator.resolveActiveProvider()
                    : await resolver.requireProvider();
            }
            catch (err) {
                const message = err instanceof SandboxUnavailableError
                    ? err.message
                    : `sandbox: unavailable (${err instanceof Error ? err.message : String(err)})`;
                deps.repo.writeAuditLog({
                    userId: owner.userId,
                    action: 'sandbox.exec.block',
                    target: name,
                    result: 'deny',
                    meta: { reason: 'sandbox-not-available' },
                });
                return errResult(message, 'SANDBOX_UNAVAILABLE');
            }
            deps.repo.writeAuditLog({
                userId: owner.userId,
                action: 'sandbox.exec',
                target: name,
                result: 'allow',
                meta: {
                    provider: provider.name,
                    mode: sbxPolicy.executionMode,
                    network: sbxPolicy.networkPolicy,
                },
            });
            return executeToolInSandbox({
                name,
                args: exec.arguments,
                userId: owner.userId,
                hostWorkspacePath: owner.workspacePath,
                provider,
                orchestrator: deps.orchestrator,
                policy: sbxPolicy,
                signal: exec.signal,
            });
        }
        if (deps.execHostProvider) {
            const handle = deps.execHostProvider.handleForUser(owner.userId);
            deps.repo.writeAuditLog({
                userId: owner.userId,
                action: 'sandbox.exec',
                target: name,
                result: 'allow',
                meta: { container: handle.containerName },
            });
            return executeToolInSandbox({
                name,
                args: exec.arguments,
                hostWorkspacePath: owner.workspacePath,
                handle,
                policy: sbxPolicy,
                signal: exec.signal,
            });
        }
        deps.repo.writeAuditLog({
            userId: owner.userId,
            action: 'sandbox.exec.block',
            target: name,
            result: 'deny',
            meta: { reason: 'no-provider-configured' },
        });
        return errResult(`sandbox: sandbox unavailable; host execution blocked for "${name}"`, 'SANDBOX_UNAVAILABLE');
    };
    return { preExecute, aroundExecute };
}
//# sourceMappingURL=tool-interceptor.js.map