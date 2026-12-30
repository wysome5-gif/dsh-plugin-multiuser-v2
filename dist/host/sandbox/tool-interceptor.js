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
    'read_image',
    'fs_read',
    'write',
    'fs_write',
    'edit',
    'fs_edit',
    'str_replace_editor',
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
const SESSION_QUERY_TOOLS = new Set([
    'session_search',
    'session_event_search',
    'session_trace',
    'session_event_trace',
    'session_event_read',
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
function safeRealpathDeep(p) {
    let current = path.resolve(p);
    const suffix = [];
    while (true) {
        try {
            const real = fs.realpathSync(current);
            return suffix.length > 0 ? path.join(real, ...suffix.reverse()) : real;
        }
        catch {
            const parent = path.dirname(current);
            if (parent === current)
                return path.resolve(p);
            suffix.push(path.basename(current));
            current = parent;
        }
    }
}
function verifyReadImageWorkspacePath(args, hostWorkspacePath, userId, attachmentMirror) {
    if (!isRecord(args)) {
        return { ok: false, reason: 'sandbox: read_image requires file_path inside workspace' };
    }
    const rawPath = typeof args.file_path === 'string' ? args.file_path : typeof args.path === 'string' ? args.path : '';
    if (!rawPath.trim()) {
        return { ok: false, reason: 'sandbox: read_image file_path is required' };
    }
    const mirrored = userId && attachmentMirror
        ? attachmentMirror.resolveForUser(userId, rawPath, hostWorkspacePath)
        : undefined;
    const candidate = mirrored ?? rawPath;
    try {
        const translated = translatePathForSandbox(candidate, hostWorkspacePath);
        const wsReal = safeRealpathDeep(hostWorkspacePath);
        const targetReal = safeRealpathDeep(translated);
        if (targetReal !== wsReal && !targetReal.startsWith(wsReal + path.sep)) {
            return { ok: false, reason: `sandbox: read_image symlink escape denied (${rawPath})` };
        }
        return mirrored ? { ok: true, target: targetReal, rewrittenFrom: rawPath } : { ok: true, target: targetReal };
    }
    catch (err) {
        return { ok: false, reason: err instanceof Error ? err.message : String(err) };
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
                workspaceDirOverride: hostWorkspacePath,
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
            workspaceDirOverride: hostWorkspacePath,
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
    const { name, args, hostWorkspacePath, signal, policy, attachmentMirror } = options;
    const resolveMirrored = (rawPath) => options.userId && attachmentMirror
        ? (attachmentMirror.resolveForUser(options.userId, rawPath, hostWorkspacePath) ?? rawPath)
        : rawPath;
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
            const rewrittenAttachments = options.userId && attachmentMirror
                ? attachmentMirror.rewriteCommandPaths(options.userId, rawCmd, hostWorkspacePath, executor.sandboxMountPath)
                : rawCmd;
            const cmd = rewriteHostWorkspaceInCommand(rewrittenAttachments, hostWorkspacePath, executor.sandboxMountPath);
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
            const targetPath = translatePathForSandbox(resolveMirrored(rawPath), hostWorkspacePath, executor.sandboxMountPath);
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
        // ---- str_replace_editor (DSH 0.4.0-rc.1 canonical string output) ----
        if (name === 'str_replace_editor') {
            const command = typeof rec.command === 'string' ? rec.command : '';
            const rawPath = typeof rec.path === 'string' ? rec.path : '';
            if (!rawPath)
                return errResult('sandbox: path is required for str_replace_editor', 'INVALID_ARGS');
            if (policy?.executionMode === 'readonly' && command !== 'view') {
                return errResult(`sandbox: 当前用户处于只读沙箱策略 (readonly)，禁止执行 str_replace_editor "${command}"`, 'SANDBOX_READONLY_POLICY');
            }
            const effectivePath = command === 'view' ? resolveMirrored(rawPath) : rawPath;
            const targetPath = translatePathForSandbox(effectivePath, hostWorkspacePath, executor.sandboxMountPath);
            const isHostDirCheck = executor.sandboxMountPath !== '/workspace' && fs.existsSync(targetPath);
            if (command === 'view') {
                let isDir = false;
                if (isHostDirCheck) {
                    try {
                        isDir = fs.statSync(targetPath).isDirectory();
                    }
                    catch {
                        isDir = false;
                    }
                }
                else if (executor.sandboxMountPath === '/workspace') {
                    const check = await executor.execCommand(`test -d ${shellQuote(targetPath)} && echo DIR || echo FILE`, { signal });
                    isDir = check.stdout.trim() === 'DIR';
                }
                if (isDir) {
                    const res = await executor.execCommand(`find . -maxdepth 2 -not -path '*/.*' | sort | head -n 200`, { cwd: targetPath, signal });
                    const listing = res.stdout.trim() || '(empty directory)';
                    const text = `Here's the files and directories up to 2 levels deep in ${targetPath}, excluding hidden items:\n${listing}`;
                    return okResult(text, text);
                }
                const content = await executor.readFile(targetPath);
                const allLines = content.split('\n');
                let start = 1;
                let end = allLines.length;
                if (Array.isArray(rec.view_range) && rec.view_range.length === 2) {
                    const s = Number(rec.view_range[0]);
                    const e = Number(rec.view_range[1]);
                    if (Number.isInteger(s) && s >= 1)
                        start = s;
                    if (Number.isInteger(e) && e >= -1)
                        end = e === -1 ? allLines.length : Math.min(e, allLines.length);
                }
                const slice = allLines.slice(start - 1, end);
                const numbered = slice.map((l, idx) => `${start + idx}\t${l}`).join('\n');
                const text = `Here's the result of running \`cat -n\` on ${targetPath}:\n${numbered}`;
                return okResult(text, text);
            }
            if (command === 'create') {
                if (typeof rec.file_text !== 'string') {
                    return errResult('sandbox: file_text is required for command: create', 'INVALID_ARGS');
                }
                let exists = false;
                if (executor.sandboxMountPath !== '/workspace') {
                    exists = fs.existsSync(targetPath);
                }
                else {
                    try {
                        await executor.readFile(targetPath);
                        exists = true;
                    }
                    catch {
                        exists = false;
                    }
                }
                if (exists) {
                    return errResult(`File already exists at: ${targetPath}. Cannot overwrite files using command: create.`, 'FS_ALREADY_EXISTS');
                }
                await executor.writeFile(targetPath, rec.file_text);
                const text = `File created successfully at: ${targetPath}`;
                return okResult(text, text);
            }
            if (command === 'str_replace') {
                const oldStr = typeof rec.old_str === 'string' ? rec.old_str : '';
                const newStr = typeof rec.new_str === 'string' ? rec.new_str : '';
                if (!oldStr) {
                    return errResult('sandbox: old_str is required for command: str_replace', 'INVALID_ARGS');
                }
                const existing = await executor.readFile(targetPath);
                let count = 0;
                let searchFrom = 0;
                while (true) {
                    const idx = existing.indexOf(oldStr, searchFrom);
                    if (idx === -1)
                        break;
                    count++;
                    searchFrom = idx + oldStr.length;
                }
                if (count === 0) {
                    return errResult(`sandbox: old_str not found in ${targetPath}`, 'EDIT_NOT_FOUND');
                }
                if (count > 1) {
                    return errResult(`sandbox: old_str appears ${count} times in ${targetPath}; please include more context to make it unique`, 'EDIT_NOT_UNIQUE');
                }
                const next = existing.replace(oldStr, newStr);
                await executor.writeFile(targetPath, next);
                const text = `The file ${targetPath} has been edited.`;
                return okResult(text, text);
            }
            if (command === 'insert') {
                const insertLine = rec.insert_line;
                const newStr = rec.new_str;
                if (typeof insertLine !== 'number' || !Number.isInteger(insertLine) || insertLine < 0 || typeof newStr !== 'string') {
                    return errResult('sandbox: insert_line (non-negative integer) and new_str are required for command: insert', 'INVALID_ARGS');
                }
                const existing = await executor.readFile(targetPath);
                const lines = existing.split('\n');
                if (insertLine > lines.length) {
                    return errResult(`sandbox: insert_line ${insertLine} exceeds file length ${lines.length}`, 'INVALID_ARGS');
                }
                lines.splice(insertLine, 0, ...newStr.split('\n'));
                await executor.writeFile(targetPath, lines.join('\n'));
                const text = `The file ${targetPath} has been edited.`;
                return okResult(text, text);
            }
            return errResult(`sandbox: unsupported str_replace_editor command "${command}"`, 'INVALID_ARGS');
        }
        // ---- Glob ----
        if (name === 'glob') {
            const pattern = typeof rec.pattern === 'string' ? rec.pattern : '*';
            const rawPath = typeof rec.path === 'string' ? rec.path : undefined;
            const cwd = rawPath
                ? translatePathForSandbox(resolveMirrored(rawPath), hostWorkspacePath, executor.sandboxMountPath)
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
                ? translatePathForSandbox(resolveMirrored(rawPath), hostWorkspacePath, executor.sandboxMountPath)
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
        if (SESSION_QUERY_TOOLS.has(name) && isRecord(exec.arguments)) {
            const targetSid = typeof exec.arguments.session_id === 'string' && exec.arguments.session_id.trim()
                ? exec.arguments.session_id.trim()
                : typeof exec.arguments.sessionId === 'string' && exec.arguments.sessionId.trim()
                    ? exec.arguments.sessionId.trim()
                    : undefined;
            if (targetSid && deps.repo.getSessionOwner(targetSid) !== owner.userId) {
                deps.repo.writeAuditLog({
                    userId: owner.userId,
                    action: 'tool.deny',
                    target: `${name}:${targetSid}`,
                    result: 'deny',
                    meta: { reason: 'session-acl-mismatch' },
                });
                return { kind: 'deny', reason: '无权查询其他用户的会话记录' };
            }
        }
        if (sbxPolicy.executionMode === 'readonly' && name === 'str_replace_editor') {
            const cmd = isRecord(exec.arguments) ? exec.arguments.command : undefined;
            if (cmd !== 'view') {
                deps.repo.writeAuditLog({
                    userId: owner.userId,
                    action: 'tool.deny',
                    target: name,
                    result: 'deny',
                    meta: { reason: 'sandbox-readonly-policy', command: cmd ?? null },
                });
                return {
                    kind: 'deny',
                    reason: '当前账号处于只读沙箱策略，禁止执行 str_replace_editor 写操作',
                };
            }
        }
        else if (sbxPolicy.executionMode === 'readonly' && MUTATING_FS_TOOLS.has(name)) {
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
        if (name === 'read_image') {
            const imgCheck = verifyReadImageWorkspacePath(exec.arguments, owner.workspacePath, owner.userId, deps.attachmentMirror);
            if (!imgCheck.ok) {
                deps.repo.writeAuditLog({
                    userId: owner.userId,
                    action: 'tool.deny',
                    target: name,
                    result: 'deny',
                    meta: { reason: imgCheck.reason },
                });
                return { kind: 'deny', reason: imgCheck.reason };
            }
            if (imgCheck.rewrittenFrom && isRecord(exec.arguments)) {
                if (typeof exec.arguments.file_path === 'string') {
                    exec.arguments.file_path = imgCheck.target;
                }
                else if (typeof exec.arguments.path === 'string') {
                    exec.arguments.path = imgCheck.target;
                }
            }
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
        // `read_image` delegates to DSH's native AttachmentStore-backed implementation
        // strictly after verifying workspace path containment & symlink safety.
        if (name === 'read_image') {
            const imgCheck = verifyReadImageWorkspacePath(exec.arguments, owner.workspacePath, owner.userId, deps.attachmentMirror);
            if (!imgCheck.ok) {
                deps.repo.writeAuditLog({
                    userId: owner.userId,
                    action: 'sandbox.exec.block',
                    target: name,
                    result: 'deny',
                    meta: { reason: imgCheck.reason },
                });
                return errResult(imgCheck.reason, 'SANDBOX_ACCESS_DENIED');
            }
            if (imgCheck.rewrittenFrom && isRecord(exec.arguments)) {
                if (typeof exec.arguments.file_path === 'string') {
                    exec.arguments.file_path = imgCheck.target;
                }
                else if (typeof exec.arguments.path === 'string') {
                    exec.arguments.path = imgCheck.target;
                }
            }
            deps.repo.writeAuditLog({
                userId: owner.userId,
                action: 'sandbox.exec',
                target: name,
                result: 'allow',
                meta: { provider: 'native-confined', mode: sbxPolicy.executionMode },
            });
            return next();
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
                attachmentMirror: deps.attachmentMirror,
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
                userId: owner.userId,
                hostWorkspacePath: owner.workspacePath,
                handle,
                policy: sbxPolicy,
                attachmentMirror: deps.attachmentMirror,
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