import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
export const MAX_SAFE_EDIT_FILE_BYTES = 8 * 1024 * 1024; // 8 MiB max in-memory read/edit guard
const MAX_SCAN_ENTRIES = 25_000;
export class SandboxDiskQuotaError extends Error {
    usedBytes;
    limitBytes;
    requestedBytes;
    code = 'SANDBOX_DISK_QUOTA_EXCEEDED';
    constructor(usedBytes, limitBytes, requestedBytes = 0) {
        const usedMb = (usedBytes / (1024 * 1024)).toFixed(1);
        const limitMb = (limitBytes / (1024 * 1024)).toFixed(1);
        super(`sandbox: 用户工作区磁盘空间不足（已使用 ${usedMb} MiB / 配额上限 ${limitMb} MiB）。请清理不必要的文件或联系管理员扩容。`);
        this.usedBytes = usedBytes;
        this.limitBytes = limitBytes;
        this.requestedBytes = requestedBytes;
        this.name = 'SandboxDiskQuotaError';
    }
}
function scanDirectoryBytes(rootDir, budget) {
    if (!fs.existsSync(rootDir) || budget.remainingEntries <= 0) {
        return { bytes: 0, files: 0 };
    }
    let totalBytes = 0;
    let totalFiles = 0;
    const stack = [rootDir];
    while (stack.length > 0 && budget.remainingEntries > 0) {
        const dir = stack.pop();
        let entries;
        try {
            entries = fs.readdirSync(dir, { withFileTypes: true });
        }
        catch {
            continue;
        }
        for (const entry of entries) {
            if (budget.remainingEntries <= 0)
                break;
            budget.remainingEntries--;
            const full = path.join(dir, entry.name);
            let stat;
            try {
                // NEVER follow symlinks when scanning user storage!
                stat = fs.lstatSync(full);
            }
            catch {
                continue;
            }
            if (stat.isSymbolicLink()) {
                continue;
            }
            if (stat.isDirectory()) {
                stack.push(full);
            }
            else if (stat.isFile()) {
                totalBytes += stat.size;
                totalFiles++;
            }
        }
    }
    return { bytes: totalBytes, files: totalFiles };
}
/**
 * Compute per-user isolated storage usage (`workspace`, `uploads`, `venv`, `tmp`)
 * safely without following symlinks.
 */
export function scanUserStorageStats(dirs) {
    const budget = { remainingEntries: MAX_SCAN_ENTRIES };
    const ws = scanDirectoryBytes(dirs.workspaceDir, budget);
    const up = scanDirectoryBytes(dirs.uploadsDir, { remainingEntries: 5_000 });
    const venv = scanDirectoryBytes(dirs.venvDir, budget);
    const tmp = scanDirectoryBytes(dirs.tmpDir, budget);
    const venvInitialized = fs.existsSync(path.join(dirs.venvDir, 'pyvenv.cfg'));
    return {
        workspaceBytes: ws.bytes,
        uploadsBytes: up.bytes,
        venvBytes: venv.bytes,
        tmpBytes: tmp.bytes,
        totalBytes: ws.bytes + venv.bytes + tmp.bytes,
        fileCount: ws.files,
        venvInitialized,
        scannedAt: Date.now(),
    };
}
export function assertWithinDiskQuota(stats, additionalBytes, maxDiskBytes) {
    if (maxDiskBytes <= 0)
        return;
    const delta = Math.max(0, additionalBytes);
    if (stats.totalBytes + delta > maxDiskBytes) {
        throw new SandboxDiskQuotaError(stats.totalBytes, maxDiskBytes, delta);
    }
}
function isWithinBase(target, base) {
    return target === base || target.startsWith(base + path.sep);
}
/**
 * Strictly resolve a target path inside a user's real `workspaceDir`, verifying
 * every ancestor directory with `lstatSync` + `realpathSync` so symlink escapes
 * (both existing files and new files inside symlinked directories) are rejected.
 */
export function resolveSafeWorkspaceTarget(hostWorkspaceDir, targetOrRelativePath) {
    if (!targetOrRelativePath || targetOrRelativePath.includes('\0')) {
        throw new Error('sandbox: invalid file path');
    }
    fs.mkdirSync(hostWorkspaceDir, { recursive: true, mode: 0o700 });
    const wsReal = fs.realpathSync(hostWorkspaceDir);
    const wsAbs = path.resolve(hostWorkspaceDir);
    let relInput = targetOrRelativePath.trim();
    if (relInput === '/workspace' || relInput === wsReal || relInput === wsAbs) {
        return { workspaceReal: wsReal, resolvedPath: wsReal, relativePath: '' };
    }
    if (relInput.startsWith('/workspace/')) {
        relInput = relInput.slice('/workspace/'.length);
    }
    else if (relInput.startsWith(wsReal + path.sep)) {
        relInput = relInput.slice(wsReal.length + 1);
    }
    else if (relInput.startsWith(wsAbs + path.sep)) {
        relInput = relInput.slice(wsAbs.length + 1);
    }
    else if (path.isAbsolute(relInput)) {
        throw new Error(`sandbox: access denied outside workspace (${targetOrRelativePath})`);
    }
    const normalizedRel = relInput.replaceAll('\\', '/');
    const lexical = path.resolve(wsReal, normalizedRel);
    if (!isWithinBase(lexical, wsReal)) {
        throw new Error(`sandbox: path traversal denied (${targetOrRelativePath})`);
    }
    const relFromBase = path.relative(wsReal, lexical);
    if (!relFromBase) {
        return { workspaceReal: wsReal, resolvedPath: wsReal, relativePath: '' };
    }
    const segments = relFromBase.split(path.sep).filter(Boolean);
    let current = wsReal;
    let missingIdx = -1;
    for (let i = 0; i < segments.length; i++) {
        const seg = segments[i];
        if (seg === '.' || seg === '..') {
            throw new Error(`sandbox: path traversal denied (${targetOrRelativePath})`);
        }
        const nextPath = path.join(current, seg);
        let stat;
        try {
            stat = fs.lstatSync(nextPath);
        }
        catch (err) {
            if (err.code === 'ENOENT') {
                missingIdx = i;
                break;
            }
            throw err;
        }
        if (stat.isSymbolicLink()) {
            let realTarget;
            try {
                realTarget = fs.realpathSync(nextPath);
            }
            catch {
                throw new Error(`sandbox: dangling symlink denied (${targetOrRelativePath})`);
            }
            if (!isWithinBase(realTarget, wsReal)) {
                throw new Error(`sandbox: symlink escape denied (${targetOrRelativePath})`);
            }
            current = realTarget;
        }
        else {
            current = nextPath;
        }
    }
    if (missingIdx !== -1) {
        const parentReal = fs.realpathSync(current);
        if (!isWithinBase(parentReal, wsReal)) {
            throw new Error(`sandbox: parent symlink escape denied (${targetOrRelativePath})`);
        }
        const finalPath = path.resolve(parentReal, ...segments.slice(missingIdx));
        if (!isWithinBase(finalPath, wsReal)) {
            throw new Error(`sandbox: path escape denied (${targetOrRelativePath})`);
        }
        return {
            workspaceReal: wsReal,
            resolvedPath: finalPath,
            relativePath: path.relative(wsReal, finalPath).split(path.sep).join('/'),
        };
    }
    const finalReal = fs.realpathSync(current);
    if (!isWithinBase(finalReal, wsReal)) {
        throw new Error(`sandbox: path escape denied (${targetOrRelativePath})`);
    }
    return {
        workspaceReal: wsReal,
        resolvedPath: finalReal,
        relativePath: path.relative(wsReal, finalReal).split(path.sep).join('/'),
    };
}
/**
 * Safely read a UTF-8 text file inside the user's workspace WITHOUT silent 512KB stdout truncation.
 */
export function readSafeWorkspaceFile(hostWorkspaceDir, targetPath, maxBytes = MAX_SAFE_EDIT_FILE_BYTES) {
    const { resolvedPath } = resolveSafeWorkspaceTarget(hostWorkspaceDir, targetPath);
    const stat = fs.lstatSync(resolvedPath);
    if (stat.isSymbolicLink()) {
        throw new Error('sandbox: direct symlink file access denied');
    }
    if (!stat.isFile()) {
        throw new Error(`sandbox: not a regular file (${targetPath})`);
    }
    if (stat.size > maxBytes) {
        throw new Error(`sandbox: file size (${(stat.size / (1024 * 1024)).toFixed(1)} MiB) exceeds safe in-memory read limit (${(maxBytes / (1024 * 1024)).toFixed(0)} MiB)`);
    }
    return fs.readFileSync(resolvedPath, 'utf8');
}
/**
 * Atomically write a UTF-8 file inside the user's workspace after enforcing disk quota
 * and symlink-escape verification.
 */
export function writeSafeWorkspaceFile(options) {
    const { resolvedPath, workspaceReal } = resolveSafeWorkspaceTarget(options.hostWorkspaceDir, options.targetPath);
    if (resolvedPath === workspaceReal) {
        throw new Error('sandbox: cannot overwrite workspace directory root');
    }
    let previousContent = null;
    let existingSize = 0;
    if (fs.existsSync(resolvedPath)) {
        const st = fs.lstatSync(resolvedPath);
        if (st.isSymbolicLink() || st.isDirectory()) {
            throw new Error('sandbox: refuses to overwrite symlink or directory');
        }
        existingSize = st.size;
        if (existingSize <= MAX_SAFE_EDIT_FILE_BYTES) {
            previousContent = fs.readFileSync(resolvedPath, 'utf8');
        }
    }
    const newBuf = Buffer.from(options.content, 'utf8');
    const netDelta = newBuf.length - existingSize;
    if (options.currentStats && options.maxDiskBytes && netDelta > 0) {
        assertWithinDiskQuota(options.currentStats, netDelta, options.maxDiskBytes);
    }
    const parentDir = path.dirname(resolvedPath);
    fs.mkdirSync(parentDir, { recursive: true, mode: 0o700 });
    const parentReal = fs.realpathSync(parentDir);
    if (!isWithinBase(parentReal, workspaceReal)) {
        throw new Error('sandbox: parent directory symlink escape denied');
    }
    const tmpName = `.dsh_tmp_${crypto.randomBytes(6).toString('hex')}`;
    const tmpFile = path.join(parentReal, tmpName);
    const finalDest = path.join(parentReal, path.basename(resolvedPath));
    fs.writeFileSync(tmpFile, newBuf, { mode: 0o600 });
    try {
        fs.renameSync(tmpFile, finalDest);
    }
    catch (err) {
        try {
            fs.unlinkSync(tmpFile);
        }
        catch {
            // ignore
        }
        throw err;
    }
    return { bytesWritten: newBuf.length, previousContent };
}
/** List non-symlink files & folders inside a subdirectory of a user's workspace (for User/Admin UI). */
export function listSafeWorkspaceFiles(hostWorkspaceDir, subPath = '', limit = 200) {
    const { workspaceReal, resolvedPath } = resolveSafeWorkspaceTarget(hostWorkspaceDir, subPath || '.');
    if (!fs.existsSync(resolvedPath))
        return [];
    const dirStat = fs.lstatSync(resolvedPath);
    if (!dirStat.isDirectory() || dirStat.isSymbolicLink())
        return [];
    const entries = fs.readdirSync(resolvedPath, { withFileTypes: true });
    const out = [];
    for (const ent of entries) {
        if (ent.name.startsWith('.dsh_tmp_'))
            continue;
        const full = path.join(resolvedPath, ent.name);
        let st;
        try {
            st = fs.lstatSync(full);
        }
        catch {
            continue;
        }
        if (st.isSymbolicLink())
            continue;
        out.push({
            name: ent.name,
            relativePath: path.relative(workspaceReal, full).split(path.sep).join('/'),
            isDirectory: st.isDirectory(),
            size: st.isFile() ? st.size : 0,
            mtimeMs: st.mtimeMs,
        });
        if (out.length >= limit)
            break;
    }
    return out.sort((a, b) => Number(b.isDirectory) - Number(a.isDirectory) || a.name.localeCompare(b.name));
}
/** Delete a single file inside the user's workspace safely. */
export function deleteSafeWorkspaceFile(hostWorkspaceDir, relativePath) {
    const { workspaceReal, resolvedPath } = resolveSafeWorkspaceTarget(hostWorkspaceDir, relativePath);
    if (resolvedPath === workspaceReal || !fs.existsSync(resolvedPath))
        return false;
    const st = fs.lstatSync(resolvedPath);
    if (st.isDirectory()) {
        throw new Error('sandbox: directory deletion via file API is disabled for safety');
    }
    fs.unlinkSync(resolvedPath);
    return true;
}
//# sourceMappingURL=storage-quota.js.map