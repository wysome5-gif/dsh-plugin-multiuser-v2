import fs from 'node:fs';
import path from 'node:path';
import { assertWithinDiskQuota } from './storage-quota.js';
function safeRealpath(targetPath) {
    try {
        return fs.realpathSync(targetPath);
    }
    catch {
        return path.resolve(targetPath);
    }
}
function sanitizeDigestPrefix(attachmentId) {
    const stripped = attachmentId.trim().replace(/^sha256:/i, '').replace(/[^a-fA-F0-9]/g, '');
    if (stripped.length >= 16)
        return stripped.slice(0, 16).toLowerCase();
    if (stripped.length > 0)
        return stripped.toLowerCase();
    return 'att';
}
function sanitizeLeafFilename(raw, fallback) {
    const candidate = path.basename((raw ?? '').trim().replaceAll('\\', '/'));
    if (!candidate || candidate === '.' || candidate === '..' || candidate.includes('\0')) {
        return fallback;
    }
    const cleaned = candidate.replace(/[\/\\:*?"<>|\x00-\x1f]/g, '_').slice(0, 160);
    if (!cleaned || cleaned === '.' || cleaned === '..') {
        return fallback;
    }
    return cleaned;
}
/**
 * Per-user sandbox attachment mirror.
 *
 * When a regular user uploads a file or image via DSH's native `/api/session/uploadFileBinary`
 * endpoint, DSH stores the canonical object under `~/.dsh/attachments/v1/...`, which lies
 * outside the user's isolated sandbox workspace. This mirror copies ONLY that user's own
 * uploaded object into `<userWorkspace>/uploads/_attachments/<digest16>/<leafName>` and
 * tracks the exact `hostAttachmentPath -> mirrorPath` mapping scoped strictly to `userId`.
 *
 * On sandbox tool execution (`read`, `fs_read`, `read_image`, `str_replace_editor` view,
 * `glob`, `grep`, `bash`), only paths belonging to THAT user's mirror are rewritten —
 * another user's attachment paths remain strictly inaccessible.
 */
export class UserAttachmentMirror {
    mappings = new Map();
    register(userId, hostAttachmentPath, mirrorPath) {
        if (!userId || !hostAttachmentPath || !mirrorPath)
            return;
        let userMap = this.mappings.get(userId);
        if (!userMap) {
            userMap = new Map();
            this.mappings.set(userId, userMap);
        }
        const resolvedHost = path.resolve(hostAttachmentPath);
        const realHost = safeRealpath(resolvedHost);
        const resolvedMirror = path.resolve(mirrorPath);
        userMap.set(resolvedHost, resolvedMirror);
        userMap.set(realHost, resolvedMirror);
    }
    mirrorFile(options) {
        const { userId, hostAttachmentPath, attachmentId, leafName, workspacePath, maxDiskBytes, currentStats, } = options;
        if (!userId || !hostAttachmentPath || !workspacePath)
            return undefined;
        let srcStat;
        try {
            srcStat = fs.statSync(hostAttachmentPath);
        }
        catch {
            return undefined;
        }
        if (!srcStat.isFile())
            return undefined;
        const digestPrefix = sanitizeDigestPrefix(attachmentId);
        const fallbackLeaf = sanitizeLeafFilename(path.basename(hostAttachmentPath), 'attachment.bin');
        const safeLeaf = sanitizeLeafFilename(leafName, fallbackLeaf);
        const wsResolved = path.resolve(workspacePath);
        const targetDir = path.join(wsResolved, 'uploads', '_attachments', digestPrefix);
        const targetPath = path.join(targetDir, safeLeaf);
        let needsCopy = true;
        try {
            const existing = fs.lstatSync(targetPath);
            if (existing.isSymbolicLink()) {
                return undefined;
            }
            if (existing.isFile() && existing.size === srcStat.size) {
                needsCopy = false;
            }
        }
        catch {
            needsCopy = true;
        }
        if (needsCopy && maxDiskBytes && maxDiskBytes > 0 && currentStats) {
            try {
                assertWithinDiskQuota(currentStats, srcStat.size, maxDiskBytes);
            }
            catch {
                // Mirror is best-effort; do not crash upload if workspace quota is full.
                return undefined;
            }
        }
        try {
            fs.mkdirSync(targetDir, { recursive: true, mode: 0o700 });
            const wsReal = safeRealpath(wsResolved);
            const dirReal = safeRealpath(targetDir);
            if (dirReal !== wsReal && !dirReal.startsWith(wsReal + path.sep)) {
                return undefined;
            }
            if (needsCopy) {
                const tmpPath = path.join(dirReal, `.tmp-${process.pid}-${Date.now()}-${safeLeaf}`);
                fs.copyFileSync(hostAttachmentPath, tmpPath);
                try {
                    fs.chmodSync(tmpPath, 0o600);
                }
                catch {
                    // ignore on non-POSIX filesystems
                }
                fs.renameSync(tmpPath, targetPath);
            }
            this.register(userId, hostAttachmentPath, targetPath);
            return targetPath;
        }
        catch {
            return undefined;
        }
    }
    resolveForUser(userId, rawPath, hostWorkspacePath) {
        if (!userId || !rawPath || !rawPath.trim() || !hostWorkspacePath)
            return undefined;
        const trimmed = rawPath.trim();
        if (trimmed.includes('\0'))
            return undefined;
        const wsReal = safeRealpath(path.resolve(hostWorkspacePath));
        const isSafeMirror = (candidate) => {
            try {
                const st = fs.lstatSync(candidate);
                if (st.isSymbolicLink() || !st.isFile())
                    return undefined;
                const real = fs.realpathSync(candidate);
                if (real === wsReal || real.startsWith(wsReal + path.sep)) {
                    return real;
                }
            }
            catch {
                return undefined;
            }
            return undefined;
        };
        const userMap = this.mappings.get(userId);
        if (userMap) {
            const direct = userMap.get(trimmed) ?? userMap.get(path.resolve(trimmed)) ?? userMap.get(safeRealpath(trimmed));
            if (direct) {
                const verified = isSafeMirror(direct);
                if (verified)
                    return verified;
            }
        }
        // Restart-safe fallback: only match DSH attachment store paths that ALREADY exist
        // inside THIS user's own `uploads/_attachments/<digest16>/<leaf>` mirror directory.
        const norm = trimmed.replaceAll('\\', '/');
        const storeMatch = /\/attachments\/v1\/(?:files|images)\/([a-fA-F0-9]{16,64})(?:\/([^/]+))?$/.exec(norm);
        if (storeMatch) {
            const digest16 = storeMatch[1].slice(0, 16).toLowerCase();
            const rawLeaf = storeMatch[2] ? sanitizeLeafFilename(storeMatch[2], '') : '';
            const mirrorDir = path.join(wsReal, 'uploads', '_attachments', digest16);
            if (rawLeaf) {
                const verified = isSafeMirror(path.join(mirrorDir, rawLeaf));
                if (verified)
                    return verified;
            }
            // Also support image store paths where the object name is `<sha256>` or `<sha256>.<ext>`
            // while the mirror kept the user's original display filename.
            try {
                const mirrorDirStat = fs.lstatSync(mirrorDir);
                if (!mirrorDirStat.isSymbolicLink() && mirrorDirStat.isDirectory()) {
                    const entries = fs.readdirSync(mirrorDir).filter((name) => !name.startsWith('.tmp-'));
                    if (entries.length === 1) {
                        const verified = isSafeMirror(path.join(mirrorDir, entries[0]));
                        if (verified)
                            return verified;
                    }
                }
            }
            catch {
                // Not mirrored for this user
            }
        }
        return undefined;
    }
    rewriteCommandPaths(userId, command, hostWorkspacePath, sandboxMountPath) {
        if (!userId || !command)
            return command;
        const userMap = this.mappings.get(userId);
        if (!userMap || userMap.size === 0)
            return command;
        const wsResolved = path.resolve(hostWorkspacePath);
        const wsReal = safeRealpath(wsResolved);
        let out = command;
        const entries = [...userMap.entries()].sort((a, b) => b[0].length - a[0].length);
        for (const [hostPath, mirrorPath] of entries) {
            if (!hostPath || !out.includes(hostPath))
                continue;
            let target = mirrorPath;
            if (sandboxMountPath === '/workspace') {
                const mirrorReal = safeRealpath(mirrorPath);
                for (const prefix of [wsReal, wsResolved]) {
                    if (mirrorReal.startsWith(prefix + path.sep)) {
                        const rel = mirrorReal.slice(prefix.length + 1).split(path.sep).join('/');
                        target = path.posix.normalize(`/workspace/${rel}`);
                        break;
                    }
                }
            }
            out = out.replaceAll(hostPath, target);
        }
        return out;
    }
    clearUser(userId) {
        this.mappings.delete(userId);
    }
}
//# sourceMappingURL=attachment-mirror.js.map