import type { UserDirectories, UserStorageStats, WorkspaceFileEntry } from '../../shared/types.js';
export declare const MAX_SAFE_EDIT_FILE_BYTES: number;
export declare class SandboxDiskQuotaError extends Error {
    readonly usedBytes: number;
    readonly limitBytes: number;
    readonly requestedBytes: number;
    readonly code = "SANDBOX_DISK_QUOTA_EXCEEDED";
    constructor(usedBytes: number, limitBytes: number, requestedBytes?: number);
}
/**
 * Compute per-user isolated storage usage (`workspace`, `uploads`, `venv`, `tmp`)
 * safely without following symlinks.
 */
export declare function scanUserStorageStats(dirs: UserDirectories): UserStorageStats;
export declare function assertWithinDiskQuota(stats: UserStorageStats, additionalBytes: number, maxDiskBytes: number): void;
/**
 * Strictly resolve a target path inside a user's real `workspaceDir`, verifying
 * every ancestor directory with `lstatSync` + `realpathSync` so symlink escapes
 * (both existing files and new files inside symlinked directories) are rejected.
 */
export declare function resolveSafeWorkspaceTarget(hostWorkspaceDir: string, targetOrRelativePath: string): {
    workspaceReal: string;
    resolvedPath: string;
    relativePath: string;
};
/**
 * Safely read a UTF-8 text file inside the user's workspace WITHOUT silent 512KB stdout truncation.
 */
export declare function readSafeWorkspaceFile(hostWorkspaceDir: string, targetPath: string, maxBytes?: number): string;
/**
 * Atomically write a UTF-8 file inside the user's workspace after enforcing disk quota
 * and symlink-escape verification.
 */
export declare function writeSafeWorkspaceFile(options: {
    hostWorkspaceDir: string;
    targetPath: string;
    content: string;
    currentStats?: UserStorageStats;
    maxDiskBytes?: number;
}): {
    bytesWritten: number;
    previousContent: string | null;
};
/** List non-symlink files & folders inside a subdirectory of a user's workspace (for User/Admin UI). */
export declare function listSafeWorkspaceFiles(hostWorkspaceDir: string, subPath?: string, limit?: number): WorkspaceFileEntry[];
/** Delete a single file inside the user's workspace safely. */
export declare function deleteSafeWorkspaceFile(hostWorkspaceDir: string, relativePath: string): boolean;
