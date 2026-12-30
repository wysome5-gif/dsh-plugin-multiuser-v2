import type { UserStorageStats } from '../../shared/types.js';
export interface MirrorAttachmentFileOptions {
    readonly userId: string;
    readonly hostAttachmentPath: string;
    readonly attachmentId: string;
    readonly leafName?: string;
    readonly workspacePath: string;
    readonly maxDiskBytes?: number;
    readonly currentStats?: UserStorageStats;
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
export declare class UserAttachmentMirror {
    private readonly mappings;
    register(userId: string, hostAttachmentPath: string, mirrorPath: string): void;
    mirrorFile(options: MirrorAttachmentFileOptions): string | undefined;
    resolveForUser(userId: string, rawPath: string, hostWorkspacePath: string): string | undefined;
    rewriteCommandPaths(userId: string, command: string, hostWorkspacePath: string, sandboxMountPath?: string): string;
    clearUser(userId: string): void;
}
