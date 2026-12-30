import type { IncomingMessage, ServerResponse } from 'node:http';
import type { CatalogModelInfo, InstalledPluginInfo, ResolvedMultiuserConfig } from '../../shared/types.js';
import type { MultiuserRepository } from '../db/repository.js';
import type { UserWorkspaceService } from '../guard/workspace-service.js';
import type { UserAttachmentMirror } from '../sandbox/attachment-mirror.js';
import type { UserSandboxManager } from '../sandbox/manager.js';
import type { SandboxOrchestrator } from '../sandbox/orchestrator.js';
import type { SandboxProviderResolver } from '../sandbox/resolver.js';
import { type LdapAuthService } from './ldap-service.js';
import type { LoginRateLimiter } from './rate-limit.js';
import type { ActiveSessionRegistry } from './session-registry.js';
import type { FirstRunSetupManager } from './setup.js';
export interface DshFileUploadsLike {
    uploadStream(request: {
        readonly sessionId: string;
        readonly data: AsyncIterable<Uint8Array>;
        readonly signal?: AbortSignal;
        readonly name?: string;
    }): Promise<{
        readonly receiptId: string;
        readonly file: {
            readonly attachmentId: string;
            readonly name: string;
            readonly bytes: number;
        };
    }>;
    uploadImageStream(request: {
        readonly sessionId: string;
        readonly data: AsyncIterable<Uint8Array>;
        readonly mediaType: string;
        readonly signal?: AbortSignal;
        readonly name?: string;
    }): Promise<{
        readonly receiptId: string;
        readonly image: {
            readonly attachmentId: string;
            readonly mediaType: string;
            readonly bytes: number;
            readonly width: number;
            readonly height: number;
            readonly name?: string;
        };
    }>;
}
export interface DshAttachmentsLike {
    fileHostPath?(ref: {
        readonly attachmentId: string;
        readonly name: string;
        readonly bytes: number;
    }): string | undefined;
    imageHostPath?(ref: {
        readonly attachmentId: string;
        readonly mediaType: string;
        readonly bytes: number;
        readonly width: number;
        readonly height: number;
        readonly name?: string;
    }): string | undefined;
}
export interface RouteDependencies {
    config: ResolvedMultiuserConfig;
    repo: MultiuserRepository;
    rateLimiter: LoginRateLimiter;
    registry: ActiveSessionRegistry;
    sessionKey?: string;
    setupManager?: FirstRunSetupManager;
    ldapService?: LdapAuthService;
    orchestrator?: SandboxOrchestrator;
    sandboxManager?: UserSandboxManager;
    sandboxResolver?: SandboxProviderResolver;
    workspaceService?: UserWorkspaceService;
    fileUploads?: () => DshFileUploadsLike | undefined;
    attachments?: () => DshAttachmentsLike | undefined;
    attachmentMirror?: UserAttachmentMirror;
    resolveSessionCwd?: (sessionId: string) => string | undefined;
    protocol?: () => string;
    listInstalledPlugins?: () => Promise<InstalledPluginInfo[]>;
    listCatalogModels?: () => Promise<CatalogModelInfo[]>;
    onGrantsChanged?: (userId?: string) => void;
}
export declare const SESSION_FILE_UPLOAD_PATH = "/api/session/uploadFileBinary";
export declare function formatUploadLimitMb(maxBytes: number): string;
export declare class HttpError extends Error {
    readonly status: number;
    constructor(status: number, message: string);
}
export declare function getClientIp(req: IncomingMessage): string;
export declare function isPublicPath(pathname: string, publicPaths: readonly string[]): boolean;
export declare function isApiOrWsPath(pathname: string): boolean;
/** Validate safe upload filename (no directory traversal, no NUL bytes, no leading dot). */
export declare function sanitizeUploadFilename(raw: string): string;
/**
 * Request waterfall interceptor handling first-run setup, local + LDAP hybrid auth,
 * user self-service workspace/sessions, and `/admin/api/*` endpoints.
 */
export declare function createHttpMiddleware(deps: RouteDependencies): (req: IncomingMessage, res: ServerResponse, next: () => Promise<void>) => Promise<void>;
