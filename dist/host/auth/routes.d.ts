import type { IncomingMessage, ServerResponse } from 'node:http';
import type { CatalogModelInfo, InstalledPluginInfo, ResolvedMultiuserConfig } from '../../shared/types.js';
import type { MultiuserRepository } from '../db/repository.js';
import type { UserWorkspaceService } from '../guard/workspace-service.js';
import type { UserSandboxManager } from '../sandbox/manager.js';
import type { SandboxOrchestrator } from '../sandbox/orchestrator.js';
import type { SandboxProviderResolver } from '../sandbox/resolver.js';
import { type LdapAuthService } from './ldap-service.js';
import type { LoginRateLimiter } from './rate-limit.js';
import type { ActiveSessionRegistry } from './session-registry.js';
import type { FirstRunSetupManager } from './setup.js';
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
    protocol?: () => string;
    listInstalledPlugins?: () => Promise<InstalledPluginInfo[]>;
    listCatalogModels?: () => Promise<CatalogModelInfo[]>;
    onGrantsChanged?: (userId?: string) => void;
}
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
