import type { LdapConfig, LdapTestResult, PublicUser, ResolvedMultiuserConfig, UserRole } from '../../shared/types.js';
import type { MultiuserRepository } from '../db/repository.js';
import type { UserWorkspaceService } from '../guard/workspace-service.js';
import { LdapClient, type LdapClientOptions } from './ldap-client.js';
export type LdapClientFactory = (options: LdapClientOptions) => LdapClient;
export declare class LdapAuthError extends Error {
    readonly code: 'LDAP_DISABLED' | 'LDAP_INVALID_CREDENTIALS' | 'LDAP_GROUP_FORBIDDEN' | 'LDAP_USER_NOT_PROVISIONED' | 'LDAP_ACCOUNT_INACTIVE' | 'LDAP_LOCAL_COLLISION' | 'LDAP_UPSTREAM_ERROR';
    readonly status: 401 | 403 | 502;
    constructor(message: string, code: 'LDAP_DISABLED' | 'LDAP_INVALID_CREDENTIALS' | 'LDAP_GROUP_FORBIDDEN' | 'LDAP_USER_NOT_PROVISIONED' | 'LDAP_ACCOUNT_INACTIVE' | 'LDAP_LOCAL_COLLISION' | 'LDAP_UPSTREAM_ERROR', status?: 401 | 403 | 502);
}
/** Extract short CN/RDN value from a full LDAP group DN (e.g. `CN=AI-Devs,OU=Groups,DC=corp` -> `ai-devs`). */
export declare function extractGroupCn(dnOrName: string): string;
/** Match a user's LDAP groups against a configured pattern (supports full DN or short group CN). */
export declare function matchesLdapGroupPattern(userGroups: readonly string[], pattern: string): boolean;
/** Sanitize an LDAP login identifier into a valid DSH `username` (`[a-zA-Z0-9._@-]{2,64}`). */
export declare function normalizeLdapUsername(raw: string): string;
/**
 * Evaluate LDAP group memberships against `allowedGroups`, `adminGroups`, and `groupMappings`.
 */
export declare function evaluateLdapGroupMapping(groups: readonly string[], cfg: LdapConfig): {
    allowed: boolean;
    role: UserRole;
    groupIds: string[];
};
export interface LdapAuthServiceOptions {
    readonly config: ResolvedMultiuserConfig;
    readonly repo: MultiuserRepository;
    readonly sessionKey?: string;
    readonly workspaceService?: UserWorkspaceService;
    readonly clientFactory?: LdapClientFactory;
}
/**
 * Enterprise LDAPv3 / Active Directory / OpenLDAP Authentication & JIT Provisioning Service.
 */
export declare class LdapAuthService {
    private readonly deps;
    private readonly clientFactory;
    constructor(deps: LdapAuthServiceOptions);
    getActiveConfig(): LdapConfig;
    isEnabled(): boolean;
    private createClient;
    private resolveWorkspaceForNewUser;
    private resolveGroupsForEntry;
    private buildIdentityFromEntry;
    /**
     * Authenticate a user against LDAP and synchronize/provision their DSH account in SQLite.
     */
    authenticateAndSync(rawUsername: string, password: string): Promise<PublicUser>;
    private provisionOrSyncLocalRecord;
    /**
     * Diagnostic connectivity, Service Bind, User Lookup & optional User Bind tester for the Admin UI.
     */
    testConnection(partialOverride?: Partial<LdapConfig>, options?: {
        testUsername?: string;
        testPassword?: string;
    }): Promise<LdapTestResult>;
}
