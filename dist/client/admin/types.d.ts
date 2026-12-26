import type { AuditLogRecord, CatalogModelInfo, DailyUsageRecord, EffectiveSandboxPolicy, EffectiveUserPermissions, InstalledPluginInfo, ModelGrant, PluginGrant, PublicAuthSession, PublicLdapConfig, PublicUser, RoleGroup, UserSandboxRuntimeStatus } from '../../shared/types.js';
export type AdminTabId = 'overview' | 'users' | 'groups' | 'ldap' | 'plugins' | 'models' | 'sandbox-audit';
export interface AdminUserView extends PublicUser {
    usageToday: DailyUsageRecord;
    modelGrants: ModelGrant[];
    pluginGrants: PluginGrant[];
    activeSessionCount?: number;
    effective?: {
        isAccountActive: boolean;
        inactiveReason?: string;
        dailyTokenLimit: number;
        maxSessions: number;
        groupNames: string[];
        modelCount: number;
        pluginCount: number;
        sandboxPolicy: EffectiveSandboxPolicy;
    };
    sandbox: UserSandboxRuntimeStatus | {
        containerName: string;
        state: string;
        lastActiveAt: number | null;
    } | null;
}
export interface RoleGroupView extends RoleGroup {
    memberCount: number;
}
export interface AdminOverviewPayload {
    date: string;
    users: {
        total: number;
        active: number;
        disabled: number;
        expired: number;
        ldap: number;
        local: number;
        admins: number;
    };
    activeSessions: number;
    roleGroupsCount: number;
    ldap: {
        enabled: boolean;
        url: string;
        bindStrategy: string;
    };
    usage: {
        totalTokensToday: number;
        topUsers: DailyUsageRecord[];
    };
    sandbox: {
        sandboxEnabled: boolean;
        configuredProvider: string;
        activeProvider: string;
        prlimitAvailable: boolean;
        allowUnsafeLocalExec: boolean;
        activeGlobalExecutions: number;
        maxGlobalExecutions: number;
        trackedUsers: number;
        totalDiskBytes: number;
    } | null;
    recentDenies: AuditLogRecord[];
}
export interface UserDetailPayload {
    user: PublicUser;
    directModelGrants: ModelGrant[];
    directPluginGrants: PluginGrant[];
    effective: EffectiveUserPermissions;
    sessions: PublicAuthSession[];
    sandbox: UserSandboxRuntimeStatus | null;
    usageToday: DailyUsageRecord;
}
export interface AdminConsoleContext {
    selectedUserId: string;
    selectedGroupId: string;
    setSelectedUser(userId: string): void;
    setSelectedGroup(groupId: string): void;
    navigate(tab: AdminTabId): void;
    notify(msg: string, isError?: boolean): void;
    loadUsers(): Promise<AdminUserView[]>;
    loadGroups(): Promise<RoleGroupView[]>;
    loadPlugins(): Promise<InstalledPluginInfo[]>;
    loadModels(): Promise<CatalogModelInfo[]>;
    loadLdapConfig(): Promise<PublicLdapConfig>;
}
