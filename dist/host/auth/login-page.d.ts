/**
 * Self-contained enterprise HTML login page served at `/auth/login`.
 * Supports hybrid LDAP / Active Directory + Local account authentication,
 * responsive split-hero layout, and automatic dark/light theme adaptation.
 */
export declare function renderLoginPageHtml(options?: {
    error?: string;
    next?: string;
    ldapEnabled?: boolean;
    allowLocalFallback?: boolean;
}): string;
export declare function sanitizeRedirectTarget(raw: string | undefined | null): string;
