/**
 * Encrypt a sensitive string (such as LDAP service account bind password)
 * at rest using AES-256-GCM derived from `session.key`.
 */
export declare function encryptSecret(plaintext: string, masterSecret: string): string;
/**
 * Decrypt an AES-256-GCM secret stored in `system_settings`.
 * Returns empty string if cipher envelope is invalid or master key changed.
 */
export declare function decryptSecret(envelope: string | undefined | null, masterSecret?: string): string;
export declare function isEncryptedSecret(value: string | undefined | null): boolean;
