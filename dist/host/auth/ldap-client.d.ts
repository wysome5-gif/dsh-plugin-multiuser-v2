import type { Duplex } from 'node:stream';
export declare const STARTTLS_OID = "1.3.6.1.4.1.1466.20037";
export declare const LDAP_RESULT_SUCCESS = 0;
export declare const LDAP_RESULT_SIZE_LIMIT_EXCEEDED = 4;
export declare const LDAP_RESULT_INVALID_CREDENTIALS = 49;
export type LdapSearchScope = 'base' | 'one' | 'sub';
export interface LdapEntry {
    readonly dn: string;
    readonly attributes: Readonly<Record<string, readonly string[]>>;
}
export interface LdapOperationResponse {
    readonly resultCode: number;
    readonly matchedDn: string;
    readonly diagnosticMessage: string;
}
export interface LdapClientOptions {
    readonly url: string;
    readonly startTls?: boolean;
    readonly tlsRejectUnauthorized?: boolean;
    readonly caCertPem?: string;
    readonly timeoutMs?: number;
    /** Optional custom Duplex stream factory for unit testing without real TCP sockets. */
    readonly connectTransport?: (endpoint: {
        protocol: 'ldap:' | 'ldaps:';
        host: string;
        port: number;
    }) => Promise<Duplex>;
    /** Optional custom TLS upgrader for unit testing StartTLS over in-memory streams. */
    readonly upgradeTlsTransport?: (socket: Duplex, host: string) => Promise<Duplex>;
}
export declare class LdapProtocolError extends Error {
    readonly resultCode?: number | undefined;
    readonly stage?: string | undefined;
    constructor(message: string, resultCode?: number | undefined, stage?: string | undefined);
}
/** Case-insensitive attribute reader for an `LdapEntry`. */
export declare function getEntryAttributeValues(entry: LdapEntry, attrName: string): readonly string[];
export declare function getEntryFirstAttribute(entry: LdapEntry, ...attrNames: readonly string[]): string;
/**
 * Lightweight, zero-dependency RFC 4511 LDAPv3 client built on Node `node:net` & `node:tls`.
 */
export declare class LdapClient {
    private readonly options;
    private socket;
    private recvBuffer;
    private nextMessageId;
    private readonly pending;
    private closed;
    private readonly timeoutMs;
    private parsedEndpoint;
    constructor(options: LdapClientOptions);
    connect(): Promise<void>;
    private openNetworkSocket;
    private attachSocketListeners;
    private performStartTls;
    /**
     * Perform an LDAPv3 Simple Bind (`BindRequest [APPLICATION 0]`).
     */
    bindSimple(bindDn: string, password: string): Promise<LdapOperationResponse>;
    /**
     * Perform an LDAPv3 Search (`SearchRequest [APPLICATION 3]`).
     */
    search(options: {
        baseDn: string;
        scope?: LdapSearchScope;
        filter: string;
        attributes?: readonly string[];
        sizeLimit?: number;
        timeLimitSec?: number;
    }): Promise<{
        entries: LdapEntry[];
        done: LdapOperationResponse;
    }>;
    /**
     * Cleanly send `UnbindRequest [APPLICATION 2]` and close transport.
     */
    unbindAndClose(): Promise<void>;
    private sendSingleRequest;
    private onData;
    private dispatchMessage;
    private failAllPending;
}
