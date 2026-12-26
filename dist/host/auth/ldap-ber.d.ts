/**
 * Zero-dependency ASN.1 BER Codec & RFC 4515 / RFC 4514 LDAP Filter Compiler
 * for LDAPv3 (RFC 4511).
 */
export declare const MAX_BER_FRAME_BYTES: number;
export interface BerElement {
    /** Full raw first tag byte (or reconstructed single-byte tag; see tagClass/tagNumber for decoded parts). */
    readonly tag: number;
    readonly tagClass: number;
    readonly constructed: boolean;
    readonly tagNumber: number;
    readonly value: Buffer;
    readonly children: readonly BerElement[];
}
export declare function encodeBerLength(length: number): Buffer;
export declare function encodeBerTag(tagByte: number, payload: Buffer): Buffer;
export declare function berBoolean(val: boolean, tag?: number): Buffer;
export declare function berInteger(num: number, tag?: number): Buffer;
export declare function berEnumerated(num: number, tag?: number): Buffer;
export declare function berOctetString(input: string | Buffer, tag?: number): Buffer;
export declare function berNull(tag?: number): Buffer;
export declare function berSequence(children: readonly Buffer[], tag?: number): Buffer;
export declare function berSet(children: readonly Buffer[], tag?: number): Buffer;
export declare function readBerInteger(buf: Buffer): number;
export declare function readBerString(buf: Buffer): string;
/**
 * Attempt to parse one complete BER element starting at `offset`.
 * Returns `null` when the buffer does not yet contain the complete frame (TCP partial read).
 */
export declare function tryReadBerElement(buf: Buffer, offset?: number): {
    element: BerElement;
    bytesConsumed: number;
} | null;
/**
 * Escape untrusted user input for safe interpolation into an RFC 4515 LDAP Search Filter.
 * Blocks all LDAP filter injection vectors (`*`, `(`, `)`, `\`, NUL).
 */
export declare function escapeLdapFilterValue(raw: string): string;
/**
 * Escape untrusted user input for safe interpolation as a single RDN value
 * inside an RFC 4514 Distinguished Name template (e.g. `uid={{username}},ou=People,dc=example,dc=com`).
 */
export declare function escapeLdapDnValue(raw: string): string;
/** Decode RFC 4515 `\XX` hex escapes inside a single filter value segment into raw UTF-8 bytes. */
export declare function unescapeFilterBytes(segment: string): Buffer;
/**
 * Compile an RFC 4515 string LDAP search filter into RFC 4511 BER `Filter` bytes.
 * Supports:
 * - Compound filters: `(&...)`, `(|...)`, `(!...)`
 * - Presence: `(attr=*)`
 * - Equality: `(attr=value)`
 * - Substrings: `(attr=init*mid*final)`
 * - Comparisons: `(attr>=val)`, `(attr<=val)`, `(attr~=val)`
 * - Extensible Match (including Active Directory `1.2.840.113556.1.4.1941`): `(attr:dn:rule:=val)`
 */
export declare function compileLdapFilter(filterStr: string): Buffer;
