/**
 * Zero-dependency ASN.1 BER Codec & RFC 4515 / RFC 4514 LDAP Filter Compiler
 * for LDAPv3 (RFC 4511).
 */
export const MAX_BER_FRAME_BYTES = 8 * 1024 * 1024; // 8 MiB safety cap against DoS
export function encodeBerLength(length) {
    if (!Number.isInteger(length) || length < 0) {
        throw new Error(`ldap-ber: invalid length ${length}`);
    }
    if (length < 0x80) {
        return Buffer.from([length]);
    }
    const bytes = [];
    let rem = length;
    while (rem > 0) {
        bytes.unshift(rem & 0xff);
        rem = Math.floor(rem / 256);
    }
    return Buffer.from([0x80 | bytes.length, ...bytes]);
}
export function encodeBerTag(tagByte, payload) {
    const lenBuf = encodeBerLength(payload.length);
    const out = Buffer.allocUnsafe(1 + lenBuf.length + payload.length);
    out[0] = tagByte & 0xff;
    lenBuf.copy(out, 1);
    payload.copy(out, 1 + lenBuf.length);
    return out;
}
export function berBoolean(val, tag = 0x01) {
    return encodeBerTag(tag, Buffer.from([val ? 0xff : 0x00]));
}
export function berInteger(num, tag = 0x02) {
    if (!Number.isInteger(num)) {
        throw new Error(`ldap-ber: expected integer, got ${num}`);
    }
    if (num === 0) {
        return encodeBerTag(tag, Buffer.from([0x00]));
    }
    const bytes = [];
    if (num > 0) {
        let v = num;
        while (v > 0) {
            bytes.unshift(v & 0xff);
            v = Math.floor(v / 256);
        }
        if ((bytes[0] & 0x80) !== 0) {
            bytes.unshift(0x00);
        }
    }
    else {
        // Two's complement minimal signed representation (64-bit float safe)
        let bitLen = 8;
        while (num < -Math.pow(2, bitLen - 1)) {
            bitLen += 8;
        }
        let unsigned = Math.pow(2, bitLen) + num;
        for (let i = 0; i < bitLen / 8; i++) {
            bytes.unshift(unsigned & 0xff);
            unsigned = Math.floor(unsigned / 256);
        }
    }
    return encodeBerTag(tag, Buffer.from(bytes));
}
export function berEnumerated(num, tag = 0x0a) {
    return berInteger(num, tag);
}
export function berOctetString(input, tag = 0x04) {
    const buf = Buffer.isBuffer(input) ? input : Buffer.from(input, 'utf8');
    return encodeBerTag(tag, buf);
}
export function berNull(tag = 0x05) {
    return encodeBerTag(tag, Buffer.alloc(0));
}
export function berSequence(children, tag = 0x30) {
    return encodeBerTag(tag, Buffer.concat(children));
}
export function berSet(children, tag = 0x31) {
    return encodeBerTag(tag, Buffer.concat(children));
}
export function readBerInteger(buf) {
    if (buf.length === 0)
        return 0;
    let result = (buf[0] & 0x80) !== 0 ? -1 : 0;
    for (let i = 0; i < buf.length; i++) {
        result = result * 256 + buf[i];
    }
    return result;
}
export function readBerString(buf) {
    return buf.toString('utf8');
}
function tryReadBerHeader(buf, offset) {
    if (offset >= buf.length)
        return null;
    const first = buf[offset];
    const tagClass = (first >> 6) & 0x03;
    const constructed = (first & 0x20) !== 0;
    let tagNumber = first & 0x1f;
    let cursor = offset + 1;
    if (tagNumber === 0x1f) {
        tagNumber = 0;
        let count = 0;
        while (true) {
            if (cursor >= buf.length)
                return null;
            const b = buf[cursor++];
            count++;
            if (count > 5)
                throw new Error('ldap-ber: high-tag-number overflow');
            tagNumber = tagNumber * 128 + (b & 0x7f);
            if ((b & 0x80) === 0)
                break;
        }
    }
    if (cursor >= buf.length)
        return null;
    const lenFirst = buf[cursor++];
    if (lenFirst === 0x80) {
        if (!constructed) {
            throw new Error('ldap-ber: indefinite length is forbidden on primitive tags');
        }
        return {
            tag: first,
            tagClass,
            constructed,
            tagNumber,
            headerLength: cursor - offset,
            contentLength: null,
        };
    }
    if ((lenFirst & 0x80) === 0) {
        return {
            tag: first,
            tagClass,
            constructed,
            tagNumber,
            headerLength: cursor - offset,
            contentLength: lenFirst,
        };
    }
    const numLenBytes = lenFirst & 0x7f;
    if (numLenBytes === 0 || numLenBytes > 4) {
        throw new Error(`ldap-ber: unsupported BER length byte count ${numLenBytes}`);
    }
    if (cursor + numLenBytes > buf.length)
        return null;
    let contentLength = 0;
    for (let i = 0; i < numLenBytes; i++) {
        contentLength = contentLength * 256 + buf[cursor + i];
    }
    if (contentLength > MAX_BER_FRAME_BYTES) {
        throw new Error(`ldap-ber: frame exceeds max safety limit (${contentLength} > ${MAX_BER_FRAME_BYTES})`);
    }
    cursor += numLenBytes;
    return {
        tag: first,
        tagClass,
        constructed,
        tagNumber,
        headerLength: cursor - offset,
        contentLength,
    };
}
/**
 * Attempt to parse one complete BER element starting at `offset`.
 * Returns `null` when the buffer does not yet contain the complete frame (TCP partial read).
 */
export function tryReadBerElement(buf, offset = 0) {
    const hdr = tryReadBerHeader(buf, offset);
    if (!hdr)
        return null;
    if (hdr.contentLength !== null) {
        const totalLen = hdr.headerLength + hdr.contentLength;
        if (offset + totalLen > buf.length)
            return null;
        const contentStart = offset + hdr.headerLength;
        const contentEnd = contentStart + hdr.contentLength;
        const value = buf.subarray(contentStart, contentEnd);
        const children = [];
        if (hdr.constructed) {
            let childCursor = contentStart;
            while (childCursor < contentEnd) {
                const parsedChild = tryReadBerElement(buf, childCursor);
                if (!parsedChild) {
                    throw new Error('ldap-ber: truncated child element inside definite-length constructed value');
                }
                children.push(parsedChild.element);
                childCursor += parsedChild.bytesConsumed;
            }
            if (childCursor !== contentEnd) {
                throw new Error('ldap-ber: child boundary mismatch inside constructed element');
            }
        }
        return {
            element: {
                tag: hdr.tag,
                tagClass: hdr.tagClass,
                constructed: hdr.constructed,
                tagNumber: hdr.tagNumber,
                value,
                children,
            },
            bytesConsumed: totalLen,
        };
    }
    // Indefinite-length constructed element: read children until End-of-Contents (0x00, 0x00)
    const children = [];
    let childCursor = offset + hdr.headerLength;
    while (true) {
        if (childCursor + 2 > buf.length)
            return null;
        if (buf[childCursor] === 0x00 && buf[childCursor + 1] === 0x00) {
            const contentEnd = childCursor;
            const totalLen = contentEnd + 2 - offset;
            return {
                element: {
                    tag: hdr.tag,
                    tagClass: hdr.tagClass,
                    constructed: true,
                    tagNumber: hdr.tagNumber,
                    value: buf.subarray(offset + hdr.headerLength, contentEnd),
                    children,
                },
                bytesConsumed: totalLen,
            };
        }
        const parsedChild = tryReadBerElement(buf, childCursor);
        if (!parsedChild)
            return null;
        children.push(parsedChild.element);
        childCursor += parsedChild.bytesConsumed;
    }
}
// ---- RFC 4515 Search Filter Escaping & Compiler + RFC 4514 DN Escaping ----
/**
 * Escape untrusted user input for safe interpolation into an RFC 4515 LDAP Search Filter.
 * Blocks all LDAP filter injection vectors (`*`, `(`, `)`, `\`, NUL).
 */
export function escapeLdapFilterValue(raw) {
    let out = '';
    for (let i = 0; i < raw.length; i++) {
        const ch = raw[i];
        if (ch === '\\')
            out += '\\5c';
        else if (ch === '*')
            out += '\\2a';
        else if (ch === '(')
            out += '\\28';
        else if (ch === ')')
            out += '\\29';
        else if (ch === '\0')
            out += '\\00';
        else
            out += ch;
    }
    return out;
}
/**
 * Escape untrusted user input for safe interpolation as a single RDN value
 * inside an RFC 4514 Distinguished Name template (e.g. `uid={{username}},ou=People,dc=example,dc=com`).
 */
export function escapeLdapDnValue(raw) {
    if (!raw)
        return '';
    let out = '';
    for (let i = 0; i < raw.length; i++) {
        const ch = raw[i];
        if (ch === '\0') {
            out += '\\00';
        }
        else if (i === 0 && (ch === ' ' || ch === '#')) {
            out += `\\${ch}`;
        }
        else if (i === raw.length - 1 && ch === ' ') {
            out += '\\ ';
        }
        else if ('"\\+,;<=>'.includes(ch)) {
            out += `\\${ch}`;
        }
        else {
            out += ch;
        }
    }
    return out;
}
/** Decode RFC 4515 `\XX` hex escapes inside a single filter value segment into raw UTF-8 bytes. */
export function unescapeFilterBytes(segment) {
    const bytes = [];
    let i = 0;
    while (i < segment.length) {
        if (segment[i] === '\\') {
            if (i + 2 >= segment.length) {
                throw new Error(`ldap-filter: incomplete backslash escape in "${segment}"`);
            }
            const hex = segment.slice(i + 1, i + 3);
            if (!/^[0-9a-fA-F]{2}$/.test(hex)) {
                throw new Error(`ldap-filter: invalid hex escape "\\${hex}" in "${segment}"`);
            }
            bytes.push(Number.parseInt(hex, 16));
            i += 3;
        }
        else {
            // Encode full Unicode code point properly as UTF-8
            const cp = segment.codePointAt(i);
            const charStr = String.fromCodePoint(cp);
            const utf8 = Buffer.from(charStr, 'utf8');
            for (let b = 0; b < utf8.length; b++) {
                bytes.push(utf8[b]);
            }
            i += charStr.length;
        }
    }
    return Buffer.from(bytes);
}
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
export function compileLdapFilter(filterStr) {
    const trimmed = filterStr.trim();
    if (!trimmed) {
        throw new Error('ldap-filter: filter cannot be empty');
    }
    const normalized = trimmed.startsWith('(') ? trimmed : `(${trimmed})`;
    const { buf, nextPos } = parseFilterNode(normalized, 0);
    if (nextPos !== normalized.length) {
        throw new Error(`ldap-filter: trailing characters at position ${nextPos} in "${filterStr}"`);
    }
    return buf;
}
function parseFilterNode(src, pos) {
    if (src[pos] !== '(') {
        throw new Error(`ldap-filter: expected "(" at position ${pos} in "${src}"`);
    }
    const innerStart = pos + 1;
    const op = src[innerStart];
    if (!op) {
        throw new Error('ldap-filter: unexpected end of filter');
    }
    // Compound AND (&) / OR (|)
    if (op === '&' || op === '|') {
        const tag = op === '&' ? 0xa0 : 0xa1;
        const children = [];
        let cursor = innerStart + 1;
        while (cursor < src.length && src[cursor] !== ')') {
            while (cursor < src.length && /\s/.test(src[cursor]))
                cursor++;
            if (src[cursor] === ')')
                break;
            const child = parseFilterNode(src, cursor);
            children.push(child.buf);
            cursor = child.nextPos;
        }
        if (children.length === 0) {
            throw new Error(`ldap-filter: empty "${op}" filter list`);
        }
        if (src[cursor] !== ')') {
            throw new Error(`ldap-filter: missing closing ")" for "${op}" filter`);
        }
        return { buf: berSequence(children, tag), nextPos: cursor + 1 };
    }
    // Compound NOT (!)
    if (op === '!') {
        let cursor = innerStart + 1;
        while (cursor < src.length && /\s/.test(src[cursor]))
            cursor++;
        const child = parseFilterNode(src, cursor);
        cursor = child.nextPos;
        while (cursor < src.length && /\s/.test(src[cursor]))
            cursor++;
        if (src[cursor] !== ')') {
            throw new Error('ldap-filter: missing closing ")" for "!" filter');
        }
        return { buf: encodeBerTag(0xa2, child.buf), nextPos: cursor + 1 };
    }
    // Simple filter item: scan until unescaped closing `)`
    let closePos = innerStart;
    let depth = 0;
    while (closePos < src.length) {
        const ch = src[closePos];
        if (ch === '\\') {
            closePos += 3; // skip \XX
            continue;
        }
        if (ch === '(') {
            throw new Error(`ldap-filter: unescaped "(" inside assertion at position ${closePos} (use \\28)`);
        }
        if (ch === ')') {
            if (depth === 0)
                break;
            depth--;
        }
        closePos++;
    }
    if (closePos >= src.length || src[closePos] !== ')') {
        throw new Error(`ldap-filter: unclosed "(" starting at position ${pos}`);
    }
    const itemExpr = src.slice(innerStart, closePos);
    return {
        buf: compileSimpleFilterItem(itemExpr),
        nextPos: closePos + 1,
    };
}
function compileSimpleFilterItem(expr) {
    // Check 2-char operators first: `:=`, `>=`, `<=`, `~=`
    const extIdx = expr.indexOf(':=');
    const geIdx = expr.indexOf('>=');
    const leIdx = expr.indexOf('<=');
    const approxIdx = expr.indexOf('~=');
    const eqIdx = expr.indexOf('=');
    const candidates = [
        { kind: 'ext', idx: extIdx, len: 2 },
        { kind: 'ge', idx: geIdx, len: 2 },
        { kind: 'le', idx: leIdx, len: 2 },
        { kind: 'approx', idx: approxIdx, len: 2 },
        { kind: 'eq', idx: eqIdx, len: 1 },
    ].filter((c) => c.idx > 0);
    if (candidates.length === 0) {
        throw new Error(`ldap-filter: missing operator in "(${expr})"`);
    }
    candidates.sort((a, b) => a.idx - b.idx || b.len - a.len);
    const chosen = candidates[0];
    const lhs = expr.slice(0, chosen.idx).trim();
    const rhs = expr.slice(chosen.idx + chosen.len);
    if (chosen.kind === 'ext') {
        // Extensible match: [attr][:dn][:matchingRule]:=value
        const parts = lhs.split(':');
        const attrType = parts[0]?.trim() || '';
        let dnAttributes = false;
        let matchingRule = '';
        for (let i = 1; i < parts.length; i++) {
            const p = parts[i].trim();
            if (p.toLowerCase() === 'dn') {
                dnAttributes = true;
            }
            else if (p) {
                matchingRule = p;
            }
        }
        if (!attrType && !matchingRule) {
            throw new Error(`ldap-filter: invalid extensible match "(${expr})"`);
        }
        const seq = [];
        if (matchingRule)
            seq.push(berOctetString(matchingRule, 0x81));
        if (attrType)
            seq.push(berOctetString(attrType, 0x82));
        seq.push(berOctetString(unescapeFilterBytes(rhs), 0x83));
        if (dnAttributes)
            seq.push(berBoolean(true, 0x84));
        return berSequence(seq, 0xa9);
    }
    if (!/^[a-zA-Z0-9.;-]+$/.test(lhs)) {
        throw new Error(`ldap-filter: invalid attribute description "${lhs}"`);
    }
    if (chosen.kind === 'ge') {
        return berSequence([berOctetString(lhs), berOctetString(unescapeFilterBytes(rhs))], 0xa5);
    }
    if (chosen.kind === 'le') {
        return berSequence([berOctetString(lhs), berOctetString(unescapeFilterBytes(rhs))], 0xa6);
    }
    if (chosen.kind === 'approx') {
        return berSequence([berOctetString(lhs), berOctetString(unescapeFilterBytes(rhs))], 0xa8);
    }
    // `=` operator: Presence `(attr=*)`, Substring `(attr=a*b)`, or Equality `(attr=val)`
    if (rhs === '*') {
        return berOctetString(lhs, 0x87); // present [7] primitive
    }
    // Split on unescaped `*` (note: `\2a` has no literal `*`, so literal `*` is always a wildcard!)
    if (rhs.includes('*')) {
        const pieces = rhs.split('*');
        const subChoices = [];
        for (let i = 0; i < pieces.length; i++) {
            const piece = pieces[i];
            if (piece.length === 0)
                continue;
            if (i === 0) {
                subChoices.push(berOctetString(unescapeFilterBytes(piece), 0x80)); // initial [0]
            }
            else if (i === pieces.length - 1) {
                subChoices.push(berOctetString(unescapeFilterBytes(piece), 0x82)); // final [2]
            }
            else {
                subChoices.push(berOctetString(unescapeFilterBytes(piece), 0x81)); // any [1]
            }
        }
        return berSequence([berOctetString(lhs), berSequence(subChoices)], 0xa4);
    }
    return berSequence([berOctetString(lhs), berOctetString(unescapeFilterBytes(rhs))], 0xa3);
}
//# sourceMappingURL=ldap-ber.js.map