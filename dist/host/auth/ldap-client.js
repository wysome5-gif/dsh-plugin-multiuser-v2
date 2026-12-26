import net from 'node:net';
import tls from 'node:tls';
import { berBoolean, berEnumerated, berInteger, berOctetString, berSequence, compileLdapFilter, encodeBerTag, readBerInteger, readBerString, tryReadBerElement, } from './ldap-ber.js';
export const STARTTLS_OID = '1.3.6.1.4.1.1466.20037';
export const LDAP_RESULT_SUCCESS = 0;
export const LDAP_RESULT_SIZE_LIMIT_EXCEEDED = 4;
export const LDAP_RESULT_INVALID_CREDENTIALS = 49;
export class LdapProtocolError extends Error {
    resultCode;
    stage;
    constructor(message, resultCode, stage) {
        super(message);
        this.resultCode = resultCode;
        this.stage = stage;
        this.name = 'LdapProtocolError';
    }
}
function parseLdapResult(el) {
    const codeEl = el.children[0];
    const matchedEl = el.children[1];
    const diagEl = el.children[2];
    return {
        resultCode: codeEl ? readBerInteger(codeEl.value) : -1,
        matchedDn: matchedEl ? readBerString(matchedEl.value) : '',
        diagnosticMessage: diagEl ? readBerString(diagEl.value) : '',
    };
}
function parseSearchEntry(el) {
    const dn = el.children[0] ? readBerString(el.children[0].value) : '';
    const attrsSeq = el.children[1];
    const attributes = {};
    if (attrsSeq) {
        for (const partAttr of attrsSeq.children) {
            const attrName = partAttr.children[0] ? readBerString(partAttr.children[0].value) : '';
            const valsSet = partAttr.children[1];
            if (!attrName || !valsSet)
                continue;
            const values = valsSet.children.map((v) => readBerString(v.value));
            // Preserve case-insensitive ergonomics by storing exact key; lookup helper handles case-insensitive read
            attributes[attrName] = values;
        }
    }
    return { dn, attributes };
}
/** Case-insensitive attribute reader for an `LdapEntry`. */
export function getEntryAttributeValues(entry, attrName) {
    const target = attrName.trim().toLowerCase();
    if (!target)
        return [];
    for (const [k, vals] of Object.entries(entry.attributes)) {
        if (k.toLowerCase() === target)
            return vals;
    }
    return [];
}
export function getEntryFirstAttribute(entry, ...attrNames) {
    for (const name of attrNames) {
        if (!name)
            continue;
        const vals = getEntryAttributeValues(entry, name);
        if (vals[0] && vals[0].trim())
            return vals[0].trim();
    }
    return '';
}
/**
 * Lightweight, zero-dependency RFC 4511 LDAPv3 client built on Node `node:net` & `node:tls`.
 */
export class LdapClient {
    options;
    socket = null;
    recvBuffer = Buffer.alloc(0);
    nextMessageId = 1;
    pending = new Map();
    closed = false;
    timeoutMs;
    parsedEndpoint;
    constructor(options) {
        this.options = options;
        this.timeoutMs = Math.max(1000, options.timeoutMs ?? 8000);
        let parsed;
        try {
            parsed = new URL(options.url);
        }
        catch {
            throw new LdapProtocolError(`无效的 LDAP URL: "${options.url}"`, undefined, 'connect');
        }
        if (parsed.protocol !== 'ldap:' && parsed.protocol !== 'ldaps:') {
            throw new LdapProtocolError(`不支持的 LDAP 协议 "${parsed.protocol}"（仅支持 ldap:// 或 ldaps://）`, undefined, 'connect');
        }
        const defaultPort = parsed.protocol === 'ldaps:' ? 636 : 389;
        const port = parsed.port ? Number.parseInt(parsed.port, 10) : defaultPort;
        if (!parsed.hostname || !Number.isFinite(port) || port <= 0 || port > 65535) {
            throw new LdapProtocolError(`无效的 LDAP 主机或端口: "${options.url}"`, undefined, 'connect');
        }
        this.parsedEndpoint = {
            protocol: parsed.protocol,
            host: parsed.hostname,
            port,
        };
    }
    async connect() {
        if (this.socket)
            return;
        const { protocol, host, port } = this.parsedEndpoint;
        const rawSocket = this.options.connectTransport
            ? await this.options.connectTransport(this.parsedEndpoint)
            : await this.openNetworkSocket(protocol, host, port);
        this.attachSocketListeners(rawSocket);
        if (protocol === 'ldap:' && this.options.startTls) {
            await this.performStartTls(host);
        }
    }
    openNetworkSocket(protocol, host, port) {
        return new Promise((resolve, reject) => {
            let settled = false;
            const timer = setTimeout(() => {
                if (settled)
                    return;
                settled = true;
                sock.destroy();
                reject(new LdapProtocolError(`连接 LDAP 服务器 ${host}:${port} 超时`, undefined, 'connect'));
            }, this.timeoutMs);
            timer.unref?.();
            const onConnect = () => {
                if (settled)
                    return;
                settled = true;
                clearTimeout(timer);
                sock.removeListener('error', onError);
                resolve(sock);
            };
            const onError = (err) => {
                if (settled)
                    return;
                settled = true;
                clearTimeout(timer);
                reject(new LdapProtocolError(`连接 LDAP 服务器失败: ${err.message}`, undefined, 'connect'));
            };
            const sock = protocol === 'ldaps:'
                ? tls.connect({
                    host,
                    port,
                    servername: net.isIP(host) === 0 ? host : undefined,
                    rejectUnauthorized: this.options.tlsRejectUnauthorized ?? true,
                    ca: this.options.caCertPem ? [this.options.caCertPem] : undefined,
                }, onConnect)
                : net.connect({ host, port }, onConnect);
            sock.once('error', onError);
        });
    }
    attachSocketListeners(sock) {
        if (this.socket) {
            this.socket.removeAllListeners('data');
            this.socket.removeAllListeners('error');
            this.socket.removeAllListeners('close');
        }
        this.socket = sock;
        sock.on('data', (chunk) => {
            const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
            this.onData(buf);
        });
        sock.on('error', (err) => {
            this.failAllPending(new LdapProtocolError(`LDAP 连接错误: ${err.message}`));
        });
        sock.on('close', () => {
            this.closed = true;
            this.failAllPending(new LdapProtocolError('LDAP 服务器提前关闭了连接'));
        });
    }
    async performStartTls(host) {
        // ExtendedRequest [APPLICATION 23] (0x77) { requestName [0] (0x80) STARTTLS_OID }
        const extReq = berSequence([berOctetString(STARTTLS_OID, 0x80)], 0x77);
        const respEl = await this.sendSingleRequest(extReq, 'starttls');
        // ExtendedResponse [APPLICATION 24] (0x78)
        if (respEl.tagClass !== 1 || respEl.tagNumber !== 24) {
            throw new LdapProtocolError('StartTLS 失败：收到非预期的 LDAP 响应标签', undefined, 'starttls');
        }
        const res = parseLdapResult(respEl);
        if (res.resultCode !== LDAP_RESULT_SUCCESS) {
            throw new LdapProtocolError(`StartTLS 协商被拒绝 (code=${res.resultCode}): ${res.diagnosticMessage || 'server rejected StartTLS'}`, res.resultCode, 'starttls');
        }
        const baseSocket = this.socket;
        if (!baseSocket) {
            throw new LdapProtocolError('StartTLS 失败：底层连接已断开', undefined, 'starttls');
        }
        baseSocket.removeAllListeners('data');
        baseSocket.removeAllListeners('error');
        baseSocket.removeAllListeners('close');
        const upgraded = this.options.upgradeTlsTransport
            ? await this.options.upgradeTlsTransport(baseSocket, host)
            : await new Promise((resolve, reject) => {
                let settled = false;
                const timer = setTimeout(() => {
                    if (settled)
                        return;
                    settled = true;
                    tlsSock.destroy();
                    reject(new LdapProtocolError('StartTLS TLS 握手超时', undefined, 'starttls'));
                }, this.timeoutMs);
                timer.unref?.();
                const tlsSock = tls.connect({
                    socket: baseSocket,
                    servername: net.isIP(host) === 0 ? host : undefined,
                    rejectUnauthorized: this.options.tlsRejectUnauthorized ?? true,
                    ca: this.options.caCertPem ? [this.options.caCertPem] : undefined,
                }, () => {
                    if (settled)
                        return;
                    settled = true;
                    clearTimeout(timer);
                    resolve(tlsSock);
                });
                tlsSock.once('error', (err) => {
                    if (settled)
                        return;
                    settled = true;
                    clearTimeout(timer);
                    reject(new LdapProtocolError(`StartTLS TLS 握手失败: ${err.message}`, undefined, 'starttls'));
                });
            });
        this.recvBuffer = Buffer.alloc(0);
        this.attachSocketListeners(upgraded);
    }
    /**
     * Perform an LDAPv3 Simple Bind (`BindRequest [APPLICATION 0]`).
     */
    async bindSimple(bindDn, password) {
        if (!this.socket || this.closed) {
            throw new LdapProtocolError('LDAP 客户端尚未建立连接', undefined, 'bind');
        }
        // BindRequest ::= [APPLICATION 0] SEQUENCE { version INTEGER (3), name LDAPDN, authentication [0] OCTET STRING }
        const bindReq = berSequence([
            berInteger(3),
            berOctetString(bindDn),
            encodeBerTag(0x80, Buffer.from(password, 'utf8')),
        ], 0x60);
        const respEl = await this.sendSingleRequest(bindReq, 'bind');
        if (respEl.tagClass !== 1 || respEl.tagNumber !== 1) {
            throw new LdapProtocolError('收到非预期的 BindResponse 报文', undefined, 'bind');
        }
        return parseLdapResult(respEl);
    }
    /**
     * Perform an LDAPv3 Search (`SearchRequest [APPLICATION 3]`).
     */
    async search(options) {
        if (!this.socket || this.closed) {
            throw new LdapProtocolError('LDAP 客户端尚未建立连接', undefined, 'search');
        }
        const scopeNum = options.scope === 'base' ? 0 : options.scope === 'one' ? 1 : 2;
        const filterBer = compileLdapFilter(options.filter);
        const attrBerList = (options.attributes ?? []).map((a) => berOctetString(a));
        // SearchRequest ::= [APPLICATION 3] SEQUENCE (0x63)
        const searchReq = berSequence([
            berOctetString(options.baseDn),
            berEnumerated(scopeNum),
            berEnumerated(3), // derefAlways (3)
            berInteger(Math.max(0, Math.floor(options.sizeLimit ?? 50))),
            berInteger(Math.max(1, Math.floor(options.timeLimitSec ?? Math.ceil(this.timeoutMs / 1000)))),
            berBoolean(false), // typesOnly = false
            filterBer,
            berSequence(attrBerList),
        ], 0x63);
        const msgId = this.nextMessageId++;
        const envelope = berSequence([berInteger(msgId), searchReq]);
        return new Promise((resolve, reject) => {
            const timer = setTimeout(() => {
                this.pending.delete(msgId);
                reject(new LdapProtocolError('LDAP 搜索请求超时', undefined, 'search'));
            }, this.timeoutMs);
            timer.unref?.();
            this.pending.set(msgId, {
                kind: 'search',
                entries: [],
                timer,
                resolve: resolve,
                reject,
            });
            this.socket.write(envelope, (err) => {
                if (err) {
                    clearTimeout(timer);
                    this.pending.delete(msgId);
                    reject(new LdapProtocolError(`发送 LDAP 搜索报文失败: ${err.message}`, undefined, 'search'));
                }
            });
        });
    }
    /**
     * Cleanly send `UnbindRequest [APPLICATION 2]` and close transport.
     */
    async unbindAndClose() {
        const sock = this.socket;
        this.socket = null;
        if (!sock || this.closed)
            return;
        this.closed = true;
        try {
            const msgId = this.nextMessageId++;
            const unbindReq = encodeBerTag(0x42, Buffer.alloc(0)); // [APPLICATION 2] NULL
            const envelope = berSequence([berInteger(msgId), unbindReq]);
            sock.write(envelope);
        }
        catch {
            // ignore write errors during unbind
        }
        try {
            sock.end();
            sock.destroy();
        }
        catch {
            // ignore
        }
    }
    sendSingleRequest(protocolOp, stage) {
        const msgId = this.nextMessageId++;
        const envelope = berSequence([berInteger(msgId), protocolOp]);
        return new Promise((resolve, reject) => {
            const timer = setTimeout(() => {
                this.pending.delete(msgId);
                reject(new LdapProtocolError(`LDAP 请求超时 (${stage})`, undefined, stage));
            }, this.timeoutMs);
            timer.unref?.();
            this.pending.set(msgId, {
                kind: 'single',
                entries: [],
                timer,
                resolve: resolve,
                reject,
            });
            this.socket.write(envelope, (err) => {
                if (err) {
                    clearTimeout(timer);
                    this.pending.delete(msgId);
                    reject(new LdapProtocolError(`发送 LDAP 报文失败 (${stage}): ${err.message}`, undefined, stage));
                }
            });
        });
    }
    onData(chunk) {
        this.recvBuffer =
            this.recvBuffer.length === 0 ? chunk : Buffer.concat([this.recvBuffer, chunk]);
        try {
            while (this.recvBuffer.length > 0) {
                const parsed = tryReadBerElement(this.recvBuffer, 0);
                if (!parsed)
                    break;
                this.recvBuffer = this.recvBuffer.subarray(parsed.bytesConsumed);
                this.dispatchMessage(parsed.element);
            }
        }
        catch (err) {
            this.failAllPending(err instanceof Error ? err : new LdapProtocolError(String(err)));
            void this.unbindAndClose();
        }
    }
    dispatchMessage(msg) {
        // LDAPMessage ::= SEQUENCE { messageID MessageID, protocolOp CHOICE { ... }, controls [0] OPTIONAL }
        if (msg.tag !== 0x30 || msg.children.length < 2)
            return;
        const messageId = readBerInteger(msg.children[0].value);
        const op = msg.children[1];
        // Unsolicited Notification (messageId === 0, ExtendedResponse)
        if (messageId === 0)
            return;
        const req = this.pending.get(messageId);
        if (!req)
            return;
        if (req.kind === 'single') {
            clearTimeout(req.timer);
            this.pending.delete(messageId);
            req.resolve(op);
            return;
        }
        // Search streaming responses:
        // [APPLICATION 4] = SearchResultEntry
        if (op.tagClass === 1 && op.tagNumber === 4) {
            req.entries.push(parseSearchEntry(op));
            return;
        }
        // [APPLICATION 19] = SearchResultReference (ignore referrals safely)
        if (op.tagClass === 1 && op.tagNumber === 19) {
            return;
        }
        // [APPLICATION 5] = SearchResultDone
        if (op.tagClass === 1 && op.tagNumber === 5) {
            clearTimeout(req.timer);
            this.pending.delete(messageId);
            req.resolve({
                entries: req.entries,
                done: parseLdapResult(op),
            });
        }
    }
    failAllPending(err) {
        for (const [id, req] of this.pending.entries()) {
            clearTimeout(req.timer);
            this.pending.delete(id);
            req.reject(err);
        }
    }
}
//# sourceMappingURL=ldap-client.js.map