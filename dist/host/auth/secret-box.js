import crypto from 'node:crypto';
const PREFIX = '$aes256gcm$';
function deriveAesKey(masterSecret) {
    return crypto
        .createHash('sha256')
        .update('dsh-plugin-multiuser:secret-box:v1:')
        .update(masterSecret, 'utf8')
        .digest();
}
/**
 * Encrypt a sensitive string (such as LDAP service account bind password)
 * at rest using AES-256-GCM derived from `session.key`.
 */
export function encryptSecret(plaintext, masterSecret) {
    if (!plaintext)
        return '';
    if (!masterSecret || masterSecret.length < 16) {
        throw new Error('multiuser: masterSecret is required to encrypt secrets at rest');
    }
    const key = deriveAesKey(masterSecret);
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const enc = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();
    return `${PREFIX}${iv.toString('base64url')}$${tag.toString('base64url')}$${enc.toString('base64url')}`;
}
/**
 * Decrypt an AES-256-GCM secret stored in `system_settings`.
 * Returns empty string if cipher envelope is invalid or master key changed.
 */
export function decryptSecret(envelope, masterSecret) {
    if (!envelope)
        return '';
    if (!envelope.startsWith(PREFIX)) {
        return '';
    }
    if (!masterSecret || masterSecret.length < 16) {
        return '';
    }
    const body = envelope.slice(PREFIX.length);
    const parts = body.split('$');
    if (parts.length !== 3)
        return '';
    try {
        const iv = Buffer.from(parts[0], 'base64url');
        const tag = Buffer.from(parts[1], 'base64url');
        const data = Buffer.from(parts[2], 'base64url');
        if (iv.length !== 12 || tag.length !== 16)
            return '';
        const key = deriveAesKey(masterSecret);
        const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
        decipher.setAuthTag(tag);
        return Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8');
    }
    catch {
        return '';
    }
}
export function isEncryptedSecret(value) {
    return typeof value === 'string' && value.startsWith(PREFIX);
}
//# sourceMappingURL=secret-box.js.map