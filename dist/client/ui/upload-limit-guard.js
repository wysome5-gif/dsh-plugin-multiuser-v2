import { ensureDesignSystemStyles, formatBytes } from './theme.js';
let toastTimer;
export function showFloatingToast(message, tone = 'danger') {
    if (typeof document === 'undefined')
        return;
    ensureDesignSystemStyles();
    const existing = document.getElementById('dsh-mu-float-toast');
    if (existing)
        existing.remove();
    if (toastTimer !== undefined) {
        window.clearTimeout(toastTimer);
        toastTimer = undefined;
    }
    const toast = document.createElement('div');
    toast.id = 'dsh-mu-float-toast';
    toast.className = 'dsh-mu-root dsh-mu-float-toast';
    toast.setAttribute('role', 'alert');
    toast.setAttribute('data-tone', tone);
    const dot = document.createElement('span');
    dot.style.cssText = `width:8px;height:8px;border-radius:999px;flex:none;background:${tone === 'warning' ? 'var(--mu-warning)' : 'var(--mu-danger)'};`;
    const text = document.createElement('span');
    text.textContent = message;
    toast.append(dot, text);
    const composerCard = document.querySelector('[data-composer-card]');
    if (composerCard) {
        const rect = composerCard.getBoundingClientRect();
        const left = Math.max(24, Math.min(window.innerWidth - 24, rect.left + rect.width / 2));
        const top = Math.max(16, rect.top - 52);
        toast.style.left = `${left}px`;
        toast.style.top = `${top}px`;
    }
    else {
        toast.style.left = '50%';
        toast.style.top = '24px';
    }
    document.body.appendChild(toast);
    toastTimer = window.setTimeout(() => {
        toast.remove();
        toastTimer = undefined;
    }, 4200);
}
function formatLimitLabelMb(maxBytes) {
    const mb = maxBytes / (1024 * 1024);
    return Number.isInteger(mb) ? `${mb} MB` : `${mb.toFixed(1)} MB`;
}
function findOversizedFile(files, maxUploadBytes) {
    for (const file of files) {
        if (file && typeof file.size === 'number' && file.size >= maxUploadBytes) {
            return file;
        }
    }
    return undefined;
}
/**
 * Capture-phase global browser upload size guard enforcing `< maxUploadBytes`
 * (default `< 45 MB`) across ALL modes and ALL roles (both regular users and admins).
 */
export function mountUploadSizeLimitGuard(maxUploadBytes) {
    if (typeof document === 'undefined' || !Number.isFinite(maxUploadBytes) || maxUploadBytes <= 0) {
        return () => { };
    }
    const limitLabel = formatLimitLabelMb(maxUploadBytes);
    const rejectOversized = (ev, file) => {
        ev.preventDefault();
        ev.stopImmediatePropagation();
        const name = file.name || '未命名文件';
        showFloatingToast(`文件「${name}」(${formatBytes(file.size)}) 超出大小限制，所有模式仅支持上传小于 ${limitLabel} 的文件`, 'danger');
    };
    const onChange = (ev) => {
        const target = ev.target;
        if (!(target instanceof HTMLInputElement) || target.type !== 'file')
            return;
        const files = target.files;
        if (!files || files.length === 0)
            return;
        const oversized = findOversizedFile(Array.from(files), maxUploadBytes);
        if (oversized) {
            target.value = '';
            rejectOversized(ev, oversized);
        }
    };
    const onDrop = (ev) => {
        const dt = ev.dataTransfer;
        if (!dt?.files || dt.files.length === 0)
            return;
        const oversized = findOversizedFile(Array.from(dt.files), maxUploadBytes);
        if (oversized) {
            rejectOversized(ev, oversized);
        }
    };
    const onPaste = (ev) => {
        const cd = ev.clipboardData;
        if (!cd)
            return;
        const candidates = [];
        if (cd.files && cd.files.length > 0) {
            candidates.push(...Array.from(cd.files));
        }
        if (cd.items && cd.items.length > 0) {
            for (const item of Array.from(cd.items)) {
                if (item.kind === 'file') {
                    const f = item.getAsFile();
                    if (f)
                        candidates.push(f);
                }
            }
        }
        const oversized = findOversizedFile(candidates, maxUploadBytes);
        if (oversized) {
            rejectOversized(ev, oversized);
        }
    };
    document.addEventListener('change', onChange, true);
    document.addEventListener('drop', onDrop, true);
    document.addEventListener('paste', onPaste, true);
    return () => {
        document.removeEventListener('change', onChange, true);
        document.removeEventListener('drop', onDrop, true);
        document.removeEventListener('paste', onPaste, true);
    };
}
//# sourceMappingURL=upload-limit-guard.js.map