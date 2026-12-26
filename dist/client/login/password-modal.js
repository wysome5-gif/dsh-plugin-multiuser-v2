import { el, ensureDesignSystemStyles, makeBtn } from '../ui/theme.js';
/**
 * Adaptive dark/light change-password modal dialog mounted inside the DSH Web UI.
 * Calls POST /auth/password with credentials: 'same-origin'.
 */
export function openPasswordModal(options = {}) {
    ensureDesignSystemStyles();
    const existing = document.getElementById('dsh-mu-password-modal');
    if (existing)
        existing.remove();
    const overlay = el('div', {
        className: 'dsh-mu-root dsh-mu-overlay',
        style: 'z-index:2147483000;',
    });
    overlay.id = 'dsh-mu-password-modal';
    const card = el('div', {
        className: 'dsh-mu-card',
        style: 'width:100%;max-width:410px;background:var(--mu-bg);padding:24px;box-shadow:var(--mu-shadow);',
    });
    const title = el('h2', {
        style: 'margin:0 0 6px;font-size:18px;font-weight:700;',
        text: options.mandatory ? '首次登录请修改初始密码' : '修改本地登录密码',
    });
    const desc = el('p', {
        style: 'margin:0 0 16px;font-size:12.5px;color:var(--mu-muted);line-height:1.5;',
        text: '新密码至少 8 位，需至少包含大小写字母、数字、特殊字符中的两类。',
    });
    const errBox = el('div', {
        style: 'display:none;margin-bottom:12px;padding:9px 12px;border-radius:8px;background:var(--mu-danger-soft);color:var(--mu-danger);font-size:12.5px;',
    });
    const makeField = (labelText, id) => {
        const wrap = el('div', { style: 'margin-bottom:12px;' });
        const label = el('label', {
            style: 'display:block;font-size:12.5px;font-weight:600;margin-bottom:5px;',
            text: labelText,
        });
        label.htmlFor = id;
        const input = el('input', {
            className: 'dsh-mu-input',
            style: 'width:100%;',
        });
        input.id = id;
        input.type = 'password';
        input.required = true;
        wrap.append(label, input);
        return { wrap, input };
    };
    const form = el('form');
    const fCur = makeField('当前密码', 'dsh-mu-pw-cur');
    const fNew = makeField('新密码', 'dsh-mu-pw-new');
    const fCfm = makeField('确认新密码', 'dsh-mu-pw-cfm');
    const actions = el('div', { style: 'display:flex;justify-content:flex-end;gap:8px;margin-top:14px;' });
    if (!options.mandatory) {
        const cancelBtn = makeBtn('取消', 'default');
        cancelBtn.addEventListener('click', () => overlay.remove());
        actions.appendChild(cancelBtn);
    }
    const submitBtn = makeBtn('保存新密码', 'primary');
    submitBtn.type = 'submit';
    actions.appendChild(submitBtn);
    form.append(errBox, fCur.wrap, fNew.wrap, fCfm.wrap, actions);
    card.append(title, desc, form);
    overlay.appendChild(card);
    if (!options.mandatory) {
        overlay.addEventListener('click', (ev) => {
            if (ev.target === overlay)
                overlay.remove();
        });
    }
    document.body.appendChild(overlay);
    const showError = (msg) => {
        errBox.textContent = msg;
        errBox.style.display = 'block';
    };
    form.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        errBox.style.display = 'none';
        if (fNew.input.value !== fCfm.input.value) {
            showError('两次输入的新密码不一致');
            return;
        }
        submitBtn.disabled = true;
        try {
            const res = await fetch('/auth/password', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                credentials: 'same-origin',
                body: JSON.stringify({
                    currentPassword: fCur.input.value,
                    newPassword: fNew.input.value,
                }),
            });
            const data = (await res.json().catch(() => ({})));
            if (!res.ok) {
                showError(data.error ?? '修改密码失败');
                submitBtn.disabled = false;
                return;
            }
            overlay.remove();
            options.onDone?.();
        }
        catch {
            showError('网络异常，请稍后重试');
            submitBtn.disabled = false;
        }
    });
}
//# sourceMappingURL=password-modal.js.map