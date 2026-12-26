/**
 * Self-contained enterprise HTML login page served at `/auth/login`.
 * Supports hybrid LDAP / Active Directory + Local account authentication,
 * responsive split-hero layout, and automatic dark/light theme adaptation.
 */
export function renderLoginPageHtml(
  options: {
    error?: string;
    next?: string;
    ldapEnabled?: boolean;
    allowLocalFallback?: boolean;
  } = {},
): string {
  const safeNext = sanitizeRedirectTarget(options.next);
  const initialError = options.error ? escapeHtml(options.error) : '';
  const ldapEnabled = Boolean(options.ldapEnabled);
  const allowLocalFallback = options.allowLocalFallback ?? true;

  const modeSelectorHtml = ldapEnabled
    ? allowLocalFallback
      ? `<div class="mode-tabs" role="tablist" aria-label="认证方式">
          <button type="button" class="mode-tab active" data-mode="ldap">企业域账号 (LDAP)</button>
          <button type="button" class="mode-tab" data-mode="local">本地账号</button>
        </div>`
      : `<div class="ldap-banner">已启用企业 LDAP 统一身份认证（紧急管理员仍可直接登录）</div>`
    : '';

  const defaultAuthMode = ldapEnabled ? (allowLocalFallback ? 'ldap' : 'auto') : 'local';

  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>登录 · DeepSeek Harness 企业多用户工作台</title>
  <style>
    :root {
      color-scheme: light dark;
      --bg: #f1f5f9;
      --bg-accent: radial-gradient(circle at 15% 20%, rgba(37, 99, 235, 0.10), transparent 45%),
                   radial-gradient(circle at 85% 80%, rgba(14, 165, 233, 0.10), transparent 45%);
      --shell: #ffffff;
      --hero-bg: linear-gradient(145deg, #0f172a 0%, #1e293b 55%, #1d4ed8 100%);
      --border: #e2e8f0;
      --text: #0f172a;
      --muted: #64748b;
      --accent: #2563eb;
      --accent-hover: #1d4ed8;
      --surface-subtle: #f8fafc;
      --danger: #dc2626;
      --danger-bg: #fef2f2;
      --input-bg: #ffffff;
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --bg: #070b14;
        --bg-accent: radial-gradient(circle at 15% 20%, rgba(59, 130, 246, 0.15), transparent 45%),
                     radial-gradient(circle at 85% 80%, rgba(14, 165, 233, 0.12), transparent 45%);
        --shell: #0f172a;
        --hero-bg: linear-gradient(145deg, #090d16 0%, #111c33 55%, #1e3a8a 100%);
        --border: #1e293b;
        --text: #f1f5f9;
        --muted: #94a3b8;
        --accent: #3b82f6;
        --accent-hover: #2563eb;
        --surface-subtle: #162033;
        --danger: #f87171;
        --danger-bg: rgba(220, 38, 38, 0.16);
        --input-bg: #0b1120;
      }
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      background-color: var(--bg);
      background-image: var(--bg-accent);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", sans-serif;
      padding: 24px;
    }
    .shell {
      width: 100%;
      max-width: 880px;
      background: var(--shell);
      border: 1px solid var(--border);
      border-radius: 20px;
      overflow: hidden;
      display: grid;
      grid-template-columns: 1.05fr 1fr;
      box-shadow: 0 24px 60px rgba(15, 23, 42, 0.16);
    }
    @media (max-width: 780px) {
      .shell { grid-template-columns: 1fr; max-width: 430px; }
      .hero { display: none; }
    }
    .hero {
      background: var(--hero-bg);
      color: #f8fafc;
      padding: 42px 36px;
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      position: relative;
    }
    .hero-badge {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 5px 12px;
      border-radius: 999px;
      background: rgba(255, 255, 255, 0.12);
      border: 1px solid rgba(255, 255, 255, 0.18);
      font-size: 12px;
      font-weight: 500;
      width: fit-content;
    }
    .hero-dot {
      width: 8px;
      height: 8px;
      border-radius: 999px;
      background: #38bdf8;
      box-shadow: 0 0 10px #38bdf8;
    }
    .hero h2 {
      margin: 22px 0 10px;
      font-size: 26px;
      font-weight: 700;
      letter-spacing: -0.02em;
      line-height: 1.25;
    }
    .hero p {
      margin: 0;
      color: rgba(241, 245, 249, 0.78);
      font-size: 13.5px;
      line-height: 1.65;
    }
    .feature-list {
      margin-top: 28px;
      display: flex;
      flex-direction: column;
      gap: 14px;
    }
    .feature-item {
      padding: 12px 14px;
      border-radius: 12px;
      background: rgba(15, 23, 42, 0.35);
      border: 1px solid rgba(255, 255, 255, 0.1);
    }
    .feature-title {
      font-size: 13px;
      font-weight: 600;
      margin-bottom: 3px;
      color: #e0f2fe;
    }
    .feature-desc {
      font-size: 12px;
      color: rgba(226, 232, 240, 0.76);
      line-height: 1.45;
    }
    .hero-foot {
      margin-top: 28px;
      font-size: 11.5px;
      color: rgba(226, 232, 240, 0.6);
    }
    .form-pane {
      padding: 40px 36px;
      display: flex;
      flex-direction: column;
      justify-content: center;
    }
    .form-title {
      margin: 0 0 6px;
      font-size: 21px;
      font-weight: 700;
      letter-spacing: -0.01em;
    }
    .form-sub {
      margin: 0 0 22px;
      color: var(--muted);
      font-size: 13px;
      line-height: 1.5;
    }
    .mode-tabs {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 4px;
      padding: 4px;
      background: var(--surface-subtle);
      border: 1px solid var(--border);
      border-radius: 11px;
      margin-bottom: 18px;
    }
    .mode-tab {
      padding: 7px 10px;
      border-radius: 8px;
      border: none;
      background: transparent;
      color: var(--muted);
      font-size: 12.5px;
      font-weight: 600;
      cursor: pointer;
      transition: all 0.15s ease;
    }
    .mode-tab.active {
      background: var(--shell);
      color: var(--text);
      box-shadow: 0 1px 4px rgba(15, 23, 42, 0.1);
    }
    .ldap-banner {
      padding: 9px 12px;
      border-radius: 10px;
      background: var(--surface-subtle);
      border: 1px solid var(--border);
      color: var(--muted);
      font-size: 12px;
      margin-bottom: 16px;
    }
    label {
      display: block;
      font-size: 12.5px;
      font-weight: 600;
      margin-bottom: 6px;
    }
    .field {
      position: relative;
      margin-bottom: 16px;
    }
    input[type="text"], input[type="password"] {
      width: 100%;
      padding: 10.5px 12px;
      border-radius: 10px;
      border: 1px solid var(--border);
      background: var(--input-bg);
      color: var(--text);
      font-size: 14px;
      outline: none;
      transition: border-color 0.15s ease, box-shadow 0.15s ease;
    }
    .pw-input { padding-right: 54px !important; }
    input:focus {
      border-color: var(--accent);
      box-shadow: 0 0 0 3px rgba(59, 130, 246, 0.18);
    }
    .pw-toggle {
      position: absolute;
      right: 8px;
      top: 50%;
      transform: translateY(-50%);
      border: none;
      background: transparent;
      color: var(--muted);
      font-size: 12px;
      padding: 4px 8px;
      cursor: pointer;
      border-radius: 6px;
    }
    .pw-toggle:hover { color: var(--text); }
    .submit-btn {
      width: 100%;
      padding: 11.5px 16px;
      border-radius: 10px;
      border: none;
      background: var(--accent);
      color: #ffffff;
      font-size: 14px;
      font-weight: 600;
      cursor: pointer;
      margin-top: 4px;
      transition: background 0.15s ease, opacity 0.15s ease;
    }
    .submit-btn:hover { background: var(--accent-hover); }
    .submit-btn:disabled { opacity: 0.65; cursor: not-allowed; }
    .error {
      display: ${initialError ? 'block' : 'none'};
      background: var(--danger-bg);
      color: var(--danger);
      border: 1px solid rgba(220, 38, 38, 0.28);
      border-radius: 10px;
      padding: 10px 12px;
      font-size: 12.5px;
      margin-bottom: 16px;
      line-height: 1.45;
    }
    .footer {
      margin-top: 20px;
      text-align: center;
      font-size: 12px;
      color: var(--muted);
    }
  </style>
</head>
<body>
  <div class="shell">
    <section class="hero">
      <div>
        <div class="hero-badge"><span class="hero-dot"></span>DeepSeek Harness · Multi-User v0.2</div>
        <h2>企业级多租户 AI 协同与安全沙箱工作台</h2>
        <p>统一账号治理、细粒度 RBAC 权限组与内核级沙箱隔离，为研发与业务团队提供零越权风险的智能体运行环境。</p>
        <div class="feature-list">
          <div class="feature-item">
            <div class="feature-title">统一身份与角色组管控</div>
            <div class="feature-desc">原生支持本地账号与企业 LDAP / AD 目录同步，按角色权限组精细授权模型与插件工具。</div>
          </div>
          <div class="feature-item">
            <div class="feature-title">Per-User 专属隔离沙箱</div>
            <div class="feature-desc">基于 Bubblewrap / Landlock 的独立工作区、Python 虚拟环境、磁盘配额与网络隔离策略。</div>
          </div>
        </div>
      </div>
      <div class="hero-foot">所有操作均受服务端实时鉴权与全链路安全审计保护</div>
    </section>
    <main class="form-pane">
      <h1 class="form-title">账号登录</h1>
      <p class="form-sub">${ldapEnabled ? '请使用企业域账号或管理员分配的本地账号登录' : '请使用管理员分配的工作台账号登录'}</p>
      ${modeSelectorHtml}
      <div id="error" class="error" role="alert">${initialError}</div>
      <form id="loginForm" autocomplete="on">
        <label id="userLabel" for="username">${ldapEnabled ? '域账号 / 用户名' : '用户名'}</label>
        <div class="field">
          <input id="username" name="username" type="text" autocomplete="username" placeholder="${ldapEnabled ? '输入企业域账号或邮箱前缀' : '输入用户名'}" required autofocus />
        </div>
        <label for="password">登录密码</label>
        <div class="field">
          <input id="password" class="pw-input" name="password" type="password" autocomplete="current-password" placeholder="输入密码" required />
          <button id="pwToggle" class="pw-toggle" type="button" tabindex="-1">显示</button>
        </div>
        <button id="submitBtn" class="submit-btn" type="submit">登录工作台</button>
      </form>
      <div class="footer">HttpOnly 会话签名保护 · 支持多端会话管理与即时吊销</div>
    </main>
  </div>
  <script>
    (function () {
      const form = document.getElementById('loginForm');
      const errBox = document.getElementById('error');
      const btn = document.getElementById('submitBtn');
      const pwInput = document.getElementById('password');
      const pwToggle = document.getElementById('pwToggle');
      const userLabel = document.getElementById('userLabel');
      const userInput = document.getElementById('username');
      const nextUrl = ${JSON.stringify(safeNext)};
      let authMode = ${JSON.stringify(defaultAuthMode)};

      pwToggle.addEventListener('click', function () {
        const isPw = pwInput.type === 'password';
        pwInput.type = isPw ? 'text' : 'password';
        pwToggle.textContent = isPw ? '隐藏' : '显示';
      });

      const tabs = document.querySelectorAll('.mode-tab');
      tabs.forEach(function (tab) {
        tab.addEventListener('click', function () {
          tabs.forEach(function (t) { t.classList.remove('active'); });
          tab.classList.add('active');
          authMode = tab.getAttribute('data-mode') || 'auto';
          if (authMode === 'ldap') {
            userLabel.textContent = '企业域账号 (LDAP)';
            userInput.placeholder = '输入企业域账号 (uid / sAMAccountName)';
          } else {
            userLabel.textContent = '本地用户名';
            userInput.placeholder = '输入本地用户名（如 admin）';
          }
          errBox.style.display = 'none';
        });
      });

      function showError(msg) {
        errBox.textContent = msg;
        errBox.style.display = 'block';
      }

      form.addEventListener('submit', async function (ev) {
        ev.preventDefault();
        errBox.style.display = 'none';
        btn.disabled = true;
        btn.textContent = '正在验证身份...';
        try {
          const username = userInput.value.trim();
          const password = pwInput.value;
          const res = await fetch('/auth/login', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            credentials: 'same-origin',
            body: JSON.stringify({ username, password, authMode }),
          });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) {
            showError(data.error || '登录失败，请检查账号或密码');
            btn.disabled = false;
            btn.textContent = '登录工作台';
            return;
          }
          window.location.assign(nextUrl);
        } catch (e) {
          showError('网络请求异常，请稍后重试');
          btn.disabled = false;
          btn.textContent = '登录工作台';
        }
      });
    })();
  </script>
</body>
</html>`;
}

export function sanitizeRedirectTarget(raw: string | undefined | null): string {
  if (!raw || typeof raw !== 'string') return '/';
  const trimmed = raw.trim();
  if (!trimmed.startsWith('/') || trimmed.startsWith('//') || trimmed.includes('\\')) return '/';
  if (trimmed.startsWith('/auth/login') || trimmed.startsWith('/auth/logout')) return '/';
  return trimmed;
}

function escapeHtml(text: string): string {
  return text
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}
