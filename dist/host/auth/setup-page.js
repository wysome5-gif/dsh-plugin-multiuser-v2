/**
 * Self-contained HTML first-run admin setup wizard served at `/setup`.
 */
export function renderSetupPageHtml() {
    return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>初始化超级管理员 · DeepSeek Harness</title>
  <style>
    :root {
      color-scheme: light dark;
      --bg: #f1f5f9;
      --card: #ffffff;
      --border: #e2e8f0;
      --text: #0f172a;
      --muted: #64748b;
      --accent: #2563eb;
      --accent-hover: #1d4ed8;
      --subtle: #f8fafc;
      --danger: #dc2626;
      --danger-bg: #fef2f2;
      --ok: #059669;
      --input-bg: #ffffff;
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --bg: #070b14;
        --card: #0f172a;
        --border: #1e293b;
        --text: #f1f5f9;
        --muted: #94a3b8;
        --accent: #3b82f6;
        --accent-hover: #2563eb;
        --subtle: #162033;
        --danger: #f87171;
        --danger-bg: rgba(220, 38, 38, 0.16);
        --ok: #34d399;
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
      background: var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", sans-serif;
      padding: 24px;
    }
    .card {
      width: 100%;
      max-width: 460px;
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 18px;
      padding: 36px 32px;
      box-shadow: 0 22px 54px rgba(15, 23, 42, 0.14);
    }
    .badge {
      display: inline-flex;
      align-items: center;
      gap: 7px;
      padding: 4px 10px;
      border-radius: 999px;
      background: var(--subtle);
      border: 1px solid var(--border);
      font-size: 11.5px;
      font-weight: 600;
      color: var(--accent);
      margin-bottom: 12px;
    }
    h1 {
      margin: 0 0 8px;
      font-size: 21px;
      font-weight: 700;
    }
    .subtitle {
      margin: 0 0 22px;
      color: var(--muted);
      font-size: 13px;
      line-height: 1.55;
    }
    label {
      display: block;
      font-size: 12.5px;
      font-weight: 600;
      margin-bottom: 6px;
    }
    input {
      width: 100%;
      padding: 10px 12px;
      border-radius: 10px;
      border: 1px solid var(--border);
      background: var(--input-bg);
      color: var(--text);
      font-size: 14px;
      outline: none;
      margin-bottom: 14px;
      transition: border-color 0.15s ease, box-shadow 0.15s ease;
    }
    input:focus {
      border-color: var(--accent);
      box-shadow: 0 0 0 3px rgba(59, 130, 246, 0.18);
    }
    .code-input {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      letter-spacing: 0.18em;
      text-transform: uppercase;
      font-weight: 700;
    }
    .grid-2 {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 10px;
    }
    .rules {
      padding: 10px 12px;
      border-radius: 10px;
      background: var(--subtle);
      border: 1px solid var(--border);
      font-size: 12px;
      color: var(--muted);
      margin-bottom: 16px;
      display: flex;
      flex-direction: column;
      gap: 4px;
    }
    .rule.ok { color: var(--ok); font-weight: 500; }
    button {
      width: 100%;
      padding: 11.5px 16px;
      border-radius: 10px;
      border: none;
      background: var(--accent);
      color: #ffffff;
      font-size: 14px;
      font-weight: 600;
      cursor: pointer;
    }
    button:hover { background: var(--accent-hover); }
    button:disabled { opacity: 0.65; cursor: not-allowed; }
    .error {
      display: none;
      background: var(--danger-bg);
      color: var(--danger);
      border: 1px solid rgba(220, 38, 38, 0.25);
      border-radius: 10px;
      padding: 10px 12px;
      font-size: 12.5px;
      margin-bottom: 14px;
      line-height: 1.45;
    }
    .footer {
      margin-top: 16px;
      text-align: center;
      font-size: 12px;
      color: var(--muted);
    }
  </style>
</head>
<body>
  <main class="card">
    <div class="badge">首次部署安全引导 · First-Run Setup</div>
    <h1>初始化超级管理员</h1>
    <p class="subtitle">请输入服务端启动终端输出的 8 位一次性初始化口令（Setup Code），创建首个本地超级管理员。初始化后可在控制台内继续配置 LDAP 目录与角色权限组。</p>
    <div id="error" class="error" role="alert"></div>
    <form id="setupForm" autocomplete="off">
      <label for="setupCode">一次性初始化口令（Setup Code）</label>
      <input id="setupCode" name="setupCode" class="code-input" type="text" maxlength="16" placeholder="A7K9M2PX" required autofocus />
      <div class="grid-2">
        <div>
          <label for="username">管理员登录账号</label>
          <input id="username" name="username" type="text" autocomplete="username" placeholder="admin" value="admin" required />
        </div>
        <div>
          <label for="displayName">显示名称</label>
          <input id="displayName" name="displayName" type="text" placeholder="系统管理员" />
        </div>
      </div>
      <label for="password">设置强密码</label>
      <input id="password" name="password" type="password" autocomplete="new-password" required />
      <label for="confirmPassword">确认登录密码</label>
      <input id="confirmPassword" name="confirmPassword" type="password" autocomplete="new-password" required />
      <div class="rules">
        <div id="rLen" class="rule">• 密码长度至少 8 个字符</div>
        <div id="rCls" class="rule">• 至少包含大小写字母、数字、特殊符号中的两类</div>
        <div id="rEq" class="rule">• 两次输入的密码保持一致</div>
      </div>
      <button id="submitBtn" type="submit">完成初始化并进入控制台</button>
    </form>
    <div class="footer">初始化完成后，Setup Code 将立即从服务端内存中销毁</div>
  </main>
  <script>
    (function () {
      const form = document.getElementById('setupForm');
      const errBox = document.getElementById('error');
      const btn = document.getElementById('submitBtn');
      const pw = document.getElementById('password');
      const cfm = document.getElementById('confirmPassword');
      const rLen = document.getElementById('rLen');
      const rCls = document.getElementById('rCls');
      const rEq = document.getElementById('rEq');

      function checkLive() {
        const v = pw.value;
        let cls = 0;
        if (/[a-z]/.test(v)) cls++;
        if (/[A-Z]/.test(v)) cls++;
        if (/[0-9]/.test(v)) cls++;
        if (/[^a-zA-Z0-9]/.test(v)) cls++;
        rLen.className = v.length >= 8 ? 'rule ok' : 'rule';
        rCls.className = cls >= 2 ? 'rule ok' : 'rule';
        rEq.className = v.length > 0 && v === cfm.value ? 'rule ok' : 'rule';
      }
      pw.addEventListener('input', checkLive);
      cfm.addEventListener('input', checkLive);

      function showError(msg) {
        errBox.textContent = msg;
        errBox.style.display = 'block';
      }

      form.addEventListener('submit', async function (ev) {
        ev.preventDefault();
        errBox.style.display = 'none';
        const setupCode = document.getElementById('setupCode').value.trim();
        const username = document.getElementById('username').value.trim();
        const displayName = document.getElementById('displayName').value.trim();
        const password = pw.value;
        const confirmPassword = cfm.value;

        if (password !== confirmPassword) {
          showError('两次输入的密码不一致');
          return;
        }

        btn.disabled = true;
        btn.textContent = '正在初始化...';
        try {
          const res = await fetch('/api/setup/init', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            credentials: 'same-origin',
            body: JSON.stringify({ setupCode, username, displayName, password }),
          });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) {
            showError(data.error || '初始化失败，请检查口令与密码要求');
            btn.disabled = false;
            btn.textContent = '完成初始化并进入控制台';
            return;
          }
          window.location.assign('/');
        } catch (e) {
          showError('网络异常，请稍后重试');
          btn.disabled = false;
          btn.textContent = '完成初始化并进入控制台';
        }
      });
    })();
  </script>
</body>
</html>`;
}
//# sourceMappingURL=setup-page.js.map