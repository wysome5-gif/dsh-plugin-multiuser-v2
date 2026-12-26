-- DeepSeek Harness Multi-User Plugin v0.2 SQLite Schema
-- File permissions MUST be 0600 (readable/writable only by the DSH Host process).

PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

-- 1. 角色与权限组表 (Role Groups / Policy Templates)
CREATE TABLE IF NOT EXISTS role_groups (
  id TEXT PRIMARY KEY,
  name TEXT UNIQUE NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  is_system INTEGER NOT NULL DEFAULT 0,
  is_default INTEGER NOT NULL DEFAULT 0,
  daily_token_limit INTEGER NOT NULL DEFAULT 0,
  max_sessions INTEGER NOT NULL DEFAULT 5,
  sandbox_policy_json TEXT NOT NULL DEFAULT '{}',
  model_grants_json TEXT NOT NULL DEFAULT '[]',
  plugin_grants_json TEXT NOT NULL DEFAULT '[]',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

-- 2. 用户表（支持本地账号与 LDAP 域账号，自动兼容 v0.1 迁移）
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  username TEXT UNIQUE NOT NULL,
  display_name TEXT NOT NULL DEFAULT '',
  email TEXT NOT NULL DEFAULT '',
  auth_source TEXT NOT NULL DEFAULT 'local' CHECK (auth_source IN ('local', 'ldap')),
  external_dn TEXT,
  ldap_groups_json TEXT NOT NULL DEFAULT '[]',
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('admin', 'user')),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  group_id TEXT,
  extra_group_ids_json TEXT NOT NULL DEFAULT '[]',
  workspace_path TEXT NOT NULL,
  daily_token_limit INTEGER NOT NULL DEFAULT 0, -- 0 表示不限制（或继承权限组限制）
  max_sessions INTEGER NOT NULL DEFAULT 0,      -- 0 表示继承权限组或全局配置
  must_change_password INTEGER NOT NULL DEFAULT 0,
  expires_at INTEGER,                           -- NULL 表示永不过期
  last_login_at INTEGER,
  sandbox_policy_json TEXT NOT NULL DEFAULT '{}',
  denied_plugins_json TEXT NOT NULL DEFAULT '[]',
  note TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

-- 3. 服务端会话令牌表（支持多端管理、并发上限与即时吊销）
CREATE TABLE IF NOT EXISTS auth_sessions (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  ip_address TEXT,
  user_agent TEXT,
  auth_source TEXT NOT NULL DEFAULT 'local',
  last_seen_at INTEGER NOT NULL DEFAULT 0,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_user_id ON auth_sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_expires_at ON auth_sessions(expires_at);

-- 4. 用户直接模型授权表（与用户所属权限组合并生效）
CREATE TABLE IF NOT EXISTS user_model_grants (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  provider_id TEXT NOT NULL,           -- 如 'deepseek-official', 'openai', '*'
  model_id TEXT NOT NULL,              -- 具体模型 ID 或 '*'
  is_default INTEGER NOT NULL DEFAULT 0,
  UNIQUE(user_id, provider_id, model_id)
);
CREATE INDEX IF NOT EXISTS idx_user_model_grants_user_id ON user_model_grants(user_id);

-- 5. 用户直接插件与工具授权表（与用户所属权限组合并生效）
CREATE TABLE IF NOT EXISTS user_plugin_grants (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  plugin_id TEXT NOT NULL,             -- Host 已安装的插件/Bundle ID
  allowed_tools_json TEXT NOT NULL DEFAULT '*',
  UNIQUE(user_id, plugin_id)
);
CREATE INDEX IF NOT EXISTS idx_user_plugin_grants_user_id ON user_plugin_grants(user_id);

-- 6. DSH 会话归属表
CREATE TABLE IF NOT EXISTS sessions_acl (
  session_id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_acl_owner ON sessions_acl(owner_user_id);

-- 7. 用量统计表
CREATE TABLE IF NOT EXISTS token_usage_daily (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  usage_date TEXT NOT NULL,            -- YYYY-MM-DD (UTC)
  prompt_tokens INTEGER NOT NULL DEFAULT 0,
  completion_tokens INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (user_id, usage_date)
);

-- 8. 安全审计日志表
CREATE TABLE IF NOT EXISTS audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  timestamp INTEGER NOT NULL,
  user_id TEXT,
  action TEXT NOT NULL,                -- 如 'auth.login', 'auth.ldap', 'rpc.block', 'sandbox.exec', 'admin.grant'
  target TEXT,
  result TEXT NOT NULL CHECK (result IN ('allow', 'deny', 'error')),
  meta_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp ON audit_logs(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_user_id ON audit_logs(user_id);

-- 9. 系统动态配置表（如 LDAP 连接配置，敏感密码字段经 AES-256-GCM 加密后持久化）
CREATE TABLE IF NOT EXISTS system_settings (
  key TEXT PRIMARY KEY,
  value_json TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);
