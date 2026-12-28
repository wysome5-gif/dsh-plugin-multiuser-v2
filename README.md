# dsh-plugin-multiuser v0.3

DeepSeek Harness（DSH `0.3.x` – `0.4.0-rc.1`）企业级多用户身份认证（本地 + LDAP / Active Directory）、角色权限组（RBAC Role Groups）与多用户轻量沙箱编排插件（Host + Client，零外部 npm 运行时依赖）。

## v0.3（DeepSeek Harness `0.4.0-rc.1` 兼容与安全加固）
- **服务注入兼容修复**：适配 DSH `0.4.0-rc.1` 将 `connection.authentication` 重命名为 `connection:authentication` 的变更；主插件改为声明 `inject = ['connection', 'connection:authentication']`（匹配 DSH `0.4.0-rc.1` 的 Cordis 关联子服务注入规则），并通过 `ctx.connection.authentication` / `ctx.get(...)` 兼容 `0.3.x` 与 `0.4.x`。
- **清单与兼容性预检**：在 `package.json` 中补齐 `dsh.manifestVersion: 1` 与 `0.4.0-rc.1` 兼容性声明，通过 DSH `0.4.0-rc.1` `evaluatePluginCompatibility` 预检。
- **Token 用量自动归集升级**：新增 `session/event` 监听（适配 `assistant/message` 与 `assistant/attempt` 的 `data.usage` 及 `data.stream` 末条 usage 块），按 `inputTokens + cacheReadTokens + cacheWriteTokens` 与 `outputTokens` 无重复计量（同时保留 `0.3.x` 的 `agent/step` / `agent/post-step` 兼容）。
- **DSH `0.4.0-rc.1` RBAC 与路径越权加固**：
  - 放行 `account/watch`、`session/searchStream`、`session/resumeQueue`、`messageFeedback/*`、`actionCards/act`、`web/listProviders`、`readAloud/*`、`officeKit/generation` 及新转发事件。
  - 拦截新增宿主绕过 / 管理命名空间与操作：`terminal`、`connectors`、`connectorAccounts`、`remoteConnection`、`execHostOption`、`deviceHub`、`schedule`、`cuaAccess`、`dynamicCordisRunner`、`liveshareShares`、`forgePanel`、`worktreeUi`、`imConnector`、`deepseekChatImport`、`pluginRegistryProbe`、`permissionPresets/set`、`workspace/updateEnvironment`、`account/signOut`、`agentPresets/select` 等。
  - 为 `workspaceFiles/*` 与 `officeKit/render` 增加严格工作区路径与符号链接防逃逸校验（`validateWorkspaceFileRpcArgs`），并禁止指定远程 `hostId`。
- **新工具沙箱路由与分类**：
  - 将 `str_replace_editor` 路由进用户隔离沙箱（严格输出 canonical string），`read_image` 校验路径与符号链接位于用户工作区内后放行原生实现，对 `tool-session-query` 补充 `session_id` ACL 二次校验。
  - 补全 `0.4.0-rc.1` 全部官方高危插件、运行时系统组件（含 `mcp-resources`、`auxiliary-model`、`action-cards` 等）与 `tool-str-replace-editor` / `tool-session-query` 的三层风险分类。

## v0.2 第一轮重构核心升级

### 1. 零依赖企业 LDAPv3 / Active Directory 深度集成
- **纯 Node.js 原生实现（零外部依赖）**：基于 `node:net` 与 `node:tls` 实现完整 ASN.1 BER 编解码与 RFC 4511 / 4513 / 4515 LDAPv3 客户端，支持 `ldap://`、`ldaps://`、`StartTLS`（OID `1.3.6.1.4.1.1466.20037`）与自定义 CA 证书校验。
- **双绑定验证策略与安全加固**：
  - 支持 **服务账号查询后绑定（Search-then-Bind）** 与 **DN / AD UPN 模板直接绑定（Direct DN）**。
  - 严格执行 RFC 4515 / RFC 4514 搜索过滤器与 DN 转义防注入；强制拦截空密码绑定（防御 RFC 4513 §5.1.2 匿名绑定漏洞）；禁止域账号覆盖本地同名管理员账号（防碰撞劫持）。
  - 支持 `memberOf` 属性读取与附加 `groupFilter` 二次检索（兼容 OpenLDAP `groupOfNames` / `posixGroup` 及 AD `1.2.840.113556.1.4.1941` 嵌套组语法）。
- **JIT 自动建号与动态控制台配置**：
  - 首次 LDAP 登录自动创建隔离账号、分配沙箱目录与 DSH 云工作区，并按 **LDAP 用户组 -> DSH 角色权限组映射规则** 自动授权。
  - 支持在管理控制台中动态修改配置（服务账号密码经 `session.key` 派生的 **AES-256-GCM** 加密落盘），并提供 **在线连通性与模拟域账号映射诊断测试器**。

### 2. 账号生命周期与角色权限组（RBAC Role Groups）治理优化
- **角色权限组继承模型**：内置 **标准成员组 / 研发工程师组 / 纯对话访客组** 三套模板并支持自定义权限组；有效权限遵循 **`权限组合并 ∪ 个人直接授权 − 个人显式排除 − 系统高危黑名单`**。
- **账号全生命周期管控**：新增账号显示名、邮箱、有效截止期（`expiresAt` 到期自动阻断登录与 RPC 并回收活跃会话）、单账号最大并发在线设备数（超出自动淘汰最旧会话）及批量账号操作（批量分配权限组、启停、踢下线、重置沙箱）。
- **纵深防御闭环**：修复 `tools/pre-execute` 自定义插件工具二次溯源校验与 `include:*` 技能裁剪前缀归一化，新增 `agent/step` 自动 Token 消耗归集计量。

### 3. 多用户沙箱编排器（`SandboxOrchestrator`）优化
- **差异化沙箱策略（按权限组 + 按个人覆盖）**：不同团队或成员可配置独立的沙箱执行模式（`enabled` 读写 / `readonly` 只读挂载 / `disabled` 禁用执行）、网络策略（`isolated` 断网 / `restricted-proxy` 受控代理 / `allow` 联网）、内存、CPU 与超时上限。
- **磁盘空间配额与内核级防写爆**：
  - 新增不跟随符号链接的快速目录空间扫描缓存与配额守卫（`SandboxDiskQuotaError`），在文件上传与写入前实时拦截超额写入。
  - `prlimit` 新增 `--fsize`（`RLIMIT_FSIZE` 单文件写入硬上限）与 `--nofile`（文件描述符上限），从内核层实时阻断 `yes > hugefile` 写爆宿主机磁盘。
- **并发信号量、进程强杀与无损文件读写**：
  - 单用户并发上限 + 宿主机全局并发池双层限流；所有运行中沙箱子进程绑定 `AbortController`，管理员踢人/禁用或点击“杀进程”时立即向进程组发送 `SIGTERM -> SIGKILL`。
  - 修复大文件 `edit`/`read` 经过 512KB stdout 缓冲导致的截断损坏问题，采用多层符号链接校验 + 临时文件原子替换（`0600`）。

### 4. 全新自适应深浅色 UI 布局
- **双栏响应式登录页与初始化向导**：支持深浅色自适应、LDAP / 本地账号分段切换、密码显隐切换与密码强度实时提示。
- **防遮挡可拖拽个人工作台胶囊 + 个人沙箱抽屉**：默认停靠右下角（支持拖拽记忆位置与一键折叠，彻底避免遮挡 DSH 原生顶栏按钮）；点击“工作台”可查看个人配额进度条、沙箱磁盘占用、浏览/上传/下载 `/workspace` 文件以及管理自己的在线登录设备。
- **7 栏左侧导航企业级管理控制台**（快捷键 `Alt+Shift+M`）：**总览看板 / 账号与会话 / 角色权限组 / LDAP 认证源 / 能力与插件矩阵 / 模型目录授权 / 沙箱监控与安全审计（支持 CSV & JSON 导出）**。

---

## 安装与验证

### 方式一：从 GitHub 直接安装到 DeepSeek Harness

```bash
dsh plugin --profile web add github:wysome5-gif/dsh-plugin-multiuser-v2
```

### 方式二：本地源码编译与测试

```bash
git clone https://github.com/wysome5-gif/dsh-plugin-multiuser-v2.git
cd dsh-plugin-multiuser-v2
npm install
npm run build
npm test
```

### 挂载本地目录到 DeepSeek Harness 验证

若之前已挂载过旧版 `dsh-plugin-multiuser`，可先移除旧路径再挂载当前目录：

```bash
# 如已安装旧版，先移除（未安装可跳过）
dsh plugin --profile web remove dsh-plugin-multiuser || true

# 挂载本地重构版 v0.3.0
dsh plugin --profile web add "$(pwd)"
```

启动本地 Web 服务验证（macOS 本机开发调试沙箱命令执行可加 `ALLOW_UNSAFE_LOCAL_EXEC=true`，Linux 生产环境安装 `bubblewrap` 后保持 `false` 即可）：

```bash
DSH_AUTH_COOKIE_SECURE=false \
DSH_SANDBOX_ENABLED=true \
ALLOW_UNSAFE_LOCAL_EXEC=false \
dsh web
```

- 首次启动若无管理员，访问 `http://127.0.0.1:<port>/setup`，输入终端打印的 8 位 `Setup Code` 初始化管理员。
- 登录后点击右下角胶囊的 **「控制台」**（或按 `Alt+Shift+M`）即可体验全新的 7 栏管理控制台、配置角色权限组及在线测试 LDAP 连接；点击 **「工作台」** 可体验个人配额、沙箱文件快传下载与在线设备管理。
