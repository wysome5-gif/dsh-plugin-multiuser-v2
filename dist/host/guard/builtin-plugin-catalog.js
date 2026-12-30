/**
 * Curated Chinese metadata dictionary for known business plugins.
 * Keys are normalized plugin IDs (with any leading `include:` prefix stripped).
 */
export const BUILTIN_PLUGIN_CATALOG = Object.freeze({
    // ---- basic_chat (safe) ----
    'tool-todo': {
        name: '任务清单 (Todo)',
        description: '对话内待办列表追踪，纯会话态，无宿主机访问',
        group: 'basic_chat',
        riskLevel: 'safe',
        capabilities: ['只读', '会话态'],
        tools: ['todo_read', 'todo_write'],
        recommended: true,
    },
    'tool-goal': {
        name: '目标追踪 (Goal)',
        description: '长任务目标拆解与进度管理，纯会话态',
        group: 'basic_chat',
        riskLevel: 'safe',
        capabilities: ['会话态'],
        tools: ['get_goal', 'create_goal', 'update_goal'],
        recommended: true,
    },
    'user-questions': {
        name: '互动追问服务 (User Questions)',
        description: '模型在信息不足时向用户发起选择题或澄清确认',
        group: 'basic_chat',
        riskLevel: 'safe',
        capabilities: ['只读', '会话态'],
        tools: ['ask_user_question', 'ask_user'],
        recommended: true,
    },
    'tool-ask-user': {
        name: '互动追问 (Ask User)',
        description: '对话内发起交互式选项确认与需求澄清',
        group: 'basic_chat',
        riskLevel: 'safe',
        capabilities: ['只读', '会话态'],
        tools: ['ask_user_question', 'ask_user'],
        recommended: true,
    },
    'tool-session-query': {
        name: '会话记录检索 (Session Query)',
        description: '只读检索当前用户本人会话历史与追踪链路（受 ACL 校验）',
        group: 'basic_chat',
        riskLevel: 'safe',
        capabilities: ['只读', '会话态'],
        tools: [
            'session_search',
            'session_event_search',
            'session_trace',
            'session_event_trace',
            'session_event_read',
        ],
    },
    'tool-skill': {
        name: '技能调用 (Skills)',
        description: '加载并调用已授权的只读技能说明',
        group: 'basic_chat',
        riskLevel: 'safe',
        capabilities: ['只读'],
        tools: ['skill'],
    },
    present: {
        name: '结果展示 (Present)',
        description: '结构化展示图表、卡片与富文本结果',
        group: 'basic_chat',
        riskLevel: 'safe',
        capabilities: ['只读'],
        tools: ['present'],
    },
    'tool-present': {
        name: '结果展示 (Present)',
        description: '结构化展示图表、卡片与富文本结果',
        group: 'basic_chat',
        riskLevel: 'safe',
        capabilities: ['只读'],
        tools: ['present'],
    },
    'tool-memory': {
        name: '会话记忆 (Memory)',
        description: '保存与检索当前用户会话级偏好与上下文记忆',
        group: 'basic_chat',
        riskLevel: 'safe',
        capabilities: ['会话态'],
        tools: ['memory_read', 'memory_write'],
    },
    // ---- sandbox_exec (safe inside per-user sandbox) ----
    'tool-bash': {
        name: '终端命令 (Bash)',
        description: '在用户专属隔离沙箱内执行 Shell / Python 命令',
        group: 'sandbox_exec',
        riskLevel: 'safe',
        capabilities: ['执行脚本', '沙箱读写'],
        tools: ['bash'],
    },
    'tool-pwsh': {
        name: 'PowerShell 终端',
        description: '在用户隔离沙箱内执行 PowerShell 命令',
        group: 'sandbox_exec',
        riskLevel: 'safe',
        capabilities: ['执行脚本', '沙箱读写'],
        tools: ['pwsh'],
    },
    'tool-fs': {
        name: '文件读写与编辑 (FS)',
        description: '在用户隔离工作区内读取、写入、编辑文件和图片',
        group: 'sandbox_exec',
        riskLevel: 'safe',
        capabilities: ['沙箱读写'],
        tools: ['read', 'write', 'edit', 'apply_patch', 'read_image'],
    },
    'tool-str-replace-editor': {
        name: '文本替换编辑器 (Str Replace Editor)',
        description: '在用户隔离工作区内查看、创建和精准替换文本文件',
        group: 'sandbox_exec',
        riskLevel: 'safe',
        capabilities: ['沙箱读写'],
        tools: ['str_replace_editor'],
    },
    'tool-fs-search': {
        name: '代码与文件搜索 (Glob / Grep)',
        description: '在用户隔离工作区内按文件名或正则检索内容',
        group: 'sandbox_exec',
        riskLevel: 'safe',
        capabilities: ['只读', '沙箱读写'],
        tools: ['glob', 'grep'],
    },
    'tool-jobs': {
        name: '后台任务管理 (Jobs)',
        description: '查看与控制当前用户沙箱内运行的后台任务',
        group: 'sandbox_exec',
        riskLevel: 'safe',
        capabilities: ['执行脚本'],
        tools: ['job_list', 'job_output', 'job_kill'],
    },
    'tool-workflow': {
        name: '工作流编排 (Workflow)',
        description: '在沙箱权限边界内编排多步骤工具调用流程',
        group: 'sandbox_exec',
        riskLevel: 'safe',
        capabilities: ['执行脚本'],
        tools: ['workflow'],
    },
    'tool-subagent': {
        name: '子智能体协作 (Subagent)',
        description: '派生受同等权限约束的子智能体协同完成任务',
        group: 'sandbox_exec',
        riskLevel: 'safe',
        capabilities: ['会话态'],
        tools: ['subagent'],
    },
    'tool-subagent-fork': {
        name: '子智能体分叉 (Fork)',
        description: '在当前会话上下文上分叉受限子任务',
        group: 'sandbox_exec',
        riskLevel: 'safe',
        capabilities: ['会话态'],
        tools: ['subagent_fork'],
    },
    'tool-subagent-control': {
        name: '子智能体控制',
        description: '查看与终止当前会话派生的子智能体',
        group: 'sandbox_exec',
        riskLevel: 'safe',
        capabilities: ['会话态'],
        tools: ['send_message', 'interrupt_agent', 'list_agents', 'wait_agent'],
    },
    'tool-agent-team': {
        name: '智能体协作组',
        description: '在受限权限内编排多智能体协作组',
        group: 'sandbox_exec',
        riskLevel: 'safe',
        capabilities: ['会话态'],
        tools: ['team_task_create', 'team_task_list', 'team_task_get', 'team_task_update'],
    },
    'tool-document': {
        name: '文档解析与生成 (Document)',
        description: '在用户工作区内解析、提取和生成常见办公文档',
        group: 'sandbox_exec',
        riskLevel: 'safe',
        capabilities: ['沙箱读写'],
        tools: ['document_render', 'document_convert', 'document_recalculate'],
    },
    'office-kit': {
        name: '办公文档套件 (Office Kit)',
        description: '处理 Word / Excel / PPT / PDF 等办公文件',
        group: 'sandbox_exec',
        riskLevel: 'safe',
        capabilities: ['沙箱读写'],
        tools: ['office_read', 'office_write'],
    },
    'skill-office': {
        name: '办公文档技能',
        description: '提供办公文档解析与排版的只读提示规范',
        group: 'sandbox_exec',
        riskLevel: 'safe',
        capabilities: ['只读'],
        tools: [],
    },
    'workspace-dependencies': {
        name: '工作区依赖分析',
        description: '检查当前沙箱工作区内的项目依赖状态',
        group: 'sandbox_exec',
        riskLevel: 'safe',
        capabilities: ['只读'],
        tools: [],
    },
    // ---- network_web (network risk) ----
    'tool-web': {
        name: '联网检索与网页抓取 (Web)',
        description: '访问公网搜索引擎与抓取网页内容，建议配合出口代理防内网 SSRF',
        group: 'network_web',
        riskLevel: 'network',
        capabilities: ['发起联网', '只读'],
        tools: ['web_search', 'web_fetch'],
    },
    'web-search': {
        name: '网页搜索',
        description: '通过外部搜索引擎检索实时网页信息',
        group: 'network_web',
        riskLevel: 'network',
        capabilities: ['发起联网', '只读'],
        tools: ['web_search'],
    },
    'web-fetch': {
        name: '网页抓取',
        description: '按 URL 抓取外部网页正文内容',
        group: 'network_web',
        riskLevel: 'network',
        capabilities: ['发起联网', '只读'],
        tools: ['web_fetch'],
    },
    'web-deepseek': {
        name: 'DeepSeek 联网搜索',
        description: '调用 DeepSeek 联网检索能力获取实时资讯',
        group: 'network_web',
        riskLevel: 'network',
        capabilities: ['发起联网', '只读'],
        tools: ['web_search'],
    },
    'db-advisor': {
        name: '数据库排障顾问 (DB Advisor)',
        description: '用户安装的第三方数据库排障插件（Oracle/MySQL/MariaDB/PostgreSQL/Vastbase），内置官方文档查证工具与 12 个隔离 Skills',
        group: 'third_party_mcp',
        riskLevel: 'network',
        capabilities: ['第三方插件', '发起联网', '只读'],
        tools: ['db_official_doc_lookup'],
    },
});
const PREFIX_RULES = [
    {
        match: (id) => /^web-search/.test(id),
        meta: BUILTIN_PLUGIN_CATALOG['web-search'],
    },
    {
        match: (id) => /^web-fetch/.test(id),
        meta: BUILTIN_PLUGIN_CATALOG['web-fetch'],
    },
    {
        match: (id) => /^web-deepseek/.test(id),
        meta: BUILTIN_PLUGIN_CATALOG['web-deepseek'],
    },
    {
        match: (_id, mod) => mod === '@deepseek-ai/dsh-tool-todo',
        meta: BUILTIN_PLUGIN_CATALOG['tool-todo'],
    },
    {
        match: (_id, mod) => mod === '@deepseek-ai/dsh-tool-goal',
        meta: BUILTIN_PLUGIN_CATALOG['tool-goal'],
    },
    {
        match: (_id, mod) => mod === '@deepseek-ai/dsh-tool-ask-user',
        meta: BUILTIN_PLUGIN_CATALOG['tool-ask-user'],
    },
    {
        match: (_id, mod) => mod === '@deepseek-ai/dsh-tool-bash',
        meta: BUILTIN_PLUGIN_CATALOG['tool-bash'],
    },
    {
        match: (_id, mod) => mod === '@deepseek-ai/dsh-tool-pwsh',
        meta: BUILTIN_PLUGIN_CATALOG['tool-pwsh'],
    },
    {
        match: (_id, mod) => mod === '@deepseek-ai/dsh-tool-fs',
        meta: BUILTIN_PLUGIN_CATALOG['tool-fs'],
    },
    {
        match: (_id, mod) => mod === '@deepseek-ai/dsh-tool-str-replace-editor',
        meta: BUILTIN_PLUGIN_CATALOG['tool-str-replace-editor'],
    },
    {
        match: (_id, mod) => mod === '@deepseek-ai/dsh-tool-session-query',
        meta: BUILTIN_PLUGIN_CATALOG['tool-session-query'],
    },
    {
        match: (_id, mod) => mod === '@deepseek-ai/dsh-tool-fs-search',
        meta: BUILTIN_PLUGIN_CATALOG['tool-fs-search'],
    },
    {
        match: (_id, mod) => mod === '@deepseek-ai/dsh-tool-web',
        meta: BUILTIN_PLUGIN_CATALOG['tool-web'],
    },
    {
        match: (_id, mod) => mod === '@deepseek-ai/dsh-tool-skill',
        meta: BUILTIN_PLUGIN_CATALOG['tool-skill'],
    },
    {
        match: (_id, mod) => mod === '@deepseek-ai/dsh-tool-present',
        meta: BUILTIN_PLUGIN_CATALOG['tool-present'],
    },
    {
        match: (_id, mod) => mod === '@deepseek-ai/dsh-tool-document',
        meta: BUILTIN_PLUGIN_CATALOG['tool-document'],
    },
    {
        match: (_id, mod) => mod === '@deepseek-ai/dsh-tool-jobs',
        meta: BUILTIN_PLUGIN_CATALOG['tool-jobs'],
    },
    {
        match: (_id, mod) => mod === '@deepseek-ai/dsh-tool-workflow',
        meta: BUILTIN_PLUGIN_CATALOG['tool-workflow'],
    },
    {
        match: (_id, mod) => mod === '@deepseek-ai/dsh-tool-subagent',
        meta: BUILTIN_PLUGIN_CATALOG['tool-subagent'],
    },
    {
        match: (_id, mod) => mod === '@deepseek-ai/dsh-tool-subagent-control',
        meta: BUILTIN_PLUGIN_CATALOG['tool-subagent-control'],
    },
    {
        match: (_id, mod) => mod === 'dsh-plugin-db-advisor',
        meta: BUILTIN_PLUGIN_CATALOG['db-advisor'],
    },
];
/** Canonical built-in basic chat plugin IDs derived from `BUILTIN_PLUGIN_CATALOG`. */
export const DEFAULT_BUILTIN_BASIC_CHAT_PLUGIN_IDS = Object.freeze(Object.entries(BUILTIN_PLUGIN_CATALOG)
    .filter(([, meta]) => meta.group === 'basic_chat')
    .map(([id]) => id));
/** Canonical built-in sandbox execution plugin IDs derived from `BUILTIN_PLUGIN_CATALOG`. */
export const DEFAULT_BUILTIN_SANDBOX_PLUGIN_IDS = Object.freeze(Object.entries(BUILTIN_PLUGIN_CATALOG)
    .filter(([, meta]) => meta.group === 'sandbox_exec')
    .map(([id]) => id));
/** Default built-in plugin IDs granted to regular users (all basic + sandbox, excluding web search & third-party). */
export const DEFAULT_BUILTIN_BASIC_AND_SANDBOX_PLUGIN_IDS = Object.freeze([
    ...DEFAULT_BUILTIN_BASIC_CHAT_PLUGIN_IDS,
    ...DEFAULT_BUILTIN_SANDBOX_PLUGIN_IDS,
]);
/** Canonical built-in web search / fetch plugin IDs (standalone authorization module). */
export const DEFAULT_BUILTIN_NETWORK_WEB_PLUGIN_IDS = Object.freeze(Object.entries(BUILTIN_PLUGIN_CATALOG)
    .filter(([, meta]) => meta.group === 'network_web')
    .map(([id]) => id));
/** Look up curated Chinese metadata by normalized plugin ID or exact official module name. */
export function lookupBuiltinPluginMeta(normalizedId, moduleName = '') {
    const exact = BUILTIN_PLUGIN_CATALOG[normalizedId];
    if (exact)
        return exact;
    for (const rule of PREFIX_RULES) {
        if (rule.match(normalizedId, moduleName))
            return rule.meta;
    }
    return undefined;
}
//# sourceMappingURL=builtin-plugin-catalog.js.map