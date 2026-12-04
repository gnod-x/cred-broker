# 架构与运行边界

cred-broker 是单实例凭证代理。管理员建立连接并签发授权；AI 只获得一个授权的 Bearer token，通过 MCP 调用预设动作。系统没有返回凭证、通用 shell 或任意 URL 转发的新接口，也没有团队 RBAC、多租户或分布式控制面。

当前本机生产运行 **v0.4.0**（在 v0.3.1 T00–T03 基线与 v0.3.2 SSH 上传补丁之上，合并 T04 执行预算、T05 单一 ToolSpec 与 GitHub 精准扩权、T08 `status` 诊断、T09 Schema v2 门禁/分页/授权清理、T10 分类健康与 Gmail 单飞缓存、T11 离线主密钥轮换、T12 请求追踪与低基数指标）。各版本发布与测试状态以 [验收记录](validation.md) 为准。

## 入口与数据流

管理页面使用管理员会话；`/admin/api/v1` 提供连接、授权、审计、指标与诊断管理。管理员认证的 `GET /admin/api/v1/ready` 返回版本、storage、key、key_pairing、migrations、schema_version 和支持的 provider 列表。key 表示密钥已加载，key_pairing 是启动时扫描得到的 verified/unproven；空库没有密文可供证明，因此为 unproven。该接口不在每次请求时遍历解密全库，也不拨测外部 provider。管理员认证的 `GET /admin/api/v1/metrics` 返回进程内低基数运行快照（启动时间、在途 provider 槽位、活跃管理会话、认证拒绝计数及按 provider/outcome 聚合的调用计数与累计毫秒耗时），不含凭证、连接 ID 或高基数标签。所有 HTTP 响应（含最外层安全拒绝响应）附带安全清洗后的 `X-Request-Id`。

`GET /admin/api/v1/providers/{provider}/schema` 与 MCP `tools/list` 及运行时参数校验共用不可变 `ToolSpec` / `TOOL_SPECS` 单一真源，提供不含秘密的字段、工具、资源约束和 MCP `annotations.readOnlyHint` 声明。Gmail 只能由管理员浏览器完成 Google OAuth 回调后建立。管理会话、管理 API 令牌与 MCP Bearer 是不同的认证边界。

连接列表（`GET /admin/api/v1/connections`）、授权列表（`GET /admin/api/v1/grants`）与审计列表（`GET /admin/api/v1/audit`）默认保持原有完整/最近 200 条返回格式，同时支持可选 `limit` 与不透明 `cursor` 游标分页（分页查询在 SQL 层切片，连接分页仅解密当前页，并返回 `next_cursor` 与 `has_more`）。`POST /admin/api/v1/grants/prune` 提供可 dry-run 的过期/已撤销授权清理：默认 `dry_run=true`、`include_expired=false`，绝不删除活跃授权，默认保留过期记录以备审计追溯，实际删除与审计在同一 SQLite 事务中提交。

AI 使用无状态 Streamable HTTP `POST /mcp`，支持 initialize、initialized 通知、ping、tools/list 和 tools/call。响应使用 JSON，通知返回 202，不提供 SSE 持久流，GET 返回 405。每次请求验证 Bearer、协议及入口策略；工具调用再次读取授权。发现结果只包含授权内工具与资源。

执行路径为：哈希 token 查找授权 → 复核连接、有效期与撤销状态 → 精确核对工具、参数规格和资源 → 申请执行槽并建立 `ExecutionBudget` → provider 使用凭证执行固定操作 → 按长度降序脱敏 → 核对 65536 字节响应上限 → 记录有限审计与指标。清单不会返回 secret。

## HTTP 接收边界

web 和 MCP 共用 `HttpSecurityPolicy` 与最外层 ASGI 中间件。Host 必须匹配允许的精确 origin 的 authority；允许来源来自维护用回环地址/监听端口、`CB_ALLOWED_ORIGINS` JSON 数组和可选 `CB_PUBLIC_ORIGIN`。不能从请求 Host 反推白名单。非默认的 Compose 宿主机映射端口必须登记对应外部 origin。

请求若带 Origin，只接受规范化后的精确白名单；拒绝 null、畸形或重复 Origin，拒绝缺失/重复或未登记的 Host。没有 Origin 的原生 API/MCP 客户端仍须通过 Host 和各自认证。修改请求的 `Sec-Fetch-Site: cross-site` 会被拒绝。

中间件对所有 HTTP 路由累计实际接收字节，默认上限 65536 字节，`CB_MAX_REQUEST_BODY` 可在 1024–65536 之间配置；默认整个请求体读取期限 10 秒，`CB_BODY_READ_TIMEOUT` 必须大于 0 且不超过 60 秒。它覆盖 JSON、form 与 chunked 读取，不依赖 Content-Length 声明。超限返回 413，读取到期返回 408。这是入口读取预算，独立于 provider 动作的 `ExecutionBudget`。

正式 Python 入口显式关闭 Uvicorn 的 `proxy_headers`，并清空 `forwarded_allow_ips`。原样 TCP 代理下不信任客户端伪造的转发头；后端只能看到代理 peer，登录限流可能由所有 LAN 用户共享。TLS 与名称/信任选择见 [LAN HTTPS ADR](adr/0001-lan-https.md)。

## 启动、存储、Schema 版本门禁与密钥轮换

正式启动调用 `prepare_store(cfg)`。已有库在任何 schema/journal 写操作前检查密钥、0400/0600 权限及服务属主，并以正常 `mode=ro` 事务检查 SQLite、必需表/列、`scoped_schema_meta` 版本号及全部 legacy/scoped 密文的 AES-GCM 和 JSON 结构。已有库缺 key、短 key、错 key、坏密文、结构不完整或 schema 版本高于当前支持版本（`SCOPED_SCHEMA_VERSION = 2`）均失败关闭，不造替代 key、不修权限、不删除或改写数据库字节（`Control.__init__` 也在打开可写连接/设置 WAL 前先执行只读 schema 门禁）。

新安装仅在 key/db 均不存在时初始化：父目录 flock 串行化初始化，私有临时文件完整写入并 fsync 后，以不覆盖目标的 hard-link 发布。中断留下 key-only/db-only 时，下次启动明确拒绝，需恢复原配对。启动读取 live WAL 一律使用普通只读连接；独立 `backup-check` 与离线 `rotate-key` 要求无 WAL/SHM/journal 旁路文件。

`cred_broker/schema.py` 维护 `scoped_schema_meta` 表与单事务 `BEGIN IMMEDIATE` 原子迁移（当前版本 `2`）：

- `scoped_connections`：连接身份、provider、nonce、密文、创建时间、最近连接测试状态（`health_checked_at`、`health_ok`）、分类健康码（`health_status`）及单调递增的凭证版本（`credential_version`，每次更新 secret 时递增）。
- `scoped_grants`：client、单个 connection_id、精确资源/工具列表、token 哈希及时间状态，附带按连接与状态/创建时间组合索引。
- `scoped_audit`：时间、client、动作、连接、授权内资源与结果，附带时间索引。
- `scoped_schema_meta`：单行版本门禁记录（`id=1`、`version`、`updated_at`）。`ready` 接口中 `migrations` 区分 `current`、`incomplete` 与 `unsupported`。

已有无版本表的 v0.3.x 库在受控单事务中平滑升级并保留全部密文与授权；同时新增列均具默认值且旧版按子集列校验，实测 v0.3.2 可兼容打开 v0.4.0 数据库作为回滚版本。settings 与 secret 一并使用 AES-256-GCM 加密，AAD 绑定连接 ID；legacy AAD 保持凭证名。主密钥是严格 32 字节二进制文件，不 strip。

离线主密钥轮换由 `python -m cred_broker rotate-key`（`cred_broker/key_rotate.py`）执行：拒绝在线 sidecar，先以旧密钥只读验证完整数据库，再在临时副本以新 32 字节密钥和全新随机 nonce 重加密全部 legacy/scoped 记录（保持原 AAD 与明文语义一致），通过新密钥独立校验后再原子替换目标库；支持 `--dry-run` 与 `--generate-new-key`，不删除或覆写旧主密钥文件。

## 本地事务、外部结果、健康分类与并发

创建连接、更新连接、创建授权、撤销、断开、重签发、清理授权等本地业务修改与有限审计在同一 SQLite 事务提交；审计失败会回滚本地业务修改。存在活跃 grant 时禁止修改连接主机或资源范围（409 `active_grants`），允许更新标签或轮换同类凭证。首次签发和重签发均保护一次性 token 窗口。

远端动作与 SQLite 不能原子提交。已接纳的 provider 操作可能完成，但结果处理或本地审计失败，此时控制层使用 `OutcomeUnknown`。管理连接测试返回 `outcome_unknown` 与 `retryable=false`；MCP 在工具结果中返回 `isError`、`outcome_unknown` 和不自动重试提示。

进程内 RLock 将调用接纳与撤销、断开同步，必须只运行一个 worker，锁不跨进程。每个 `Control` 实例的两个非等待 provider 槽由工具调用和连接测试共享；过载时立即拒绝。单次动作共享绝对执行预算 `ExecutionBudget`（`cred_broker/execution.py`），贯穿 GitHub/Gmail 多步 HTTP 请求、基于 `read1` 的分块慢滴流读取以及 SSH/Instabox 子进程和退出等待；超时时清理进程组、释放执行槽、记录 `timeout` 审计，MCP 返回 `code=timeout`、`retryable=false`、`isError=true`。脱敏后的 provider 工具结果与完整 MCP JSON 响应各有 65536 字节上限。

连接测试按可操作类别归类状态与故障（`untested`、`ok`、`rate_limited`、`reauth_required`、`permission_denied`、`identity_mismatch`、`timeout`、`failed`），并将连接测试结果持久化至 `health_status`（同时保留 `health.{checked_at, ok}` 兼容字段）；普通 provider 调用记录分类指标与审计，不改写连接健康状态，也不保存上游原始错误正文或秘密。Gmail 内置有界（128 项）按 `(cache_key, credential_version)` 单飞刷新 access token 缓存，仍每次调用核对 `mailbox(token)`；凭证更新或断开连接时立即清除对应缓存项。

GitHub 工具按仓库资源和工具分别申请短期 installation token：内容只读、Issue 只读、PR 只读、内容写入、Issue 写入或 PR 写入。写操作限定为文件创建/更新（直接提交默认分支、最多 40 KiB、禁止删除和 `.github/`、更新须带读取 SHA）、Issue 创建/评论/关闭、PR 评论/关闭/合并（仅 merge/squash/rebase）。工具清单精确区分这些动作，管理员签发授权时逐项选择。GitHub App 安装授权和仓库规则仍由上游实施；无仓库管理、Actions、workflow 写入、Issue/PR 删除、PR 审批或任意 git push 工具。

## 会话、审计、运维 CLI 与兼容

浏览器登录可使用可选的 `CB_ADMIN_PASSWORD` 或原随机管理令牌；前者只接受在浏览器登录表单中，管理 API 的 `X-Admin-Token` 仍只使用随机管理令牌。登录成功后会话是随机值，内存仅存哈希和最长 8 小时到期时间；注销和重启使旧会话失效。登录按 60 秒窗口限制每来源 8 次、全实例 64 次；会话库存最多 128。

审计最多保留 5000 条，页面默认读取最近 200 条；CSV 限 31 天窗口，只有 `ts/client/action/connection_id/resource/outcome`，并防 CSV 公式注入。运维 CLI 提供只读 `doctor`、`status [--json]`、`backup-check` 与离线 `rotate-key`，全部遵循不打印秘密原则；结构化运行日志通过 `cred_broker/observability.py` 白名单字段输出。

旧凭证、grant/token 和审计表与 scoped 表隔离，不迁移或交叉认证。旧 API 默认关闭，只有 `CB_ENABLE_LEGACY=true` 才开放兼容入口。
