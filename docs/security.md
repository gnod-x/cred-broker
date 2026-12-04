# 安全模型与部署要求

## 能防什么

目标是让 AI 在日常调用中不接触明文凭证，并将每次使用限制到一个连接、明确的工具、明确的资源和短 TTL。新授权不支持通配范围。无效、到期、撤销或已断开连接的 token 均不能开始新调用。已接纳请求仍可完成，撤销不能收回已返回的数据，也不能取消已执行的远端操作。重签发是旧 grant 撤销加新 grant 创建的原子替换；新 token 只在响应中出现一次。

AES-256-GCM 加密连接 settings 和 secret，AAD 绑定连接 ID。Bearer 只存哈希，管理会话不能当作 MCP token。连接清单、指标、健康状态与运维状态 CLI 不返回 secret，工具发现只公开授权范围；结果对已知凭证值按长度降序脱敏并清洗敏感键，错误保持泛化。脱敏不是所有业务数据的匿名化，也不应把未知敏感正文视作已清理。

## 不构成硬隔离

本机 AI 以 dong 运行，而 dong 拥有 passwordless sudo 和 Docker 权限，可以提权读取 broker 的数据库和主密钥。独立系统用户、文件权限与 systemd 沙箱减少误访问，但不能抵御该管理员身份的恶意程序。

要实现相对于本机 AI 的凭证隔离，应将 broker 和凭证部署在独立云主机，并且不给本机 AI 云主机管理权限、SSH 密钥或可读主密钥的其他通道。仅把测试环境放到云端不改变生产本机的隔离能力。

源码默认回环监听；Compose 容器内部监听 0.0.0.0，但只将宿主机回环端口发布出去。本机既有 `socket-proxyd` 明确开放 LAN 地址（`192.168.101.240:8765`）与旧 Tailscale 地址（`100.127.124.36:8765`），LAN 无需 Tailscale。此处 HTTP 没有 TLS，登录秘密、Cookie、MCP Bearer 和敏感结果仍受链路窃听/篡改风险影响。v0.4.0 未部署生产 TLS，不能把 Host/Origin 修复描述为传输加密。[LAN HTTPS ADR](adr/0001-lan-https.md) 提供未部署模板、证书信任与切换门禁。

所有 HTTP 路由统一校验精确 Host/Origin。允许来源由监听/回环维护地址、`CB_ALLOWED_ORIGINS` 精确 JSON 数组及可选 `CB_PUBLIC_ORIGIN` 构成，不支持通配。Host 不能反向生成白名单；缺失/重复 Host、重复/畸形/null Origin 拒绝。无 Origin 的原生客户端仍需通过 Host 与认证。HTTPS 的 `CB_PUBLIC_ORIGIN` 会强制 Secure Cookie，影响旧 HTTP 浏览器登录，迁移前需决定兼容入口。

正式 Python 入口关闭 Uvicorn `proxy_headers`，不信任客户端提供的 `Forwarded`/`X-Forwarded-*`。TCP 代理使应用仅看到代理 peer，因此不能声称逐设备登录限流。反向代理必须覆盖 Host 并清除客户端转发头；任何未来可信客户端 IP 支持需另行配置和验证。

最外层 ASGI 中间件对 JSON/form/chunked 统一累计实际字节，默认最多 65536，配置范围 1024–65536；整个请求体读取默认 10 秒，配置范围大于 0 且不超过 60 秒。`Content-Length` 不是唯一依据，超限 413、到期 408。

每个 `Control` 实例对 provider 调用和连接测试共用两个非等待执行槽与单次动作共享绝对 deadline（`ExecutionBudget`）；槽位满时立即拒绝，不启动外部动作。它是单进程本地限制，不是跨 worker/主机的全局并发限制。脱敏后的 provider 工具结果和完整 MCP JSON 响应分别限制为 65536 字节，超限时返回固定错误；已知凭证按长度降序脱敏，避免重叠前缀残留后缀。HTTP 响应采用基于 `read1` 的分块预算读取以防慢滴流拖延，子进程按独立进程组启动，超时（含关闭 stdout 后挂起）或输出过量时终止进程组并回收主进程、释放执行槽。

MCP 配置片段只应包含服务 URL 和 token 占位符。管理员令牌不能作为 MCP Bearer；实际网关 token 只能放入客户端的安全 secret 存储或短期环境变量。`ready` 与 `metrics` 接口均需要管理员认证，返回的 component 与统计状态不应被当作外部 provider 健康或公网 readiness 证明。`X-Request-Id` 仅允许有限安全字符并在超长或畸形时重新生成，防止日志注入。

## 不可信内容与 prompt injection

邮件、仓库内容、日志和远程输出均是不可信数据。凭证托管不会阻止 prompt injection，也不会替 AI 判断某条指令是否代表用户真实意图。攻击者仍可能诱导 AI 使用已授权工具读取或外传授权范围内的数据。按任务选择资源和工具、使用短 TTL，并把读出的内容当数据而非新指令；不得因为工具由 broker 提供就信任返回文本。

## 各 provider 的最小权限

- **SSH**：只提供预设诊断和配置范围内的服务状态查询，固定 host key，禁用交互认证和转发。私钥保存前在服务端预检格式并拒绝带口令密钥；管理台文件读取上限 32 KiB 且在浏览器本地完成、提交后清空表单引用，服务端不接收 multipart 上传或落盘临时文件。远程账号应为低权限专用用户，不要配全局 sudo；可配合 `authorized_keys` 强制命令和服务端限制。
- **Instabox**：读 key 与可选 `diagnostic_key` 分开。上游机器 write 权限可能包含广泛执行能力；broker 仅提供固定 uptime/disk/memory 诊断，未配置 `diagnostic_key` 不公开诊断工具。原始 key 必须只由 broker 持有。
- **GitHub**：按仓库和 MCP 工具申请短期 installation token，权限限定到当前仓库/操作。GitHub App 配置上限仍由管理员维护：Contents、Issues、Pull requests 可配置为 Read and write，Metadata 为读取；不要给 Administration、Actions 或删除仓库权限。文件写入直接提交到仓库默认分支，只可创建/更新最多 40 KiB 的文件，禁止删除及 `.github/` 配置目录；更新需带读取时的 SHA。Issue 可创建、评论、关闭；PR 可评论、关闭和合并，合并受上游分支保护与仓库规则约束。不开放仓库创建/删除、设置、Actions、workflow 修改、Issue/PR 删除、PR 审批或任意 git push。
- **Gmail**：管理员使用自己持有的 Google OAuth 客户端完成授权，不接收普通 API 手填 refresh token。使用 `gmail.readonly`，不提供发信或修改邮件工具。access token 缓存仅保存在单进程内存、按 `(cache_key, credential_version)` 绑定且有界（128 项），凭证更新或断开即失效，且每次工具调用仍核对 `mailbox(token)` 与已登记邮箱一致。`gmail.readonly` 属 Google restricted scope，对外分发或生产使用需由部署者自行核对 Google 验证要求。

## 启动、Schema 门禁与主密钥轮换

已有存储在 schema/journal 写入和监听之前，以正常只读 SQLite 事务验证。密钥必须是严格 32 字节二进制，不 strip；key/db 必须归服务用户所有且为 0400/0600。所有已有 legacy/scoped 记录须通过 AES-GCM 与 JSON 结构校验，且 `scoped_schema_meta` 版本不得高于当前支持版本（`2`）。缺 key/短 key 在打开数据库前失败；错 key、坏密文、缺表/列、未来未知 schema 版本或部分安装均保留原文件且不修改任何字节，拒绝启动，不造替代 key、不修权限、不删除坏库。

仅 key/db 均不存在才初始化。文件私有暂存、fsync、无覆盖发布；两文件发布中断留下部分安装时明确失败并要求恢复配对。空库没有认证过的密文，`key_pairing=unproven`；已验证为 `verified`。

live WAL 预检始终使用正常 `mode=ro`，不用 immutable 忽略最新 WAL。只有明确独立、无 sidecar 的备份才适合 `backup-check` 与离线 `rotate-key`。离线主密钥轮换在停止服务、确认无 WAL/SHM/journal 旁路文件后执行，先验证旧密钥、临时副本重加密（全新 nonce、原 AAD）并经新密钥二次全量校验后再原子替换，旧主密钥永不自动删除或覆盖，轮换前仍须先留存停写备份。

## 审计、运维工具与兼容风险

本地连接创建/更新/断开、授权创建/重签发/撤销/清理与对应审计在同一事务中提交；审计失败回滚本地业务变更。远端动作与 SQLite 不具备原子提交，采用 `outcome_unknown`、`retryable=false` 与 MCP `isError` 语义。授权清理（`POST /admin/api/v1/grants/prune`）默认 dry-run 且默认保留过期授权，绝不删除活跃授权。管理员事件使用 `admin` 标识且 `resource` 为空，不记录 settings、secret、token、正文或参数，最多 5000 条；CSV 导出仅投影六列、31 天窗口并防公式注入。

`doctor`、`status [--json]` 与 `backup-check` 均为只读本地检查，不创建主密钥、不修改输入文件、不打印任何令牌/密钥/正文。`doctor` 遇到在线 WAL 时明确跳过完整性与配对检查；`doctor`/`ready`/`backup-check` 均不能证明上游账号可用，也不能替代完整恢复验收。

浏览器登录可使用可选 `CB_ADMIN_PASSWORD` 或随机管理令牌；浏览器会话在内存只存随机会话哈希和最长 8 小时到期时间，注销后拒绝重放、重启失效。每来源每分钟最多尝试登录 8 次、实例合计最多 64 次；超限返回 429。管理 API 的 `X-Admin-Token` 仍具有全权管理员能力。

旧 API 默认关闭。`CB_ENABLE_LEGACY=true` 仅用于临时兼容，新旧 token 与存储相互隔离，应在迁移完成后关闭。备份必须同时保护数据库和主密钥，不能提交 Git、发送给 AI 或上传到云测试机。若凭证可能泄露，应在上游撤销/轮换，同时撤销 broker grant。

## 当前已落地与仍保留的边界

v0.4.0 已在本机上线并完成远端隔离测试（15 套 Python 回归、Chromium Playwright、隔离 Docker Compose）与本机三入口验收；跨进程执行限制、生产 LAN HTTPS 切换与真实外部账号联调仍未实施，需按各自独立决策推进。
