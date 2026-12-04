# cred-broker 项目契约

## 来源与入口

开发源码和本机运行目录分开维护。`dong-server` 的 `cred-broker.service` 用 systemd drop-in（来源：[version config](deploy/cred-broker-version.conf)）选择 `/opt/cred-broker-releases/` 下的版本目录；当前运行 **v0.4.0**（`/opt/cred-broker-releases/v0.4.0`），程序本体仅监听 `127.0.0.1:8765`。唯一应用回滚为 `/opt/cred-broker-releases/v0.3.2`（已验证可兼容打开 `v0.4.0` schema v2 数据库并解密 legacy/scoped 记录）；更早的 `v0.3.1` / `v0.3.0` 目录已按保留规则退役，原 `v0.1.0` 不可达源码已校验归位至 `drafts/retained-history/v0.1-runtime/`。更新开发源码不会自动更新运行实例；本机部署和验收摘要见 `/home/dong/.agent-context/verification/cred-broker-latest/REPORT.md` 与 [验收记录](docs/validation.md)。生产数据库、主密钥、环境文件和管理员登录均留在本机。

部署默认使用 `compose.yaml`；Python 入口为 `python -m cred_broker`（支持子命令 `doctor`、`status [--json]`、`backup-check`、`rotate-key`）。管理台 `/admin`、管理 API `/admin/api/v1`、标准 MCP `POST /mcp`、存活检查 `/healthz`。契约详细行为见 [README](README.md)、[架构](docs/architecture.md)、[安全边界](docs/security.md)。

2026-11-25 按用户要求提供局域网入口：管理页为 `http://192.168.101.240:8765/admin`，MCP 为同源 `/mcp`，健康检查为同源 `/healthz`；家庭局域网设备无需连接 Tailscale，浏览器可用可选的 `CB_ADMIN_PASSWORD` 或原管理令牌登录，API 仍使用原管理令牌，AI 使用 MCP Bearer 鉴权。为兼容已有入口，原 Tailscale 地址 `100.127.124.36:8765` 同时保留。`cred-broker-tailnet.socket` 沿用原单元名，显式监听上述两个地址，由固定目标的 `systemd-socket-proxyd` 转发到 `127.0.0.1:8765`，不改变 broker 本体回环绑定。本机部署来源为 [socket](deploy/cred-broker-tailnet.socket) 与 [proxy service](deploy/cred-broker-tailnet.service)，代理使用独立 DynamicUser、32 MiB 内存和 16 个任务上限。不监听 `0.0.0.0`，未新增公网域名、Funnel 或 Tailscale Serve。

## v0.4.0 已上线能力与边界

本机生产已于 2026-12-04 升级至 `v0.4.0`（发行说明见 [v0.4.0 说明](docs/releases/v0.4.0.md)），合并并上线以下能力：

- **T00–T03 基线与核心边界**：隔离验收基线、已有库 `startup.prepare_store` 启动失败关闭、web/MCP 共享精确 Host/Origin 与最外层实际字节/总读取期限中间件、本地业务与审计同事务以及远端 `OutcomeUnknown` / `retryable=false` 语义。
- **SSH 私钥文件上传与连接编辑**：管理台创建/编辑 SSH 连接均支持本地读取 ≤32 KiB 的 OpenSSH/PEM 文件填入 JSON 载荷（服务端不接收 multipart 或创建上传临时文件），服务端保存前预检格式与口令加密；支持连接名称/设置/密钥受控更新，活动 grant 期间阻止范围变更（409 `active_grants`），删除连接弹窗提示受影响授权。
- **GitHub 精准扩权与单一 ToolSpec 真源（T05）**：由不可变 `ToolSpec` / `TOOL_SPECS` 统一驱动 provider schema、MCP `tools/list`（含 `annotations.readOnlyHint`）和运行时参数校验；GitHub 按当前仓库与工具逐次申请最小 installation token 权限，开放有限文件创建/更新（≤40 KiB、禁删、禁写 `.github/`、更新须带 SHA）、Issue 创建/评论/关闭与 PR 评论/关闭/合并，管理台逐项勾选并对 PR 合并展示高影响提示；不开放仓库管理、Actions/workflow 管理、Issue/PR 删除、PR 审批或任意 git push。
- **执行预算与输出边界（T04）**：`cred_broker/execution.py` 共享绝对 deadline（`ExecutionBudget`）贯穿工具调用、连接测试、多步 HTTP 分块慢滴流读取（`read1`）及子进程退出等待；每实例 2 个非等待执行槽；超时清理进程组、释放槽位、写 `timeout` 审计并返回 `isError=true` / `code=timeout` / `retryable=false`；重叠前缀秘密按长度降序脱敏；provider 与完整 MCP 响应上限 65536 字节。
- **Schema v2 门禁、分页与清理（T09）**：独立 `scoped_schema_meta`（当前版本 `2`）与单事务 `BEGIN IMMEDIATE` 原子迁移（新增 `health_status`、`credential_version` 与索引），启动、`Control.__init__` 与 `backup-check` 均在任何写操作（含 WAL 切换）前拒绝未来未知版本且不修改字节；连接/授权/审计 API 支持向后兼容的 `limit` / `cursor` 游标分页；新增 `POST /admin/api/v1/grants/prune`（默认 dry-run、保护活跃及默认保留过期授权）。
- **分类健康与 Gmail 单飞缓存（T10）**：保留 `health.{checked_at, ok}` 兼容结构，新增顶层分类 `health_status` 与 `credential_version`；Gmail 新增 128 项有界按 `(cache_key, credential_version)` 单飞刷新 token 缓存，仍每次核对 `mailbox(token)`，更新密钥或断开时失效。
- **受控离线主密钥轮换（T11）**：`python -m cred_broker rotate-key` 拒绝 live sidecar，只读核验旧密钥后在临时副本以新 nonce 重加密全部 legacy/scoped 记录（保留原 AAD），新密钥独立校验通过后再原子替换目标库，不删改旧主密钥。
- **可观测性与诊断（T12 / T08）**：所有响应（含最外层安全拒绝响应）携带清洗后的 `X-Request-Id`；新增管理认证 `GET /admin/api/v1/metrics`（低基数计数与按类别累计毫秒耗时，不含秘密）及白名单结构化日志；新增 `python -m cred_broker status [--json]` 脱敏运维状态命令。

**明确保留的未完成边界**：跨进程并发限制（仍限单 worker）、生产 LAN HTTPS（本机按用户偏好维持 LAN/Tailscale HTTP 与面板集成，如需启用见 [ADR](docs/adr/0001-lan-https.md)）及真实 Gmail/GitHub/SSH/Instabox 外部账号联调。`v0.4.0`（`936e399`）已完成公开 Git tag、CI/GHCR 容器发布（`ghcr.io/gnod-x/cred-broker@sha256:a6cb21c91719c974435e754c0ff48f2f683e162d66c584305a343ff75e50c900`）与匿名摘要复验。

## 必须保留

- 只集成外部工具服务，不做模型账号授权。Gmail、SSH、GitHub、Instabox 可建立连接；飞书和 Instagram 仅显示未支持图标，不能伪装为可调用。
- 不存在向 AI 返回原始凭证的接口。连接 settings 与 secret 用 AES-256-GCM 加密，AAD 绑定 connection ID；主密钥是严格 32 字节的二进制文件，不能 strip。主密钥文件 0400、数据库 0600。
- 一个新授权绑定单个连接、精确资源与工具、最长一天 TTL。令牌只返回一次，库存 SHA-256；管理清单、工具清单、指标和审计不含令牌或 secret。新的 scoped 表与 legacy 表隔离，不交叉认证。
- 正式入口必须经 `startup.prepare_store`；已有库缺 key/短 key 在打开 SQLite 前失败，错 key/坏密文/JSON/缺表列/未来 schema 版本/坏权限失败关闭，不造替代 key、不修旧库、不改写字节。空库 `key_pairing=unproven`；`ready` 区分已加载 key、配对、storage、schema_version 与迁移状态，不逐请求遍历解密全库。live WAL 使用正常只读连接，不用 immutable；独立 `backup-check` 与 `rotate-key` 要求无 sidecar。
- web/MCP 共用精确 Host/Origin 策略和最外层实际字节/总读取期限（默认 65536 字节 / 10 秒）。正式 Python 入口关闭 `proxy_headers`；TCP 代理丢失客户端地址，不宣称逐设备限流。
- 本地连接/授权/撤销/断开/重签发/清理和审计同事务。远端动作与 SQLite 不原子：结果无法记录时 `outcome_unknown`、`retryable=false`，MCP `isError`；不得自动重试或承诺 exactly-once。撤销或断开后拒绝所有新接纳调用，只运行一个 worker。
- 管理页 cookie HttpOnly + SameSite=Strict，HTTPS 时 Secure；仅存随机会话哈希，注销后拒绝重放、重启失效。可选 `CB_ADMIN_PASSWORD` 仅用于浏览器登录；管理 API 保留 `X-Admin-Token`；MCP Bearer 与管理认证分开。Google callback 使用浏览器绑定一次性 state、PKCE、TTL、固定配置回调地址与独立 Lax cookie。
- Gmail 只请求 `gmail.readonly`，每次操作核对 profile 邮箱，不开放发信或附件下载。GitHub App 每次按当前仓库与工具申请受限 installation token，禁止删除文件、写 `.github/`、仓库管理、Actions、PR 审批或任意 git push。SSH 固定主机公钥与专用非 root 身份，只开放预定义 systemctl/journalctl 查询与 service unit 白名单。Instabox 隔离 HOME、固定官方服务器、读写 key 分离，未配 diagnostic_key 不暴露诊断工具。
- provider 网络与子进程受 `ExecutionBudget`、每实例双槽与 65536 字节响应上限约束；HTTP 不跟随重定向、不继承环境代理，子进程不继承宿主账号凭证，超时/超限清理进程组并按长度降序脱敏已知凭证。
- 审计最多保留 5000 条，页面默认读取最近 200 条（支持游标分页）；CSV 导出仅限有限六列、31 天窗口并防公式注入。`doctor` / `status` / `backup-check` 保持只读不创建主密钥、不打印秘密。
- legacy 默认关闭，开启需 `CB_ENABLE_LEGACY=true`；不得静默复用旧授权。容器以 UID/GID 10001、只读根、无 capabilities、回环端口运行；systemd 保持 ProtectSystem/ProtectHome/NoNewPrivileges 与 192 MiB 限额。主机 root、Docker 管理员与有全权 sudo 的 AI 无法被同机软件可靠隔离。

## 验证与文档

- Python 回归套件共 15 个脚本：`test_core.py`、`test_control.py`、`test_providers.py`、`test_google.py`、`test_app.py`、`test_admin_auth.py`、`test_doctor.py`、`test_backup_check.py`、`test_ssh_transport.py`、`test_mcp_sdk.py`、`test_startup.py`、`test_http_security.py`、`test_release_regressions.py`、`test_release_notes.py`、`test_enterprise.py`。隔离 dev 环境以 `.venv/bin/python -IB` 执行（生产 venv 不含 `httpx`/`mcp`）；浏览器与容器分别以隔离 fixture 运行 `tests/test_browser.py` 与 `tests/test_container.py`。
- 测试只用临时数据库、假凭证和独立回环服务器；不连接用户真实 Gmail/仓库/SSH/Instabox 资源，报告必须区分 mock、回环/浏览器/容器验收、本机生产切换与真实上游验证。
- 发布或切换前在隔离环境完成回归、浏览器与 Compose 验收及停写 `backup-check`；清理临时项目、卷和镜像时仅限本次隔离资源，禁止全局 prune。未执行的生产 TLS 或真实上游账号验收不得写成已完成。
