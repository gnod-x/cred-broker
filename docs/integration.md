# 集成与运维

## 当前部署与应用回滚（2026-12-04）

本机现役目录为 `/opt/cred-broker-releases/v0.4.0`；唯一应用回滚为 `/opt/cred-broker-releases/v0.3.2`（已实测可对 `v0.4.0` schema v2 合成库通过 `backup-check` 并解密 legacy/scoped 记录，返回 `migrations=current`）。更早的 `v0.3.1` 与 `v0.3.0` 历史目录已按统一保留规则退役；原 `v0.1` 不可达源码已校验归位至 `drafts/retained-history/v0.1-runtime/`（不提交到 Git）。停写前独立备份保存在 root 私有目录 `/var/backups/cred-broker/pre-v0.4.0-20261204/`。

回滚须评估具体故障后执行，并在维护窗口仅切换 systemd 版本 drop-in，保持单 worker、broker 身份、原主密钥/数据库、192 MiB 限额与 LAN/Tailscale 入口代理不变，切换后核对 `ready`、认证和受影响业务；不要用旧数据库覆盖后续授权和审计。

Cred Broker 适合由个人或小团队自部署，再让 AI 通过短期网关授权访问必要资源。例如为代码助手开放单个仓库的精确读取/写作/协作工具，为运维助手开放指定 systemd 服务状态与日志，为邮件助手开放自己的只读 Gmail。每项任务单独签发授权，任务结束即撤销。

## 浏览器管理登录

`CB_ADMIN_TOKEN` 仍是管理 API 的随机凭证，也保留为浏览器应急登录方式（至少 32 字符）。若不希望记忆随机值，可在私有环境中增加至少 12 个字符的 `CB_ADMIN_PASSWORD`；它只接受管理页面登录，不可作为 `X-Admin-Token` 或 MCP Bearer。修改 systemd 环境文件后执行受控重启，先用新密码登录，再用原令牌验证管理 API；不要把密码写入仓库、日志或聊天记录。

## 第三方项目如何接入

1. 部署 broker，由管理员建立连接；上游凭证只进入 broker。
2. 管理员为 AI 客户端签发精确的资源、工具与 TTL，最长 24 小时。
3. 支持 HTTP MCP 的客户端连接 `/mcp`，在 `Authorization` 中发送该 grant 的 Bearer。管理令牌只用于管理 API，不交给 AI。
4. 用官方 SDK 的初始化、工具发现、调用和撤销流程验证集成，再记录实际测试过的客户端与版本。

管理 API 使用 `X-Admin-Token` 或已登录的浏览器会话；不能把管理 API 暴露给只应拥有工具权限的 AI。`GET /admin/api/v1/providers/{provider}/schema`、MCP `tools/list`（含 `annotations.readOnlyHint`）和运行时参数校验共用 `ToolSpec` / `TOOL_SPECS` 单一真源：

```json
{
  "provider": "instabox",
  "schema": {
    "auth_mode": "api_key",
    "settings": {"type": "object"},
    "secret": {"type": "object"},
    "tools": [],
    "resource_constraints": {"source": "connection.resources"}
  }
}
```

完整响应描述必填/可选字段、`writeOnly` secret、工具参数及范围约束，不带已保存的值。实际权限以服务端校验和 `/mcp` 的工具发现为准。飞书、Instagram 等未支持 provider 返回 404。

### GitHub 连接与按工具最小权限

GitHub 连接的工具按仓库和操作分开授权。App 后台需为 `Contents`、`Issues`、`Pull requests` 开启 Read and write（`Metadata` 只读/必需），并仅安装到目标仓库。每次动作只申请当前仓库所需最小 installation token 权限：

- 读取内容 / Issue / PR 分别申请 `contents: read`、`issues: read`、`pull_requests: read`。
- `github_write_file` 申请 `contents: write`（直接提交到默认分支、最大 40 KiB、禁删、禁写 `.github/`、更新须带读取 SHA）。
- `github_create_issue` / `github_comment_issue` / `github_close_issue` 申请 `issues: write`，其中评论与关闭会在写入前核对目标不是 PR。
- `github_comment_pr` / `github_close_pr` 申请 `pull_requests: write`，其中 `github_comment_pr` 写入前核对目标确为 PR。
- `github_merge_pr` 申请 `contents: write`（GitHub REST API 合并端点要求对目标分支写入内容权限），仅接受 `merge`/`squash`/`rebase` 且继续受上游分支保护与规则集约束。

网关不开放仓库管理、Actions/workflow 修改、Issue/PR 删除、PR 审批或任意 git push。

### 连接更新、授权重签发与清理

- `PATCH /admin/api/v1/connections/{id}` 接受 `label`、`settings` 和/或 `secret`，拒绝未知字段；相同值更新按无操作返回。只轮换密钥会递增 `credential_version`、立即使对应 Gmail token 缓存失效并保留现有授权；若存在有效授权，更改主机或资源范围会返回 `409 active_grants`，需先撤销授权。SSH 私钥在创建或轮换时预检格式且拒绝带口令私钥；连接测试与连接更新/删除串行化。
- `POST /admin/api/v1/grants/{id}/reissue` 在同一事务中撤销旧 grant 并创建同范围新 grant，新 token 只返回一次。
- `GET /admin/api/v1/connections`、`GET /admin/api/v1/grants` 与 `GET /admin/api/v1/audit` 默认保持原有列表格式，同时支持可选 `limit` 与 `cursor` 游标分页（连接分页在 SQL 层切片并仅解密当前页）。
- `POST /admin/api/v1/grants/prune` 支持安全清理历史无效授权：默认 `dry_run=true`、`include_expired=false`，绝不删除活跃授权，默认保留过期记录以备审计追溯，实际删除与审计同事务提交。

## 精确入口配置、执行预算与结果未知处理

外部 LAN/代理入口必须逐项列入 `CB_ALLOWED_ORIGINS`，例如：

```dotenv
CB_ALLOWED_ORIGINS=["http://192.168.101.240:8765"]
CB_MAX_REQUEST_BODY=65536
CB_BODY_READ_TIMEOUT=10
```

修改 Compose 环境后使用 `docker compose up -d --force-recreate`，`restart` 不会重新加载环境变量。统一接收边界对 JSON/form/chunked 累计实际接收字节（默认 64 KiB / 10 秒，超限 413、到期 408），并关闭 `proxy_headers`；所有响应（含入口拒绝响应）均携带清洗后的 `X-Request-Id`。

provider 调用与连接测试共享每实例两个非等待执行槽与单次动作绝对期限 `ExecutionBudget`（贯穿多步 HTTP 响应头、chunked 帧/尾与错误正文读取、以及 SSH/Instabox 子进程和退出等待）；超时时终止进程组、释放执行槽、记录 `timeout` 审计，MCP 返回 `isError=true`、`code=timeout`、`retryable=false`。脱敏后的 provider 结果与完整 MCP 响应各有 64 KiB 上限；已知凭证按长度降序脱敏。

本机保留既有 LAN HTTP 与 Tailscale 入口，适合家庭内网通过面板集成使用；如部署者需要启用 HTTPS 反向代理，证书、域名、客户端信任和 Secure Cookie 切换门禁见 [LAN HTTPS ADR](adr/0001-lan-https.md)。

管理连接测试可能返回 `outcome=outcome_unknown`、`retryable=false`；MCP `tools/call` 使用 `isError=true` 并提示不得自动重试。本地修改与审计同事务，但远端动作不在 SQLite 事务内；一次性 token 响应丢失时，先刷新授权列表核对后再撤销或重签发。

## 排障、指标、健康分类与记录导出

- `/healthz` 只证明进程响应；认证后的 `GET /admin/api/v1/ready` 返回 `version`、`storage`、`key`、`key_pairing`、`migrations`、`schema_version`（当前 `2`）与支持的 provider 列表，不逐请求遍历解密全库，也不拨测外部服务。
- 认证后的 `GET /admin/api/v1/metrics` 返回进程内低基数运行快照（启动时间、在途槽位、活跃管理会话、认证拒绝计数及按 provider/outcome 聚合的调用计数与累计毫秒耗时），不含秘密或高基数标签。
- 连接测试保留兼容字段 `health.{checked_at, ok}` 并新增顶层分类 `health_status`（`untested` / `ok` / `rate_limited` / `reauth_required` / `permission_denied` / `identity_mismatch` / `timeout` / `failed`）与 `credential_version`。
- 本地只读运维命令：`python -m cred_broker doctor` 与 `python -m cred_broker status [--json]`，均不外联、不创建主密钥、不打印秘密。
- 审计页面默认显示最近 200 条（支持游标分页），CSV 导出（`GET /admin/api/v1/audit/export.csv`）最多查询 31 天窗口、投影六列并防公式注入。

## 备份、恢复演练与离线主密钥轮换

1. 停止实例写入，备份完整数据卷与独立部署配置到加密存储，记录 Git tag / 镜像摘要。
2. 保留原始备份；在隔离副本上使用 SQLite backup API 导出独立快照并对导出目标执行 `PRAGMA journal_mode=DELETE`，避免携带 WAL/SHM 旁路文件。
3. 运行 `python -m cred_broker backup-check --db /secure/backup/broker.db --key /secure/backup/master.key` 核验完整性、schema 版本门禁（拒绝未来版本与残缺当前版本）及全部 legacy/scoped 密文配对。
4. 如需轮换主密钥，先完成停服与独立备份，确认无 `-wal/-shm/-journal` 旁路文件，再执行：
   ```bash
   python -m cred_broker rotate-key \
     --db /secure/offline/broker.db \
     --old-key /secure/offline/master.key \
     --new-key /secure/offline/master.new.key \
     --generate-new-key --dry-run
   ```
   确认演练通过后去掉 `--dry-run` 执行正式轮换；命令会在临时副本以新 nonce 重加密（保持原 AAD）、用新密钥独立全量校验后再原子替换目标库，绝不删除或覆写旧主密钥。
5. 在独立环境恢复数据库与新/旧配对主密钥（权限 `0600`/`0400`、属主服务用户），单 worker 启动后验证连接解密、工具发现与撤销边界，再切回生产。

## 贡献与后续方向

优先贡献可复现的客户端接入示例、provider 契约测试、文档与部署经验，流程见 [贡献指南](../CONTRIBUTING.md)。多租户、RBAC、跨进程多 worker 并发控制与自动外发 webhook 需单独设计验证，当前不提供。各版本隔离验收与公开镜像证据以 [验收记录](validation.md) 为准。
