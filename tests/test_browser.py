"""Fixture-only browser acceptance.

Requires a dedicated test broker with fake Instabox providers. Never point this
at a real deployment: this test creates a connection/grant and deletes them.
Run: CB_TEST_FIXTURE=1 CB_TEST_ADMIN_TOKEN=... .venv/bin/python tests/test_browser.py
"""
import os
import json
import uuid
from pathlib import Path
from urllib.parse import urlparse

from playwright.sync_api import expect, sync_playwright

BASE_URL = os.environ.get("BASE_URL", "http://127.0.0.1:18765").rstrip("/")
TOKEN = os.environ.get("CB_TEST_ADMIN_TOKEN", "")


def run():
    if os.environ.get("CB_TEST_FIXTURE") != "1" or not TOKEN:
        raise SystemExit("Requires CB_TEST_FIXTURE=1 and CB_TEST_ADMIN_TOKEN for a fixture server.")
    if urlparse(BASE_URL).hostname not in {"127.0.0.1", "localhost", "::1"} or urlparse(BASE_URL).port != 18765:
        raise SystemExit("Fixture browser tests only allow a loopback BASE_URL.")
    results = Path("test-results")
    results.mkdir(exist_ok=True)
    errors = []
    allow_fixture_422 = False
    connection_label = "浏览器测试连接-" + uuid.uuid4().hex[:8]
    client_label = "browser-fixture-ai-" + uuid.uuid4().hex[:8]
    malicious_label = '<img src=x onerror="window.fixtureXssExecuted=true">'
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        context = browser.new_context(permissions=["clipboard-read", "clipboard-write"])
        page = context.new_page()
        page.add_init_script("window.fixtureXssExecuted = false")
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.on(
            "console",
            lambda message: (
                None
                if allow_fixture_422 and "status of 422" in message.text
                else errors.append(message.text)
            )
            if message.type == "error"
            else None,
        )
        response = page.goto(BASE_URL + "/")
        assert response and response.ok
        expect(page.get_by_role("heading", name="管理员登录")).to_be_visible()
        page.evaluate("document.fonts.ready")
        assert page.evaluate("Array.from(document.fonts).some((font) => font.family === 'Manrope' && font.status === 'loaded')"), "Local Manrope font did not load"
        page.screenshot(path=str(results / "login-desktop.png"), full_page=True)
        page.set_viewport_size({"width": 375, "height": 812})
        page.screenshot(path=str(results / "login-mobile.png"), full_page=True)
        page.set_viewport_size({"width": 1280, "height": 720})
        page.get_by_label("管理密码或令牌").fill(TOKEN)
        page.get_by_role("button", name="登录", exact=True).click()
        expect(page.get_by_role("heading", name="连接目录", exact=True)).to_be_visible()
        expect(page.locator("#content")).to_have_attribute("aria-busy", "false")
        page.get_by_role("button", name="运行诊断").click()
        diagnostics = page.get_by_role("dialog")
        expect(diagnostics).to_contain_text("版本")
        expect(diagnostics).to_contain_text("存储")
        expect(diagnostics).to_contain_text("主密钥")
        expect(diagnostics).to_contain_text("迁移")
        expect(diagnostics).to_contain_text("支持的服务")
        diagnostics.get_by_role("button", name="关闭窗口").click()
        admin_response = context.request.get(BASE_URL + "/admin")
        assert "default-src" in admin_response.headers.get("content-security-policy", ""), "CSP missing"
        assert admin_response.headers.get("x-content-type-options") == "nosniff"
        expect(page.locator(".provider-icon")).to_have_count(6)
        assert page.locator(".provider-icon").evaluate_all("(images) => images.every(i => i.complete && i.naturalWidth > 0)")
        for name in ("飞书", "Instagram"):
            expect(page.get_by_role("article").filter(has=page.get_by_role("heading", name=name, exact=True))).to_contain_text("暂不支持")
        search = page.get_by_role("searchbox", name="搜索服务")
        search.fill("gmail")
        expect(page.get_by_role("article").filter(has=page.get_by_role("heading", name="Gmail", exact=True))).to_be_visible()
        expect(page.get_by_role("article").filter(has=page.get_by_role("heading", name="SSH", exact=True))).to_have_count(0)
        search.fill("no-such-provider-fixture")
        expect(page.locator("article.provider-card")).to_have_count(0)
        search.fill("")
        for category, visible, absent in (("邮箱", "Gmail", "SSH"), ("代码托管", "GitHub", "Gmail"), ("远程主机", "SSH", "Gmail")):
            page.get_by_role("button", name=category, exact=True).click()
            expect(page.get_by_role("article").filter(has=page.get_by_role("heading", name=visible, exact=True))).to_be_visible()
            expect(page.get_by_role("article").filter(has=page.get_by_role("heading", name=absent, exact=True))).to_have_count(0)
        page.get_by_role("button", name="全部", exact=True).click()
        github_card = page.get_by_role("article").filter(has=page.get_by_role("heading", name="GitHub", exact=True))
        expect(github_card).to_contain_text("写入文件")
        expect(github_card).to_contain_text("关闭与合并 PR")
        expect(github_card).to_contain_text("按仓库和工具精确授权")
        for name in ("飞书", "Instagram"):
            unavailable = page.get_by_role("article").filter(has=page.get_by_role("heading", name=name, exact=True))
            expect(unavailable.get_by_role("button", name="连接", exact=True)).to_have_count(0)
        page.screenshot(path=str(results / "catalog-desktop.png"), full_page=True)

        for anchor, title in (("connections", "我的连接"), ("grants", "AI 授权"), ("audit", "操作记录"), ("catalog", "连接目录")):
            page.locator(f"nav a[href='#{anchor}']").click()
            expect(page.get_by_role("heading", name=title, exact=True)).to_be_visible()
            expect(page.locator("#content")).to_have_attribute("aria-busy", "false")
        page.locator("nav a[href='#audit']").click()
        browser_dates = page.evaluate("""() => {
          const now = new Date(); const yesterday = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1);
          const local = d => [d.getFullYear(), String(d.getMonth()+1).padStart(2,'0'), String(d.getDate()).padStart(2,'0')].join('-');
          return {date: local(yesterday), after: Math.floor(yesterday.getTime()/1000), before: Math.floor(new Date(yesterday.getFullYear(), yesterday.getMonth(), yesterday.getDate(),23,59,59).getTime()/1000)};
        }""")
        page.get_by_label("开始日期").fill(browser_dates["date"])
        page.get_by_label("结束日期").fill(browser_dates["date"])
        with page.expect_request(lambda request: "/admin/api/v1/audit/export.csv?" in request.url) as request_info, page.expect_download() as download_info:
            page.get_by_role("button", name="导出 CSV").click()
        request_url = request_info.value.url
        assert f"after={browser_dates['after']}" in request_url and f"before={browser_dates['before']}" in request_url
        download = download_info.value
        assert download.suggested_filename == "cred-broker-audit.csv"
        assert download.failure() is None
        csv_bytes = download.path().read_bytes()
        assert b"ts,client,action,connection_id,resource,outcome" in csv_bytes
        for sensitive in (TOKEN, "ibk_fixture_read_not_a_real_key"):
            assert sensitive.encode() not in csv_bytes
        download.delete()
        today = page.evaluate("""() => {
          const d = new Date(); return [d.getFullYear(), String(d.getMonth()+1).padStart(2,'0'), String(d.getDate()).padStart(2,'0')].join('-');
        }""")
        page.get_by_label("开始日期").fill(today)
        page.get_by_label("结束日期").fill(today)
        with page.expect_response(lambda response: "/admin/api/v1/audit/export.csv?" in response.url) as response_info, page.expect_download() as download_info:
            page.get_by_role("button", name="导出 CSV").click()
        assert response_info.value.status == 200, "Today's export must not use a future before timestamp"
        assert download_info.value.failure() is None
        download_info.value.delete()
        page.get_by_label("开始日期").fill("2020-01-01")
        page.get_by_role("button", name="导出 CSV").click()
        expect(page.locator("#audit-export-feedback")).to_contain_text("最多 31 天")
        page.locator("nav a[href='#catalog']").click()

        ssh_card = page.get_by_role("article").filter(has=page.get_by_role("heading", name="SSH", exact=True))
        ssh_card.get_by_role("button", name="连接", exact=True).click()
        ssh_dialog = page.get_by_role("dialog")
        ssh_file = ssh_dialog.get_by_label("选择 SSH 私钥文件", exact=True)
        ssh_key_field = ssh_dialog.get_by_label("SSH 私钥", exact=True)
        ssh_file.set_input_files({"name": "oversized-key", "mimeType": "application/octet-stream",
                                 "buffer": b"x" * 32769})
        expect(ssh_dialog).to_contain_text("文件超过 32 KiB")
        expect(ssh_key_field).to_have_value("")
        ssh_file.set_input_files({"name": "empty-key", "mimeType": "application/octet-stream", "buffer": b""})
        expect(ssh_dialog).to_contain_text("文件为空")
        expect(ssh_key_field).to_have_value("")

        # Resolve two reads out of order; the stale first selection must not win.
        page.evaluate("""() => {
          window.fixtureFileReads = [];
          window.fixtureOriginalFileText = File.prototype.text;
          File.prototype.text = function () {
            return new Promise(resolve => window.fixtureFileReads.push({name: this.name, resolve}));
          };
        }""")
        ssh_file.set_input_files({"name": "old-key", "mimeType": "application/octet-stream", "buffer": b"old"})
        ssh_file.set_input_files({"name": "new-key", "mimeType": "application/octet-stream", "buffer": b"new"})
        page.evaluate("window.fixtureFileReads[1].resolve('new-selection')")
        expect(ssh_key_field).to_have_value("new-selection")
        page.evaluate("window.fixtureFileReads[0].resolve('old-selection')")
        expect(ssh_key_field).to_have_value("new-selection")
        ssh_key_field.fill("manual-selection")
        expect(ssh_key_field).to_have_value("manual-selection")
        page.evaluate("() => { File.prototype.text = window.fixtureOriginalFileText; delete window.fixtureOriginalFileText; delete window.fixtureFileReads; }")
        fake_private_key = "-----BEGIN OPENSSH PRIVATE KEY-----\nfixture-not-a-real-key\n-----END OPENSSH PRIVATE KEY-----\n"
        ssh_file.set_input_files({
            "name": "id_ed25519",
            "mimeType": "application/octet-stream",
            "buffer": fake_private_key.encode(),
        })
        expect(ssh_key_field).to_have_value(fake_private_key)
        expect(ssh_dialog).to_contain_text("已读取文件：id_ed25519")
        ssh_dialog.get_by_label("连接名称", exact=True).fill("ssh-upload-fixture")
        ssh_dialog.get_by_label("主机", exact=True).fill("fixture.example")
        ssh_dialog.get_by_label("用户名", exact=True).fill("fixture-user")
        ssh_dialog.get_by_label("固定的 SSH 主机公钥", exact=True).fill("ssh-ed25519 AAAAFIXTURE fixture")
        ssh_dialog.get_by_label("允许的服务（每行一个）", exact=True).fill("fixture.service")
        submitted_connections = []

        def capture_ssh_connection(route):
            submitted_connections.append(route.request.post_data_json)
            route.fulfill(status=422, content_type="application/json", body='{"detail":"fixture stop"}')

        allow_fixture_422 = True
        page.route("**/admin/api/v1/connections", capture_ssh_connection)
        ssh_dialog.get_by_role("button", name="创建连接").click()
        expect(ssh_dialog.locator("#dialog-error")).to_be_visible()
        assert len(submitted_connections) == 1
        assert submitted_connections[0]["secret"]["private_key"] == fake_private_key.strip()
        assert "file" not in submitted_connections[0]
        expect(ssh_key_field).to_have_value("")
        expect(ssh_file).to_have_value("")
        page.unroute("**/admin/api/v1/connections", capture_ssh_connection)
        allow_fixture_422 = False
        page.keyboard.press("Escape")
        expect(ssh_dialog).not_to_be_visible()

        card = page.get_by_role("article").filter(has=page.get_by_role("heading", name="Instabox", exact=True))
        card.get_by_role("button", name="连接", exact=True).click()
        dialog = page.get_by_role("dialog")
        expect(dialog).to_be_visible()
        assert dialog.evaluate("(d) => d.contains(document.activeElement)"), "Dialog must receive focus"
        page.keyboard.press("Escape")
        expect(dialog).not_to_be_visible()
        expect(card.get_by_role("button", name="连接", exact=True)).to_be_focused()
        card.get_by_role("button", name="连接", exact=True).click()
        popup = page.get_by_role("dialog")
        popup.get_by_label("连接名称").fill(connection_label)
        popup.get_by_label("允许访问的机器 ID（每行一个）").fill("fixture-machine")
        popup.get_by_label("读取密钥", exact=True).fill("ibk_fixture_read_not_a_real_key")
        popup.get_by_role("button", name="创建连接").click()
        expect(popup).not_to_be_visible()
        expect(page.get_by_role("heading", name="我的连接", exact=True)).to_be_visible()
        connected = page.get_by_role("article").filter(has=page.get_by_role("heading", name=connection_label, exact=True))

        github_response = context.request.post(BASE_URL + "/admin/api/v1/connections", data=json.dumps({
            "provider": "github",
            "label": "github-permission-fixture",
            "settings": {"app_id": 12345, "installation_id": 67890,
                         "repositories": ["fixture-owner/fixture-repo"]},
            "secret": {"private_key": "synthetic-browser-fixture-only"},
        }), headers={"Content-Type": "application/json"})
        assert github_response.status == 201, "Synthetic GitHub connection fixture failed"
        github_connection_id = github_response.json()["connection"]["id"]
        github_tools = {item["name"] for item in github_response.json()["connection"]["tools"]}
        expected_github_tools = {
            "github_write_file", "github_create_issue", "github_comment_issue", "github_close_issue",
            "github_comment_pr", "github_close_pr", "github_merge_pr",
        }
        assert expected_github_tools <= github_tools, "GitHub write and merge tools must be available for explicit grants"

        page.locator("nav a[href='#grants']").click()
        page.get_by_role("button", name="新建授权").click()
        github_grant = page.get_by_role("dialog")
        github_grant.get_by_label("连接", exact=True).select_option(label="github-permission-fixture")
        for tool, label in (("github_write_file", "写入仓库文件"), ("github_create_issue", "创建 Issue"),
                            ("github_comment_issue", "评论 Issue"), ("github_close_issue", "关闭 Issue"),
                            ("github_comment_pr", "评论 Pull Request"), ("github_close_pr", "关闭 Pull Request"),
                            ("github_merge_pr", "合并 Pull Request")):
            option = github_grant.locator(f"input[name='tool'][value='{tool}']").locator("xpath=..")
            expect(option).to_contain_text(label)
        expect(github_grant).to_contain_text("只会授予下方勾选的工具")
        github_grant.locator("input[name='tool'][value='github_merge_pr']").check()
        expect(github_grant).to_contain_text("高影响授权")
        page.keyboard.press("Escape")
        expect(github_grant).not_to_be_visible()
        page.locator("nav a[href='#connections']").click()

        connected.get_by_role("button", name="测试连接").click()
        expect(popup).to_contain_text("连接测试通过。")
        popup.get_by_role("button", name="关闭窗口").click()

        # A second connection to the same provider must update the catalog without reload.
        page.locator("nav a[href='#catalog']").click()
        card.get_by_role("button", name="连接", exact=True).click()
        popup.get_by_label("连接名称").fill(malicious_label)
        popup.get_by_label("允许访问的机器 ID（每行一个）").fill("fixture-machine")
        popup.get_by_label("读取密钥", exact=True).fill("ibk_fixture_read_not_a_real_key")
        popup.get_by_role("button", name="创建连接").click()
        expect(popup).not_to_be_visible()
        malicious = page.get_by_role("article").filter(has=page.get_by_role("heading", name=malicious_label, exact=True))
        expect(malicious).to_be_visible()
        expect(malicious.locator("img[src='x']")).to_have_count(0)
        assert not page.evaluate("window.fixtureXssExecuted"), "Connection label executed HTML"
        connection_search = page.get_by_role("searchbox", name="搜索连接")
        connection_search.fill(connection_label)
        expect(connected).to_be_visible()
        expect(malicious).to_have_count(0)
        connection_search.fill("")
        page.locator("nav a[href='#catalog']").click()
        card.get_by_role("button", name="选择连接并测试", exact=True).click()
        expect(popup.get_by_role("button", name=connection_label, exact=True)).to_be_visible()
        expect(popup.get_by_role("button", name=malicious_label, exact=True)).to_be_visible()
        page.keyboard.press("Escape")
        page.locator("nav a[href='#grants']").click()
        page.get_by_role("button", name="新建授权").click()
        popup.get_by_label("AI 客户端名称").fill(client_label)
        popup.get_by_label("连接", exact=True).select_option(label=connection_label)
        before_grants = context.request.get(BASE_URL + "/admin/api/v1/grants").json()
        popup.get_by_role("button", name="签发令牌").click()
        expect(popup).to_contain_text("至少选择")
        assert context.request.get(BASE_URL + "/admin/api/v1/grants").json() == before_grants, "Empty scope created a grant"
        popup.locator("input[name='resource']").first.check()
        popup.locator("input[name='tool']").first.check()
        popup.get_by_label("有效期").select_option("900")
        # Hold the first POST to inspect real pending state without issuing twice.
        held_issues = []
        def hold_first_issue(route):
            if route.request.method == "POST":
                held_issues.append(route)
            else:
                route.continue_()
        page.route("**/admin/api/v1/grants", hold_first_issue)
        popup.get_by_role("button", name="签发令牌").click()
        expect(popup).to_have_attribute("data-issue-state", "pending")
        expect(popup.get_by_role("button", name="正在处理…")).to_be_disabled()
        expect(popup.get_by_role("button", name="取消", exact=True)).to_be_disabled()
        expect(popup.get_by_role("button", name="关闭窗口")).to_be_disabled()
        page.keyboard.press("Escape")
        expect(popup).to_be_visible()
        popup.locator("form").evaluate("(form) => form.requestSubmit()")
        assert len(held_issues) == 1, "Pending form admitted a duplicate issue request"
        assert not page.evaluate("""() => {
          const event = new Event('beforeunload', {cancelable: true});
          return window.dispatchEvent(event);
        }"""), "Pending issuance must warn before reload/unload"
        page.evaluate("location.hash = '#audit'")
        expect(page.locator("#title")).to_have_text("操作记录")
        expect(page.locator("#content")).to_have_attribute("aria-busy", "false")
        expect(popup).to_have_attribute("data-issue-state", "pending")
        held_issues[0].continue_()
        expect(popup.get_by_role("heading", name="网关令牌已签发")).to_be_visible()
        expect(popup).to_have_attribute("data-issue-state", "success")
        page.unroute("**/admin/api/v1/grants", hold_first_issue)
        gateway_token = popup.get_by_label("网关令牌", exact=True).input_value()
        assert gateway_token and gateway_token != TOKEN
        popup.get_by_role("button", name="复制令牌").click()
        expect(popup.get_by_role("status")).to_have_text("令牌已复制。")
        assert page.evaluate("navigator.clipboard.readText()") == gateway_token
        assert not page.evaluate("(token) => JSON.stringify({...localStorage,...sessionStorage}).includes(token)", gateway_token)
        popup.get_by_role("button", name="关闭窗口").click()
        assert gateway_token not in page.content()
        page.evaluate("location.hash = '#connections'")
        connected.get_by_role("button", name="删除连接").click()
        delete_confirmation = page.get_by_role("dialog")
        expect(delete_confirmation).to_contain_text("删除后将撤销 1 个有效授权")
        expect(delete_confirmation).to_contain_text(client_label)
        delete_confirmation.get_by_role("button", name="取消", exact=True).click()
        grants = context.request.get(BASE_URL + "/admin/api/v1/grants").json()
        assert gateway_token not in str(grants), "Grant GET must not return token"
        page.evaluate("location.hash = '#grants'")
        expect(page.locator("#title")).to_have_text("AI 授权")
        expect(page.locator("#content")).to_have_attribute("aria-busy", "false")
        grant = page.get_by_role("article").filter(has=page.get_by_role("heading", name=client_label, exact=True))
        grant_search = page.get_by_role("searchbox", name="搜索授权")
        grant_search.fill(client_label)
        expect(grant).to_be_visible()
        grant_search.fill("missing-grant-fixture")
        expect(grant).to_have_count(0)
        grant_search.fill("")
        expect(grant).to_contain_text("剩余")
        grant.get_by_role("button", name="重签发").click()
        reissue = page.get_by_role("dialog")
        reissue.get_by_label("新的有效期").select_option("3600")
        reissue.get_by_role("button", name="重签发并显示令牌").click()
        expect(reissue.get_by_role("heading", name="网关令牌已签发")).to_be_visible()
        next_token = reissue.get_by_label("网关令牌", exact=True).input_value()
        assert next_token and next_token != gateway_token
        assert gateway_token not in reissue.text_content()
        reissue.get_by_role("button", name="关闭窗口").click()
        assert gateway_token not in page.content()
        grants_after_reissue = context.request.get(BASE_URL + "/admin/api/v1/grants").json()["grants"]
        assert gateway_token not in str(grants_after_reissue)
        assert any(item["client"] == client_label and item["revoked_at"] is not None for item in grants_after_reissue)
        assert sum(item["client"] == client_label and item["revoked_at"] is None for item in grants_after_reissue) == 1
        grant = page.get_by_role("article").filter(has=page.get_by_role("heading", name=client_label, exact=True)).filter(has=page.get_by_role("button", name="撤销授权", exact=True))
        expect(grant).to_contain_text("剩余")
        grant.get_by_role("button", name="撤销授权").click()
        popup.get_by_role("button", name="确认", exact=True).click()
        expect(popup).not_to_be_visible()
        revoked_grants = page.get_by_role("article").filter(has=page.get_by_role("heading", name=client_label, exact=True))
        expect(revoked_grants.filter(has_text="已撤销")).to_have_count(2)
        final_grants = context.request.get(BASE_URL + "/admin/api/v1/grants").json()["grants"]
        assert all(item["revoked_at"] is not None for item in final_grants if item["client"] == client_label)

        # Commit a real fixture mutation, then discard/truncate its one-time reply.
        # Recovery must list/revoke/reissue; it must never retry a POST or recover a token.
        lost_client = "lost-reply-fixture-" + uuid.uuid4().hex[:8]
        discarded_replies = []
        def discard_issue_reply(route):
            if route.request.method != "POST":
                route.continue_()
                return
            response = route.fetch()
            assert response.status == 201
            discarded_replies.append(route.request.url)
            route.fulfill(status=200, content_type="application/json", body="{")
        page.route("**/admin/api/v1/grants", discard_issue_reply)
        page.get_by_role("button", name="新建授权").click()
        popup.get_by_label("AI 客户端名称").fill(lost_client)
        popup.get_by_label("连接", exact=True).select_option(label=connection_label)
        expect(popup).to_contain_text("若网络中断、刷新或关闭页面后未拿到令牌")
        popup.locator("input[name='resource']").first.check()
        popup.locator("input[name='tool']").first.check()
        popup.get_by_role("button", name="签发令牌").click()
        expect(popup.get_by_role("heading", name="授权签发结果待确认")).to_be_visible()
        expect(popup).to_have_attribute("data-issue-state", "unknown")
        expect(popup).to_contain_text("不会自动重试")
        expect(popup.get_by_label("网关令牌", exact=True)).to_have_count(0)
        expect(popup.get_by_role("button", name="签发令牌", exact=True)).to_have_count(0)
        expect(popup.get_by_role("button", name="关闭窗口")).to_be_enabled()
        assert len(discarded_replies) == 1
        after_loss = context.request.get(BASE_URL + "/admin/api/v1/grants").json()["grants"]
        assert sum(item["client"] == lost_client for item in after_loss) == 1
        assert all("token" not in item for item in after_loss)
        page.unroute("**/admin/api/v1/grants", discard_issue_reply)
        popup.get_by_role("button", name="刷新授权列表").click()
        expect(popup).not_to_be_visible()
        lost_grant = page.get_by_role("article").filter(
            has=page.get_by_role("heading", name=lost_client, exact=True))
        expect(lost_grant).to_have_count(1)
        page.reload()
        expect(page.locator("#content")).to_have_attribute("aria-busy", "false")
        expect(lost_grant).to_have_count(1)
        expect(page.get_by_label("网关令牌", exact=True)).to_have_count(0)
        page.route("**/admin/api/v1/grants/*/reissue", discard_issue_reply)
        lost_grant.get_by_role("button", name="重签发", exact=True).click()
        popup.get_by_role("button", name="重签发并显示令牌").click()
        expect(popup.get_by_role("heading", name="授权签发结果待确认")).to_be_visible()
        expect(popup).to_have_attribute("data-issue-state", "unknown")
        assert len(discarded_replies) == 2
        page.unroute("**/admin/api/v1/grants/*/reissue", discard_issue_reply)
        after_reissue_loss = context.request.get(BASE_URL + "/admin/api/v1/grants").json()["grants"]
        assert sum(item["client"] == lost_client for item in after_reissue_loss) == 2
        assert sum(item["client"] == lost_client and item["revoked_at"] is None for item in after_reissue_loss) == 1
        popup.get_by_role("button", name="刷新授权列表").click()
        active_lost = page.get_by_role("article").filter(
            has=page.get_by_role("heading", name=lost_client, exact=True)).filter(
            has=page.get_by_role("button", name="撤销授权", exact=True))
        active_lost.get_by_role("button", name="撤销授权", exact=True).click()
        popup.get_by_role("button", name="确认", exact=True).click()
        expect(popup).not_to_be_visible()
        cleaned_loss = context.request.get(BASE_URL + "/admin/api/v1/grants").json()["grants"]
        assert all(item["revoked_at"] is not None for item in cleaned_loss if item["client"] == lost_client)
        assert not page.evaluate("() => JSON.stringify({...localStorage,...sessionStorage}).includes('cb_')")

        # Exercise the actual AbortController timeout path without a 30-second sleep.
        # The synthetic fetch never contacts the fixture and rejects only on abort.
        timeout_client = "timeout-fixture-" + uuid.uuid4().hex[:8]
        page.evaluate("""() => {
          window.fixtureOriginalFetch = window.fetch;
          window.fixtureOriginalSetTimeout = window.setTimeout;
          window.fixtureTimeoutPosts = 0;
          window.fixtureIssueTimeout = null;
          window.setTimeout = (callback, delay, ...args) => {
            if (delay === 30000) {
              window.fixtureIssueTimeout = callback;
              return window.fixtureOriginalSetTimeout(() => {}, 600000);
            }
            return window.fixtureOriginalSetTimeout(callback, delay, ...args);
          };
          window.fetch = (input, options = {}) => {
            if (String(input).endsWith('/admin/api/v1/grants') && options.method === 'POST') {
              window.fixtureTimeoutPosts++;
              return new Promise((_resolve, reject) => options.signal.addEventListener(
                'abort', () => reject(new DOMException('Aborted', 'AbortError')), {once: true}));
            }
            return window.fixtureOriginalFetch(input, options);
          };
        }""")
        page.get_by_role("button", name="新建授权").click()
        popup.get_by_label("AI 客户端名称").fill(timeout_client)
        popup.get_by_label("连接", exact=True).select_option(label=connection_label)
        popup.locator("input[name='resource']").first.check()
        popup.locator("input[name='tool']").first.check()
        popup.get_by_role("button", name="签发令牌").click()
        expect(popup).to_have_attribute("data-issue-state", "pending")
        page.evaluate("window.fixtureIssueTimeout()")
        expect(popup.get_by_role("heading", name="授权签发结果待确认")).to_be_visible()
        expect(popup).to_have_attribute("data-issue-state", "unknown")
        assert page.evaluate("window.fixtureTimeoutPosts") == 1
        page.evaluate("""() => {
          window.fetch = window.fixtureOriginalFetch;
          window.setTimeout = window.fixtureOriginalSetTimeout;
          delete window.fixtureOriginalFetch; delete window.fixtureOriginalSetTimeout;
          delete window.fixtureIssueTimeout;
        }""")
        timeout_grants = context.request.get(BASE_URL + "/admin/api/v1/grants").json()["grants"]
        assert not any(item["client"] == timeout_client for item in timeout_grants)
        popup.get_by_role("button", name="刷新授权列表").click()
        expect(popup).not_to_be_visible()

        page.locator("nav a[href='#connections']").click()
        connected.get_by_role("button", name="删除连接").click()
        popup.get_by_role("button", name="确认", exact=True).click()
        expect(popup).not_to_be_visible()
        expect(connected).to_have_count(0)

        malicious.get_by_role("button", name="删除连接").click()
        popup.get_by_role("button", name="确认", exact=True).click()
        expect(popup).not_to_be_visible()
        expect(malicious).to_have_count(0)

        deleted_github = context.request.delete(
            BASE_URL + "/admin/api/v1/connections/" + github_connection_id)
        assert deleted_github.status == 204, "Synthetic GitHub fixture cleanup failed"

        page.locator("nav a[href='#audit']").click()
        expect(page.get_by_role("cell", name="重签发授权", exact=True)).to_have_count(2)
        expect(page.get_by_role("cell", name="重签发授权", exact=True).first).to_be_visible()
        expect(page.locator("#notice")).to_be_hidden(timeout=7000)
        page.emulate_media(reduced_motion="reduce")
        for width in (375, 768, 1024, 1440):
            page.set_viewport_size({"width": width, "height": 900})
            for anchor in ("catalog", "connections", "grants", "audit"):
                page.locator(f"nav a[href='#{anchor}']").click()
                expect(page.locator("#content")).to_have_attribute("aria-busy", "false")
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), f"{anchor} overflows at {width}"
            page.screenshot(path=str(results / f"audit-{width}.png"), full_page=True)
        page.set_viewport_size({"width": 375, "height": 812})
        for anchor in ("catalog", "connections", "grants", "audit"):
            page.locator(f"nav a[href='#{anchor}']").click()
            expect(page.locator("#content")).to_have_attribute("aria-busy", "false")
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), anchor + " overflows"
            page.screenshot(path=str(results / f"{anchor}-mobile.png"), full_page=True)
        assert not errors, "Browser errors: " + "; ".join(errors)
        context.close()
        browser.close()
    print("PASS fixture browser flows, token lifecycle, responsive layout and console")


if __name__ == "__main__":
    run()
