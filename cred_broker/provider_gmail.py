"""Read a single authorized mailbox with the Gmail read-only scope."""

from __future__ import annotations

import base64
import binascii
from collections import OrderedDict
import json
import re
import threading
import time
from html.parser import HTMLParser
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
from .execution import (
    ExecutionBudget,
    ExecutionTimeout,
    is_timeout_error,
    open_bounded,
    read_response_bounded,
)

SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
AUTHORIZE_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"
API = "https://gmail.googleapis.com/gmail/v1/users/me"
MAX_RESPONSE = 4 * 1024 * 1024
MAX_BODY = 20000
MAX_TOKEN_CACHE = 128
TOKEN_REFRESH_MARGIN = 60


class GmailProviderError(RuntimeError):
    """Sanitized Gmail/OAuth failure with a fixed public category."""

    def __init__(self, message: str, category: str = "failed"):
        super().__init__(message)
        self.category = category


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _Flight:
    __slots__ = ("lock", "waiters")

    def __init__(self):
        self.lock = threading.Lock()
        self.waiters = 0


class _AccessTokenCache:
    """Bounded in-memory access-token cache with generation-guarded single-flight refresh."""

    def __init__(self, max_entries: int = MAX_TOKEN_CACHE):
        self._max_entries = max_entries
        self._guard = threading.Lock()
        self._entries: OrderedDict[tuple[str, int], tuple[str, float]] = OrderedDict()
        self._in_flight: dict[tuple[str, int], _Flight] = {}
        self._generation = 0

    def get_or_refresh(self, cache_key: str, credential_version: int, refresher) -> str:
        key = (cache_key, credential_version)
        now = time.monotonic()
        with self._guard:
            cached = self._entries.get(key)
            if cached is not None and cached[1] > now:
                self._entries.move_to_end(key)
                return cached[0]
            entry_gen = self._generation
            flight = self._in_flight.get(key)
            if flight is None:
                flight = _Flight()
                self._in_flight[key] = flight
            flight.waiters += 1
        try:
            with flight.lock:
                now = time.monotonic()
                with self._guard:
                    cached = self._entries.get(key)
                    if cached is not None and cached[1] > now:
                        self._entries.move_to_end(key)
                        return cached[0]
                token, expires_in = refresher()
                if expires_in is not None and expires_in > TOKEN_REFRESH_MARGIN:
                    ttl = min(expires_in, 3600) - TOKEN_REFRESH_MARGIN
                    expiry = time.monotonic() + ttl
                    with self._guard:
                        if self._generation == entry_gen:
                            self._entries[key] = (token, expiry)
                            self._entries.move_to_end(key)
                            while len(self._entries) > self._max_entries:
                                self._entries.popitem(last=False)
                return token
        finally:
            with self._guard:
                flight.waiters -= 1
                if flight.waiters == 0 and self._in_flight.get(key) is flight:
                    del self._in_flight[key]

    def invalidate(self, cache_key: str) -> None:
        with self._guard:
            self._generation += 1
            stale = [key for key in self._entries if key[0] == cache_key]
            for key in stale:
                self._entries.pop(key, None)

    def clear(self) -> None:
        with self._guard:
            self._generation += 1
            self._entries.clear()


_TOKEN_CACHE = _AccessTokenCache()


def invalidate_token_cache(cache_key: str | None = None) -> None:
    """Evict cached OAuth access tokens for one connection or all connections."""
    if cache_key is None:
        _TOKEN_CACHE.clear()
    else:
        _TOKEN_CACHE.invalidate(cache_key)


def _classify_http_error(exc: HTTPError, url: str, *, budget: ExecutionBudget | None = None) -> str:
    code = getattr(exc, "code", None)
    if code == 429:
        return "rate_limited"
    if code == 401:
        return "reauth_required"
    if code == 403:
        return "permission_denied"
    if code == 400 and url == TOKEN_URL:
        try:
            body = read_response_bounded(exc, 4096, budget)
            data = json.loads(body)
            if isinstance(data, dict) and data.get("error") == "invalid_grant":
                return "reauth_required"
        except ExecutionTimeout:
            raise
        except Exception as err:
            if is_timeout_error(err) or (budget and time.monotonic() >= budget.deadline):
                raise ExecutionTimeout("Google request timed out") from None
    return "failed"


def google_json(url: str, *, access_token: str | None = None, forms: dict | None = None,
                budget: ExecutionBudget | None = None) -> dict:
    headers = {"Accept": "application/json"}
    if access_token:
        headers["Authorization"] = "Bearer " + access_token
    data = None
    if forms is not None:
        data = urlencode(forms).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    try:
        with open_bounded(Request(url, data=data, headers=headers), step_timeout=10,
                          budget=budget, opener_builder=build_opener, no_redirect_cls=NoRedirect) as response:
            payload = read_response_bounded(response, MAX_RESPONSE, budget)
        result = json.loads(payload)
        if not isinstance(result, dict):
            raise ValueError("expected JSON object")
        return result
    except ExecutionTimeout:
        raise
    except HTTPError as exc:
        try:
            if budget and time.monotonic() >= budget.deadline:
                raise ExecutionTimeout("Google request timed out") from None
            category = _classify_http_error(exc, url, budget=budget)
        finally:
            try:
                exc.close()
            except Exception:
                pass
        raise GmailProviderError("Google 连接失败或返回了无效响应", category=category) from None
    except (URLError, OSError, ValueError) as exc:
        if is_timeout_error(exc) or (budget and time.monotonic() >= budget.deadline):
            raise ExecutionTimeout("Google request timed out") from None
        raise GmailProviderError("Google 连接失败或返回了无效响应", category="failed") from None


def access_from(response: dict) -> str:
    if "scope" in response:
        scope = response["scope"]
        if not isinstance(scope, str) or set(scope.split()) != {SCOPE}:
            raise GmailProviderError("Google 授权范围与 Gmail 只读权限不匹配", category="permission_denied")
    token = response.get("access_token")
    if not isinstance(token, str) or not token or len(token) > 4096 or any(ch.isspace() for ch in token):
        raise GmailProviderError("Google 未返回有效的访问令牌", category="reauth_required")
    return token


def mailbox(access_token: str, *, budget: ExecutionBudget | None = None) -> str:
    result = google_json(API + "/profile", access_token=access_token, budget=budget)
    email = result.get("emailAddress")
    if not isinstance(email, str) or len(email) > 254 or not re.fullmatch(r"[^@\s]+@[^@\s]+", email):
        raise GmailProviderError("Google 未返回有效的邮箱地址", category="failed")
    return email.lower()


def _refresh_raw(secret: dict, *, budget: ExecutionBudget | None = None) -> tuple[str, int | None]:
    response = google_json(TOKEN_URL, forms={
        "client_id": secret["client_id"],
        "client_secret": secret["client_secret"],
        "refresh_token": secret["refresh_token"],
        "grant_type": "refresh_token",
    }, budget=budget)
    token = access_from(response)
    raw_expires = response.get("expires_in")
    expires_in = raw_expires if type(raw_expires) is int and raw_expires > 0 else None
    return token, expires_in


def _refresh(secret: dict, *, budget: ExecutionBudget | None = None,
             cache_key: str | None = None, credential_version: int = 1) -> str:
    if not cache_key:
        token, _ = _refresh_raw(secret, budget=budget)
        return token
    return _TOKEN_CACHE.get_or_refresh(
        cache_key, credential_version, lambda: _refresh_raw(secret, budget=budget)
    )


class _PlainText(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.hidden: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag in {"script", "style", "head", "template", "noscript"}:
            self.hidden.append(tag)
        if tag in {"br", "p", "div", "li", "tr"} and not self.hidden:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if self.hidden and tag == self.hidden[-1]:
            self.hidden.pop()

    def handle_data(self, data):
        if not self.hidden:
            self.parts.append(data)


def _message_body(root: dict) -> str:
    todo = [root]
    html_text = ""
    seen = 0
    while todo and seen < 128:
        part = todo.pop()
        seen += 1
        if not isinstance(part, dict):
            continue
        if part.get("filename"):
            continue
        parts = part.get("parts")
        if isinstance(parts, list):
            todo.extend(reversed(parts[:128]))
        mime = part.get("mimeType")
        data = part.get("body")
        encoded = data.get("data") if isinstance(data, dict) else None
        if mime not in {"text/plain", "text/html"} or not isinstance(encoded, str):
            continue
        if not re.fullmatch(r"[A-Za-z0-9_\-=]*", encoded):
            continue
        encoded = encoded[:MAX_BODY * 8]
        try:
            decoded = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)).decode("utf-8", "replace")
        except (binascii.Error, ValueError):
            continue
        if mime == "text/plain" and decoded.strip():
            return decoded[:MAX_BODY]
        if not html_text:
            text_parser = _PlainText()
            text_parser.feed(decoded)
            text_parser.close()
            html_text = "".join(text_parser.parts).strip()[:MAX_BODY]
    return html_text


def _scrub(value, token):
    if isinstance(value, str):
        return value.replace(token, "***")
    if isinstance(value, list):
        return [_scrub(item, token) for item in value]
    if isinstance(value, dict):
        return {key: _scrub(item, token) for key, item in value.items()}
    return value


def test_connection(settings: dict, secret: dict, *, budget: ExecutionBudget | None = None,
                    cache_key: str | None = None, credential_version: int = 1) -> dict:
    if cache_key:
        invalidate_token_cache(cache_key)
    token = _refresh(secret, budget=budget, cache_key=cache_key, credential_version=credential_version)
    email = mailbox(token, budget=budget)
    if email != settings["email"].lower():
        if cache_key:
            invalidate_token_cache(cache_key)
        raise GmailProviderError("授权邮箱与连接登记的邮箱不一致", category="identity_mismatch")
    return _scrub({"email": email}, token)


def call(action: str, resource: str, arguments: dict, settings: dict, secret: dict,
         *, budget: ExecutionBudget | None = None,
         cache_key: str | None = None, credential_version: int = 1) -> dict:
    if resource.lower() != settings["email"].lower():
        raise ValueError("邮箱资源不匹配")
    if action not in {"search", "read"}:
        raise ValueError("未知 Gmail 动作")
    if action == "search":
        query, limit = arguments.get("query", ""), arguments.get("limit", 10)
        if set(arguments) - {"query", "limit"} or not isinstance(query, str) or len(query) > 256:
            raise ValueError("搜索条件无效")
        if type(limit) is not int or not 1 <= limit <= 25:
            raise ValueError("搜索条数应为 1 至 25")
        token = _refresh(secret, budget=budget, cache_key=cache_key, credential_version=credential_version)
        if mailbox(token, budget=budget) != settings["email"].lower():
            if cache_key:
                invalidate_token_cache(cache_key)
            raise GmailProviderError("授权邮箱与连接登记的邮箱不一致", category="identity_mismatch")
        data = google_json(API + "/messages?" + urlencode({
            "q": query, "maxResults": limit, "fields": "messages(id,threadId),resultSizeEstimate",
        }), access_token=token, budget=budget)
        matches = data.get("messages", [])
        if not isinstance(matches, list):
            raise GmailProviderError("Gmail 搜索结果格式无效", category="failed")
        messages = [
            {"id": entry["id"], "thread_id": str(entry.get("threadId", ""))[:128]}
            for entry in matches[:limit]
            if isinstance(entry, dict) and isinstance(entry.get("id"), str) and len(entry["id"]) <= 128
        ]
        return _scrub({"messages": messages, "count": len(messages)}, token)
    if action == "read":
        mid = arguments.get("message_id")
        if set(arguments) != {"message_id"} or not isinstance(mid, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", mid):
            raise ValueError("邮件 ID 无效")
        token = _refresh(secret, budget=budget, cache_key=cache_key, credential_version=credential_version)
        if mailbox(token, budget=budget) != settings["email"].lower():
            if cache_key:
                invalidate_token_cache(cache_key)
            raise GmailProviderError("授权邮箱与连接登记的邮箱不一致", category="identity_mismatch")
        data = google_json(API + f"/messages/{mid}?format=full", access_token=token, budget=budget)
        payload = data.get("payload")
        if not isinstance(payload, dict):
            raise GmailProviderError("Gmail 邮件格式无效", category="failed")
        headers = {}
        raw_headers = payload.get("headers", [])
        if not isinstance(raw_headers, list):
            raw_headers = []
        for field in raw_headers[:250]:
            if not isinstance(field, dict):
                continue
            name = str(field.get("name", "")).lower()
            if name in {"subject", "from", "to", "date"}:
                headers.setdefault(name, str(field.get("value", ""))[:4096])
        return _scrub({"id": mid, "headers": headers, "body": _message_body(payload),
                       "snippet": str(data.get("snippet", ""))[:1000]}, token)
    raise ValueError("未知 Gmail 动作")
