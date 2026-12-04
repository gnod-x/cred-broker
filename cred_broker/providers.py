"""Narrow, credential-injecting provider adapters."""
from __future__ import annotations

import base64
import copy
from dataclasses import dataclass
import json
import os
import re
import selectors
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from . import ssh_exec
from .execution import (
    ExecutionBudget,
    ExecutionTimeout,
    is_timeout_error,
    open_bounded,
    read_response_bounded,
)

HEAD = "https://api.github.com"
UNIT = r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}\.service"
MACHINE = r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}"
REPOSITORY = r"[A-Za-z0-9][A-Za-z0-9-]{0,99}/[A-Za-z0-9_.-]{1,100}"
EMAIL = r"[^\s@]+@[^\s@]+"
HOST = r"[A-Za-z0-9][A-Za-z0-9.:-]*"
SSH_USER = r"[a-z_][a-z0-9_-]{0,31}"
HOST_KEY = r"(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)) [A-Za-z0-9+/]+={0,2}"
INSTABOX_KEY = r"ibk_[A-Za-z0-9_.-]+"
LIMIT = 65536
# Keep the final provider payload bounded before it reaches MCP or the audit
# path. Individual upstream/process readers have their own limits, but a list
# of many bounded items can still grow beyond the response budget.
RESULT_LIMIT = LIMIT

NAMES = {
    "gmail": ("Gmail", "搜索和读取已授权邮箱的邮件"),
    "ssh": ("SSH", "查看指定服务的状态与日志"),
    "github": ("GitHub", "按仓库和工具分别授权读取、内容修改、Issue/PR 协作与合并"),
    "instabox": ("Instabox", "查看机器状态，按需开放固定诊断"),
    "feishu": ("飞书", "暂不支持"),
    "instagram": ("Instagram", "暂不支持"),
}


class InvalidSSHPrivateKey(ValueError):
    """A safe public validation category for an unusable SSH private key."""

    def __init__(self, code):
        super().__init__("Invalid SSH private key")
        self.code = code if code in {"invalid_private_key", "encrypted_private_key"} else "invalid_private_key"


class ProviderError(RuntimeError):
    """Sanitized provider failure carrying a fixed public category."""

    CATEGORIES = frozenset({
        "rate_limited", "reauth_required", "permission_denied", "identity_mismatch", "failed",
    })

    def __init__(self, message: str, category: str = "failed"):
        super().__init__(message)
        self.category = category if category in self.CATEGORIES else "failed"


@dataclass(frozen=True)
class ToolSpec:
    """Single source of truth for admin schema, MCP discovery, and runtime validation."""

    provider: str
    action: str
    description: str
    properties: dict
    required: tuple[str, ...]
    read_only: bool = True
    requires_secret: tuple[str, ...] = ()

    @property
    def name(self) -> str:
        return f"{self.provider}_{self.action}"


FIELDS = {
    "gmail": (("email",), (), ("client_id", "client_secret", "refresh_token"), ()),
    "ssh": (("host", "port", "user", "host_key", "services"), (), ("private_key",), ()),
    "github": (("app_id", "installation_id", "repositories"), (), ("private_key",), ()),
    "instabox": (("machines",), (), ("read_key",), ("diagnostic_key",)),
}
STRING = {"type": "string"}
COUNT = {"type": "integer", "minimum": 1, "maximum": 100}
POSITIVE_INT32 = {"type": "integer", "minimum": 1, "maximum": 2147483647}
GMAIL_MESSAGE_ID = r"[A-Za-z0-9_-]{1,128}"
SHA1_HEX = r"[0-9a-fA-F]{40}"

TOOL_SPECS: dict[str, dict[str, ToolSpec]] = {
    "gmail": {
        "search": ToolSpec(
            "gmail", "search", "Search email",
            {"query": {"type": "string", "minLength": 1, "maxLength": 256},
             "limit": {"type": "integer", "minimum": 1, "maximum": 25}},
            ("query",), read_only=True,
        ),
        "read": ToolSpec(
            "gmail", "read", "Read email",
            {"message_id": {"type": "string", "minLength": 1, "maxLength": 128, "pattern": GMAIL_MESSAGE_ID}},
            ("message_id",), read_only=True,
        ),
    },
    "ssh": {
        "status": ToolSpec(
            "ssh", "status", "Read systemd service status",
            {"unit": {"type": "string", "minLength": 1, "maxLength": 2048, "pattern": UNIT}},
            ("unit",), read_only=True,
        ),
        "logs": ToolSpec(
            "ssh", "logs", "Read recent service logs",
            {"unit": {"type": "string", "minLength": 1, "maxLength": 2048, "pattern": UNIT}, "lines": COUNT},
            ("unit",), read_only=True,
        ),
    },
    "github": {
        "contents": ToolSpec(
            "github", "contents", "Read repository contents",
            {"path": {"type": "string", "minLength": 1, "maxLength": 2048,
                      "serverValidation": "Nonempty slash-separated segments; no dot segments or backslashes."}},
            (), read_only=True,
        ),
        "issues": ToolSpec("github", "issues", "List repository issues", {"limit": COUNT}, (), read_only=True),
        "pulls": ToolSpec("github", "pulls", "List repository pull requests", {"limit": COUNT}, (), read_only=True),
        "write_file": ToolSpec(
            "github", "write_file",
            "Create or update a file directly on the default branch (never delete)",
            {
                "path": {"type": "string", "minLength": 1, "maxLength": 1024,
                         "serverValidation": "Nonempty slash-separated segments; no dot segments or backslashes."},
                "content": {"type": "string", "minLength": 1, "maxLength": 40960,
                            "serverValidation": "At most 40 KiB UTF-8; .github paths are not writable."},
                "message": {"type": "string", "minLength": 1, "maxLength": 256,
                            "description": "Commit message; the change is committed directly to the repository's default branch."},
                "sha": {"type": "string", "minLength": 40, "maxLength": 40, "pattern": SHA1_HEX,
                        "description": "Required when updating an existing file; use SHA returned by github_contents. Omit only to create a new file."},
            },
            ("path", "content", "message"), read_only=False,
        ),
        "create_issue": ToolSpec(
            "github", "create_issue", "Create an issue in the authorized repository",
            {"title": {"type": "string", "minLength": 1, "maxLength": 256},
             "body": {"type": "string", "minLength": 1, "maxLength": 16000}},
            ("title",), read_only=False,
        ),
        "comment_issue": ToolSpec(
            "github", "comment_issue", "Comment on an issue in the authorized repository",
            {"issue_number": dict(POSITIVE_INT32),
             "body": {"type": "string", "minLength": 1, "maxLength": 16000}},
            ("issue_number", "body"), read_only=False,
        ),
        "close_issue": ToolSpec(
            "github", "close_issue", "Close an issue in the authorized repository",
            {"issue_number": dict(POSITIVE_INT32)},
            ("issue_number",), read_only=False,
        ),
        "comment_pr": ToolSpec(
            "github", "comment_pr", "Comment on a pull request in the authorized repository",
            {"pull_number": dict(POSITIVE_INT32),
             "body": {"type": "string", "minLength": 1, "maxLength": 16000}},
            ("pull_number", "body"), read_only=False,
        ),
        "close_pr": ToolSpec(
            "github", "close_pr", "Close a pull request without merging",
            {"pull_number": dict(POSITIVE_INT32)},
            ("pull_number",), read_only=False,
        ),
        "merge_pr": ToolSpec(
            "github", "merge_pr", "Merge an authorized pull request",
            {"pull_number": dict(POSITIVE_INT32),
             "merge_method": {"type": "string", "enum": ["merge", "squash", "rebase"]}},
            ("pull_number",), read_only=False,
        ),
    },
    "instabox": {
        "describe": ToolSpec("instabox", "describe", "Read sandbox state", {}, (), read_only=True),
        "diagnostics": ToolSpec(
            "instabox", "diagnostics", "Run a fixed read-only sandbox diagnostic",
            {"action": {"type": "string", "enum": ["uptime", "disk", "memory"]}},
            ("action",), read_only=True, requires_secret=("diagnostic_key",),
        ),
    },
}

# Backwards-compatible tuple view derived directly from TOOL_SPECS.
TOOLS = {
    provider: {
        action: (spec.description, spec.properties, list(spec.required))
        for action, spec in actions.items()
    }
    for provider, actions in TOOL_SPECS.items()
}


def _text_schema(pattern=None, limit=256):
    result = {"type": "string", "minLength": 1, "maxLength": limit,
              "pattern": r"^[^\u0000]+(?![\s\S])", "not": {"pattern": r"\u0000"}}
    if pattern:
        result["pattern"] = "^(?:" + pattern + r")(?![\s\S])"
    return result


def _number_schema(maximum):
    # Numeric strings are accepted by the validator, including up to 19 digits.
    # JSON Schema cannot compare their numeric value; callers must keep server validation.
    return {"oneOf": [{"type": "integer", "minimum": 1, "maximum": maximum},
                      {"type": "string", "pattern": r"^[1-9][0-9]{0,18}(?![\s\S])",
                       "description": f"Decimal integer string; server enforces value <= {maximum}.",
                       "serverValidation": {"numericMaximum": maximum}}]}


def _resource_array(pattern):
    # Duplicate inputs are accepted and normalized by _list, not rejected.
    return {"type": "array", "minItems": 1, "maxItems": 100,
            "items": _text_schema(pattern)}


def _setting_properties(provider):
    if provider == "gmail":
        return {"email": _text_schema(EMAIL)}
    if provider == "ssh":
        return {
            "host": _text_schema(HOST),
            "port": _number_schema(65535),
            "user": {**_text_schema(SSH_USER), "not": {"const": "root"}},
            "host_key": _text_schema(HOST_KEY, 8192),
            "services": _resource_array(UNIT),
        }
    if provider == "github":
        repositories = _resource_array(REPOSITORY)
        repositories["items"]["allOf"] = [{"not": {"pattern": r"/\.{1,2}(?![\s\S])"}}]
        return {"app_id": _number_schema(2**63 - 1),
                "installation_id": _number_schema(2**63 - 1),
                "repositories": repositories}
    if provider == "instabox":
        return {"machines": _resource_array(MACHINE)}
    raise ValueError("Unsupported provider")


def _build_tool_properties(spec: ToolSpec, *, for_admin_schema: bool, settings=None) -> dict:
    """Build identical parameter schemas for both admin schema and MCP discovery."""
    properties = {}
    for key, raw_field in spec.properties.items():
        field = copy.deepcopy(raw_field)
        if field.get("type") == "string":
            base = _text_schema(field.get("pattern"), field.get("maxLength", 2048))
            field = {**base, **{k: v for k, v in field.items() if k != "pattern"}}
            if raw_field.get("pattern"):
                field["pattern"] = base["pattern"]
        if spec.provider == "ssh" and key == "unit":
            if for_admin_schema:
                field["enumFrom"] = "settings.services"
            elif settings is not None:
                field["enum"] = list(settings["services"])
        properties[key] = field
    if for_admin_schema:
        properties["resource"] = {
            "type": "string", "enumFrom": "connection.resources",
            "description": "Must be one of this grant's authorized connection resources; enforced by server.",
        }
    return properties


def connection_schema(provider):
    """Describe accepted input; enumFrom/serverValidation require server enforcement."""
    if provider not in FIELDS:
        raise ValueError("Unsupported provider")

    settings_required, _, secret_required, secret_optional = FIELDS[provider]
    settings = {"type": "object", "properties": _setting_properties(provider),
                "required": list(settings_required), "additionalProperties": False}

    # Gmail credentials are obtained through OAuth, never submitted as form fields.
    secret_properties = {}
    if provider != "gmail":
        for name in (*secret_required, *secret_optional):
            pattern = INSTABOX_KEY if provider == "instabox" else None
            # Instabox keys pass a second _string validation with the default 256 limit.
            limit = 256 if provider == "instabox" else 32768
            secret_properties[name] = {**_text_schema(pattern, limit), "writeOnly": True}
    secret_schema = {"type": "object", "properties": secret_properties,
                     "required": [] if provider == "gmail" else list(secret_required),
                     "additionalProperties": False}

    tools = []
    for spec in TOOL_SPECS[provider].values():
        properties = _build_tool_properties(spec, for_admin_schema=True)
        tool = {
            "name": spec.name,
            "description": spec.description,
            "readOnly": spec.read_only,
            "inputSchema": {
                "type": "object",
                "properties": properties,
                "required": list(dict.fromkeys([*spec.required, "resource"])),
                "additionalProperties": False,
            },
        }
        if spec.requires_secret:
            tool["requires_secret"] = list(spec.requires_secret)
            tool["description"] += "; available only when " + ", ".join(spec.requires_secret) + " is configured"
        tools.append(tool)

    resource_item = {
        "gmail": _text_schema(EMAIL),
        "ssh": {**_text_schema(limit=262), "enumFrom": "connection.resources",
                "description": "Configured host (up to 256 characters) plus ':' and decimal port; server validated."},
        "github": copy.deepcopy(_setting_properties("github")["repositories"]["items"]),
        "instabox": _text_schema(MACHINE),
    }[provider]
    return {
        "auth_mode": {"gmail": "oauth", "ssh": "ssh_key", "github": "github_app", "instabox": "api_key"}[provider],
        "settings": settings,
        "secret": secret_schema,
        "tools": tools,
        "resource_constraints": {
            "type": "array", "items": resource_item,
            "minItems": 1, "maxItems": 1 if provider in {"gmail", "ssh"} else 100,
            "uniqueItems": True, "source": "connection.resources",
        },
    }


def catalog():
    return [{"id": name, "name": label, "description": description, "supported": name in FIELDS}
            for name, (label, description) in NAMES.items()]


def _fields(value, required, optional=()):
    if not isinstance(value, dict) or set(value) - set(required + optional) or set(required) - set(value):
        raise ValueError("Unexpected or missing fields")
    return dict(value)


def _string(value, pattern=None, limit=256):
    if not isinstance(value, str) or not 0 < len(value) <= limit or "\x00" in value:
        raise ValueError("Invalid text")
    if pattern and not re.fullmatch(pattern, value):
        raise ValueError("Invalid text format")
    return value


def _list(values, pattern):
    if not isinstance(values, list) or not 1 <= len(values) <= 100:
        raise ValueError("Expected a nonempty resource list")
    return list(dict.fromkeys(_string(value, pattern) for value in values))


def _number(value, maximum):
    if isinstance(value, str) and re.fullmatch(r"[1-9][0-9]{0,18}", value):
        value = int(value)
    if type(value) is not int or not 1 <= value <= maximum:
        raise ValueError("Invalid numeric setting")
    return value


def _settings(provider, settings):
    if provider not in FIELDS:
        raise ValueError("Unsupported provider")
    required, optional, _, _ = FIELDS[provider]
    clean = _fields(settings, required, optional)
    if provider == "gmail":
        clean["email"] = _string(clean["email"], EMAIL).lower()
    if provider == "ssh":
        clean["host"] = _string(clean["host"], HOST)
        clean["port"] = _number(clean["port"], 65535)
        clean["user"] = _string(clean["user"], SSH_USER)
        if clean["user"] == "root":
            raise ValueError("Use a dedicated non-root SSH account")
        clean["host_key"] = _string(clean["host_key"], HOST_KEY, 8192)
        clean["services"] = _list(clean["services"], UNIT)
    if provider == "github":
        clean["app_id"] = _number(clean["app_id"], 2**63-1)
        clean["installation_id"] = _number(clean["installation_id"], 2**63-1)
        clean["repositories"] = [value.lower() for value in _list(clean["repositories"], REPOSITORY)]
        if any(repo.split("/")[1] in {".", ".."} for repo in clean["repositories"]):
            raise ValueError("Invalid repository")
        clean["repositories"] = list(dict.fromkeys(clean["repositories"]))
    if provider == "instabox":
        clean["machines"] = _list(clean["machines"], MACHINE)
    return clean


def validate_connection(provider, settings, secret):
    clean = _settings(provider, settings)
    _, _, required, optional = FIELDS[provider]
    secrets = _fields(secret, required, optional)
    for name, value in secrets.items():
        secrets[name] = _string(value, None if name == "private_key" else r"[!-~]+", 32768 if name == "private_key" else 4096)
    if provider == "instabox":
        for key in secrets.values():
            _string(key, INSTABOX_KEY)
    return clean, secrets


def validate_private_key(provider, secret):
    """Preflight a new or replacement private key without repeating work per call."""
    if provider != "ssh":
        return
    try:
        ssh_exec.load_private_key(secret["private_key"])
    except ssh_exec.SSHError as exc:
        raise InvalidSSHPrivateKey(exc.code) from None


def resource_list(provider, settings):
    settings = _settings(provider, settings)
    if provider == "gmail":
        values = [settings["email"]]
    elif provider == "ssh":
        values = [f'{settings["host"]}:{settings["port"]}']
    else:
        values = settings["repositories" if provider == "github" else "machines"]
    return [{"id": value, "label": value} for value in values]


def tool_specs(provider, settings, secret=None):
    _settings(provider, settings)
    specs = []
    for spec in TOOL_SPECS[provider].values():
        if spec.requires_secret and not all((secret or {}).get(field) for field in spec.requires_secret):
            continue
        properties = _build_tool_properties(spec, for_admin_schema=False, settings=settings)
        specs.append({
            "name": spec.name,
            "description": spec.description,
            "annotations": {"readOnlyHint": spec.read_only},
            "inputSchema": {
                "type": "object",
                "properties": properties,
                "required": list(spec.required),
                "additionalProperties": False,
            },
        })
    return specs


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _classify_http_status(code: int | None) -> str:
    if code == 429:
        return "rate_limited"
    if code == 401:
        return "reauth_required"
    if code == 403:
        return "permission_denied"
    return "failed"


def _json(url, headers=None, data=None, method=None, *, budget=None):
    try:
        request = Request(url, headers=headers or {}, data=data, method=method)
        with open_bounded(request, step_timeout=8, budget=budget,
                          opener_builder=build_opener, no_redirect_cls=NoRedirect) as response:
            result = read_response_bounded(response, 2 * 1024 * 1024, budget)
        return json.loads(result)
    except ExecutionTimeout:
        raise
    except HTTPError as exc:
        try:
            if budget and time.monotonic() >= budget.deadline:
                raise ExecutionTimeout("Provider request timed out") from None
            category = _classify_http_status(getattr(exc, "code", None))
        finally:
            try:
                exc.close()
            except Exception:
                pass
        raise ProviderError("Upstream request failed", category=category) from None
    except (URLError, OSError) as exc:
        if is_timeout_error(exc) or (budget and time.monotonic() >= budget.deadline):
            raise ExecutionTimeout("Provider request timed out") from None
        raise ProviderError("Upstream request failed", category="failed") from None
    except ValueError:
        raise ProviderError("Upstream request failed", category="failed") from None


def _b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _github_token(settings, secret, resource, action, *, budget=None):
    try:
        key = serialization.load_pem_private_key(secret["private_key"].encode(), password=None)
    except (TypeError, ValueError):
        raise ValueError("Invalid GitHub App private key") from None
    if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < 2048:
        raise ValueError("GitHub App requires an RSA private key of at least 2048 bits")
    now = int(time.time())
    payload = _b64(json.dumps({"iat": now - 30, "exp": now + 480, "iss": str(settings["app_id"])}).encode())
    signing_input = f'{_b64(b"""{"alg":"RS256","typ":"JWT"}""")}.{payload}'
    jwt = f'{signing_input}.{_b64(key.sign(signing_input.encode(), padding.PKCS1v15(), hashes.SHA256()))}'
    headers = {"Authorization": f"Bearer {jwt}", "Content-Type": "application/json",
               "Accept": "application/vnd.github+json", "User-Agent": "cred-broker",
               "X-GitHub-Api-Version": "2022-11-28"}
    owner, repo = resource.split("/")
    installation = _json(f"{HEAD}/repos/{owner}/{repo}/installation", headers, budget=budget)
    if not isinstance(installation, dict) or installation.get("id") != settings["installation_id"]:
        raise RuntimeError("Repository is outside the configured GitHub App installation")
    permissions = {
        "contents": {"contents": "read"}, "issues": {"issues": "read"},
        "pulls": {"pull_requests": "read"}, "test": {"metadata": "read"},
        "write_file": {"contents": "write"},
        "create_issue": {"issues": "write"}, "comment_issue": {"issues": "write"},
        "close_issue": {"issues": "write"},
        "comment_pr": {"pull_requests": "write"}, "close_pr": {"pull_requests": "write"},
        "merge_pr": {"contents": "write"},
    }
    data = json.dumps({"repositories": [repo], "permissions": permissions[action]}).encode()
    result = _json(f"{HEAD}/app/installations/{settings['installation_id']}/access_tokens", headers, data,
                   budget=budget)
    if not isinstance(result, dict) or not isinstance(result.get("token"), str):
        raise RuntimeError("GitHub App token request failed")
    return {**headers, "Authorization": f"Bearer {result['token']}"}


def _github_call(action, resource, args, settings, secret, *, budget=None):
    path = args.get("path", "")
    if action in {"contents", "write_file"} and path:
        segments = path.split("/")
        if any(not value or value in {".", ".."} or "\\" in value for value in segments):
            raise ValueError("Invalid repository path")
        if action == "write_file" and segments[0].lower() == ".github":
            raise PermissionError("GitHub configuration files are outside this connection's write scope")
        path = "/" + "/".join(quote(value, safe="") for value in segments)
    if action == "write_file":
        encoded_content = args["content"].encode("utf-8")
        if len(encoded_content) > 40 * 1024:
            raise ValueError("Repository file content is outside the allowed size")
        sha = args.get("sha")
        if sha is not None and not re.fullmatch(r"[0-9a-fA-F]{40}", sha):
            raise ValueError("Invalid repository file version")
    headers = _github_token(settings, secret, resource, action, budget=budget)
    url = f"{HEAD}/repos/{resource}"
    if action == "test":
        result = _json(url, headers, budget=budget)
        if not isinstance(result, dict) or str(result.get("full_name", "")).lower() != resource:
            raise RuntimeError("Repository check failed")
        return {"ok": True, "repository": resource}
    ephemeral = {"installation_token": headers["Authorization"].removeprefix("Bearer ")}
    if action == "contents":
        raw = _json(f"{url}/contents{path}", headers, budget=budget)
        if isinstance(raw, list):
            result = {"entries": [{key: row[key] for key in ("name", "path", "type", "size", "sha") if key in row}
                                  for row in raw[:100] if isinstance(row, dict)]}
            return _redact(result, ephemeral)
        if not isinstance(raw, dict):
            raise RuntimeError("Unexpected GitHub response")
        result = {key: raw[key] for key in ("name", "path", "type", "size", "sha") if key in raw}
        if raw.get("type") == "file" and raw.get("encoding") == "base64" and isinstance(raw.get("content"), str):
            try:
                data = base64.b64decode("".join(raw["content"].split()), validate=True)
                result.update(content=data[:LIMIT].decode("utf-8", "replace"), truncated=len(data) > LIMIT)
            except ValueError:
                raise RuntimeError("Unexpected GitHub content encoding") from None
        return _redact(result, ephemeral)
    if action == "write_file":
        content = args["content"]
        sha = args.get("sha")
        body = {"message": args["message"], "content": base64.b64encode(encoded_content).decode("ascii")}
        if sha:
            body["sha"] = sha
        raw = _json(url + "/contents" + path, headers, json.dumps(body).encode(), method="PUT", budget=budget)
        if not isinstance(raw, dict) or not isinstance(raw.get("content"), dict):
            raise RuntimeError("Unexpected GitHub file response")
        file = raw["content"]
        commit = raw.get("commit") if isinstance(raw.get("commit"), dict) else {}
        return _redact({"path": file.get("path"), "sha": file.get("sha"), "commit_sha": commit.get("sha"),
                        "html_url": file.get("html_url")}, ephemeral)
    if action == "create_issue":
        body = {"title": args["title"]}
        if "body" in args:
            body["body"] = args["body"]
        raw = _json(url + "/issues", headers, json.dumps(body).encode(), method="POST", budget=budget)
        if not isinstance(raw, dict):
            raise RuntimeError("Unexpected GitHub issue response")
        return _redact({"number": raw.get("number"), "title": raw.get("title"),
                        "state": raw.get("state"), "html_url": raw.get("html_url")}, ephemeral)
    if action in {"comment_issue", "comment_pr"}:
        if action == "comment_issue":
            number = args["issue_number"]
            target = _json(f"{url}/issues/{number}", headers, budget=budget)
            if not isinstance(target, dict) or "pull_request" in target:
                raise PermissionError("Target number is a pull request, outside issue tool scope")
        else:
            number = args["pull_number"]
            target = _json(f"{url}/pulls/{number}", headers, budget=budget)
            if not isinstance(target, dict):
                raise PermissionError("Target number is not a pull request")
        raw = _json(f"{url}/issues/{number}/comments", headers,
                    json.dumps({"body": args["body"]}).encode(), method="POST", budget=budget)
        if not isinstance(raw, dict):
            raise RuntimeError("Unexpected GitHub comment response")
        return _redact({"id": raw.get("id"), "html_url": raw.get("html_url")}, ephemeral)
    if action in {"close_issue", "close_pr"}:
        if action == "close_issue":
            number = args["issue_number"]
            target = _json(f"{url}/issues/{number}", headers, budget=budget)
            if not isinstance(target, dict) or "pull_request" in target:
                raise PermissionError("Target number is a pull request, outside issue tool scope")
            kind = "issues"
        else:
            kind, number = "pulls", args["pull_number"]
        raw = _json(f"{url}/{kind}/{number}", headers,
                    json.dumps({"state": "closed"}).encode(), method="PATCH", budget=budget)
        if not isinstance(raw, dict):
            raise RuntimeError("Unexpected GitHub close response")
        return _redact({"number": raw.get("number"), "state": raw.get("state"),
                        "html_url": raw.get("html_url")}, ephemeral)
    if action == "merge_pr":
        body = {"merge_method": args.get("merge_method", "merge")}
        raw = _json(f"{url}/pulls/{args['pull_number']}/merge", headers,
                    json.dumps(body).encode(), method="PUT", budget=budget)
        if not isinstance(raw, dict):
            raise RuntimeError("Unexpected GitHub merge response")
        return _redact({"merged": raw.get("merged"), "sha": raw.get("sha"),
                        "message": raw.get("message")}, ephemeral)
    raw = _json(f"{url}/{action}?" + urlencode({"per_page": args.get("limit", 20)}), headers, budget=budget)
    if not isinstance(raw, list):
        raise RuntimeError("Unexpected GitHub response")
    result = {"items": [
        {"number": row.get("number"), "title": str(row.get("title", ""))[:512], "state": row.get("state"),
         "body": str(row.get("body") or "")[:4096], "updated_at": row.get("updated_at")}
        for row in raw[:args.get("limit", 20)] if isinstance(row, dict)
        and (action != "issues" or "pull_request" not in row)]}
    return _redact(result, ephemeral)


def _process(argv, env, timeout=15, *, budget=None):
    deadline = time.monotonic() + (budget.timeout(timeout) if budget else timeout)
    with subprocess.Popen(argv, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, start_new_session=True) as process:
        try:
            with selectors.DefaultSelector() as event:
                event.register(process.stdout, selectors.EVENT_READ)
                output = bytearray()
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not event.select(remaining):
                        raise ExecutionTimeout("Provider process timed out")
                    chunk = os.read(process.stdout.fileno(), 4096)
                    if not chunk:
                        break
                    output.extend(chunk)
                    if len(output) > LIMIT or (budget and len(output) > budget.max_output):
                        raise RuntimeError("Provider output exceeded the limit")
                return process.wait(timeout=max(0, deadline - time.monotonic())), bytes(output)
        except ExecutionTimeout:
            raise
        except subprocess.TimeoutExpired:
            raise ExecutionTimeout("Provider process timed out") from None
        except OSError:
            raise RuntimeError("Provider command failed") from None
        finally:
            # The leader may exit while a descendant still holds stdout open.
            # Always target the session/process group, even when poll() says
            # the leader has already exited, then reap the leader ourselves.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except OSError:
                # Preserve leader cleanup if group signaling itself fails.
                try:
                    process.kill()
                except ProcessLookupError:
                    pass
            process.wait()


def _ssh_call(action, args, settings, secret, *, budget=None):
    unit = args["unit"]
    if unit not in settings["services"]:
        raise PermissionError("Service unit is outside this connection")
    if action == "logs":
        remote = f"/usr/bin/journalctl --no-pager --output=short-iso --lines={args.get('lines', 30)} --unit={unit}"
    else:
        remote = f"/usr/bin/systemctl show --no-pager --property=LoadState,ActiveState,SubState,Result -- {unit}"
    with tempfile.TemporaryDirectory(prefix="cred-broker-ssh-") as directory:
        key = Path(directory) / "identity"
        key.touch(mode=0o600)
        key.write_text(secret["private_key"].rstrip() + "\n")
        hosts = Path(directory) / "known_hosts"
        hosts.write_text("cred-broker-target " + settings["host_key"] + "\n")
        code, output = _process([
            "/usr/bin/ssh", "-F", "/dev/null", "-nT", "-oBatchMode=yes", "-oIdentitiesOnly=yes",
            "-oIdentityAgent=none", "-oStrictHostKeyChecking=yes", "-oGlobalKnownHostsFile=/dev/null",
            f"-oUserKnownHostsFile={hosts}", "-oHostKeyAlias=cred-broker-target",
            "-oConnectTimeout=5", "-oClearAllForwardings=yes", "-oPermitLocalCommand=no",
            "-oPasswordAuthentication=no", "-oKbdInteractiveAuthentication=no",
            "-i", str(key), "-p", str(settings["port"]), "-l", settings["user"], "--",
            settings["host"], remote
        ], {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, budget=budget)
    if code == 255:
        raise RuntimeError("SSH connection failed")
    return {"exit_status": code, "stdout": output.decode("utf-8", "replace")}


def _instabox_call(resource, secret, action="describe", arguments=None, *, budget=None):
    config = os.environ.get("CB_INSTABOX_CLI", "/usr/local/bin/instabox")
    binary = config if os.path.isabs(config) else shutil.which(config, path="/usr/local/bin:/usr/bin:/bin")
    if not binary:
        raise RuntimeError("Instabox CLI unavailable")
    diagnostic = action == "diagnostics"
    if diagnostic and not secret.get("diagnostic_key"):
        raise PermissionError("Diagnostic access is not configured")
    commands = {"uptime": ["/usr/bin/uptime"], "disk": ["/usr/bin/df", "-h", "/data"],
                "memory": ["/usr/bin/free", "-m"]}
    if diagnostic and (arguments or {}).get("action") not in commands:
        raise ValueError("Unsupported diagnostic")
    argv = [binary, "--server", "https://api.instabox.sh"]
    argv += (["exec", resource, "--json", "--timeout", "8", "--"] + commands[arguments["action"]]
             if diagnostic else ["get", resource, "--json"])
    with tempfile.TemporaryDirectory(prefix="cred-broker-instabox-") as directory:
        env = {"HOME": directory, "XDG_CONFIG_HOME": directory, "PATH": "/usr/local/bin:/usr/bin:/bin",
               "INSTABOX_API_KEY": secret["diagnostic_key" if diagnostic else "read_key"], "INSTABOX_NO_TELEMETRY": "1", "LC_ALL": "C"}
        code, output = _process(argv, env, budget=budget)
    try:
        row = json.loads(output) if code == 0 else None
    except ValueError:
        row = None
    if not isinstance(row, dict) or "error" in row:
        raise RuntimeError("Instabox state query failed")
    if diagnostic:
        if row.get("timedOut") or row.get("exitCode") != 0:
            raise RuntimeError("Instabox diagnostic failed")
        return {"action": arguments["action"], "stdout": str(row.get("stdout", ""))[:16384],
                "stderr": str(row.get("stderr", ""))[:4096], "truncated": bool(row.get("truncated"))}
    if isinstance(row.get("machine"), dict):
        row = row["machine"]
    if resource not in (row.get("id"), row.get("name")):
        raise RuntimeError("Instabox response did not match selected machine")
    return {key: row[key] for key in ("id", "name", "state", "status", "template", "createdAt", "updatedAt")
            if type(row.get(key)) in (str, bool, int)}


def _redact(result, secrets):
    if isinstance(result, str):
        values = sorted({value for value in secrets.values() if isinstance(value, str) and value},
                        key=len, reverse=True)
        for part in values:
            result = result.replace(part, "***")
        return result
    if isinstance(result, list):
        return [_redact(item, secrets) for item in result]
    if isinstance(result, dict):
        return {key: _redact(value, secrets) for key, value in result.items()}
    return result


def call(provider, action, resource, arguments, settings, secret, *, budget=None,
         cache_key=None, credential_version=1):
    settings, secret = validate_connection(provider, settings, secret)
    if resource not in {row["id"] for row in resource_list(provider, settings)}:
        raise PermissionError("Resource is outside this connection")
    prefix = provider + "_"
    if action.startswith(prefix):
        action = action[len(prefix):]
    spec = TOOL_SPECS[provider].get(action)
    if spec is None:
        raise PermissionError("Unsupported provider action")
    properties, required = spec.properties, spec.required
    arguments = _fields(arguments, tuple(required), tuple(properties))
    for key, value in arguments.items():
        field = properties[key]
        if field["type"] == "integer":
            if type(value) is not int:
                raise ValueError("Invalid integer argument")
            minimum = field.get("minimum", 1)
            maximum = field.get("maximum", 100)
            if not minimum <= value <= maximum:
                raise ValueError("Invalid numeric setting")
        else:
            _string(value, field.get("pattern"), field.get("maxLength", 2048))
            if "minLength" in field and len(value) < field["minLength"]:
                raise ValueError("Invalid text")
            if "enum" in field and value not in field["enum"]:
                raise ValueError("Unsupported argument value")
    if provider == "ssh":
        result = _ssh_call(action, arguments, settings, secret, budget=budget)
    elif provider == "github":
        result = _github_call(action, resource, arguments, settings, secret, budget=budget)
    elif provider == "instabox":
        result = _instabox_call(resource, secret, action, arguments, budget=budget)
    else:
        from . import provider_gmail
        extra = {"cache_key": cache_key, "credential_version": credential_version} if cache_key is not None else {}
        result = provider_gmail.call(action, resource, arguments, settings, secret, budget=budget, **extra)
    result = _redact(result, secret)
    try:
        result_size = len(json.dumps(result, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    except (TypeError, ValueError):
        raise RuntimeError("Provider returned an invalid result") from None
    if result_size > RESULT_LIMIT:
        raise RuntimeError("Provider result exceeded the limit")
    if budget is not None:
        budget.check_output(result_size)
    return result


def test_connection(provider, settings, secret, *, budget=None,
                    cache_key=None, credential_version=1):
    settings, secret = validate_connection(provider, settings, secret)
    if provider == "gmail":
        from . import provider_gmail
        extra = {"cache_key": cache_key, "credential_version": credential_version} if cache_key is not None else {}
        return _redact(provider_gmail.test_connection(settings, secret, budget=budget, **extra), secret)
    for row in resource_list(provider, settings):
        resource = row["id"]
        if provider == "github":
            _github_call("test", resource, {}, settings, secret, budget=budget)
        elif provider == "instabox":
            _instabox_call(resource, secret, budget=budget)
        else:
            result = _ssh_call("status", {"unit": settings["services"][0]}, settings, secret, budget=budget)
            if result["exit_status"] != 0 or "LoadState=loaded" not in result["stdout"].splitlines():
                raise RuntimeError("SSH unit check failed")
    return {"ok": True}
