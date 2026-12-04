"""Bounded execution budgets shared by provider actions.

The budget is deliberately small and process local.  It gives every provider
step the same absolute deadline instead of allowing a sequence of per-request
timeouts to exceed the caller's request lifetime.
"""

from __future__ import annotations

import http.client
import socket
import time
from urllib.error import URLError
from urllib.request import (
    HTTPHandler,
    HTTPRedirectHandler,
    HTTPSHandler,
    ProxyHandler,
    build_opener,
)


class ExecutionTimeout(RuntimeError):
    """The provider action exceeded its caller-owned execution budget."""


class ExecutionBudget:
    def __init__(self, timeout: float, *, max_output: int = 65536):
        if not isinstance(timeout, (int, float)) or timeout <= 0:
            raise ValueError("execution timeout must be positive")
        if type(max_output) is not int or max_output <= 0:
            raise ValueError("execution output budget must be positive")
        self.started = time.monotonic()
        self.deadline = self.started + float(timeout)
        self.max_output = max_output

    def remaining(self) -> float:
        value = self.deadline - time.monotonic()
        if value <= 0:
            raise ExecutionTimeout("Provider action timed out")
        return value

    def timeout(self, ceiling: float) -> float:
        """Return a per-step timeout that never exceeds the absolute deadline."""
        if ceiling <= 0:
            raise ValueError("step timeout must be positive")
        return min(float(ceiling), self.remaining())

    def check_output(self, size: int) -> None:
        if size > self.max_output:
            raise RuntimeError("Provider output exceeded the limit")


def is_timeout_error(exc: BaseException) -> bool:
    """Return True for socket/urllib/execution timeout exceptions."""
    if isinstance(exc, (ExecutionTimeout, TimeoutError, socket.timeout)):
        return True
    if isinstance(exc, URLError):
        reason = getattr(exc, "reason", None)
        if isinstance(reason, (ExecutionTimeout, TimeoutError, socket.timeout)):
            return True
    return False


class _DeadlineSocket:
    """Proxy a raw or TLS socket so every read/write honors one absolute deadline."""

    def __init__(self, sock, budget: ExecutionBudget):
        self._sock = sock
        self._budget = budget

    def _tighten(self) -> None:
        remaining = self._budget.remaining()
        try:
            self._sock.settimeout(remaining)
        except OSError:
            pass

    def _after(self) -> None:
        if time.monotonic() >= self._budget.deadline:
            raise ExecutionTimeout("Provider response timed out")

    def recv(self, *args, **kwargs):
        self._tighten()
        try:
            data = self._sock.recv(*args, **kwargs)
        except (TimeoutError, socket.timeout):
            raise ExecutionTimeout("Provider response timed out") from None
        self._after()
        return data

    def recv_into(self, *args, **kwargs):
        self._tighten()
        try:
            count = self._sock.recv_into(*args, **kwargs)
        except (TimeoutError, socket.timeout):
            raise ExecutionTimeout("Provider response timed out") from None
        self._after()
        return count

    def send(self, *args, **kwargs):
        self._tighten()
        try:
            sent = self._sock.send(*args, **kwargs)
        except (TimeoutError, socket.timeout):
            raise ExecutionTimeout("Provider request timed out") from None
        self._after()
        return sent

    def sendall(self, *args, **kwargs):
        self._tighten()
        try:
            result = self._sock.sendall(*args, **kwargs)
        except (TimeoutError, socket.timeout):
            raise ExecutionTimeout("Provider request timed out") from None
        self._after()
        return result

    def do_handshake(self, *args, **kwargs):
        self._tighten()
        try:
            result = self._sock.do_handshake(*args, **kwargs)
        except (TimeoutError, socket.timeout):
            raise ExecutionTimeout("Provider handshake timed out") from None
        self._after()
        return result

    def makefile(self, mode="r", buffering=None, *, encoding=None, errors=None, newline=None):
        fp = self._sock.makefile(mode, buffering, encoding=encoding, errors=errors, newline=newline)
        raw = getattr(fp, "raw", fp)
        if hasattr(raw, "_sock"):
            raw._sock = self
        return fp

    def __getattr__(self, name: str):
        return getattr(self._sock, name)


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _make_budget_http_connection(budget: ExecutionBudget):
    class _BudgetHTTPConnection(http.client.HTTPConnection):
        def connect(self):
            self.timeout = budget.remaining()
            super().connect()
            if self.sock is not None and not isinstance(self.sock, _DeadlineSocket):
                self.sock = _DeadlineSocket(self.sock, budget)

    return _BudgetHTTPConnection


def _make_budget_https_connection(budget: ExecutionBudget):
    class _BudgetHTTPSConnection(http.client.HTTPSConnection):
        def connect(self):
            self.timeout = budget.remaining()
            super().connect()
            if self.sock is not None and not isinstance(self.sock, _DeadlineSocket):
                self.sock = _DeadlineSocket(self.sock, budget)

    return _BudgetHTTPSConnection


class _BudgetHTTPHandler(HTTPHandler):
    def __init__(self, budget: ExecutionBudget):
        super().__init__()
        self._budget = budget

    def http_open(self, req):
        return self.do_open(_make_budget_http_connection(self._budget), req)


class _BudgetHTTPSHandler(HTTPSHandler):
    def __init__(self, budget: ExecutionBudget):
        super().__init__()
        self._budget = budget

    def https_open(self, req):
        return self.do_open(_make_budget_https_connection(self._budget), req)


def open_bounded(request, *, step_timeout: float, budget: ExecutionBudget | None = None,
                 opener_builder=build_opener, no_redirect_cls=_NoRedirect):
    """Open an HTTP(S) request with no proxies/redirects under one absolute budget."""
    if budget is None:
        opener = opener_builder(ProxyHandler({}), no_redirect_cls())
        return opener.open(request, timeout=step_timeout)
    timeout = budget.timeout(step_timeout)
    opener = opener_builder(
        ProxyHandler({}),
        no_redirect_cls(),
        _BudgetHTTPHandler(budget),
        _BudgetHTTPSHandler(budget),
    )
    return opener.open(request, timeout=timeout)


def _wrap_response_socket(response, budget: ExecutionBudget) -> None:
    """Ensure direct HTTPResponse reads also enforce the absolute deadline per syscall."""
    fp = getattr(response, "fp", None)
    raw = getattr(fp, "raw", None)
    sock = getattr(raw, "_sock", None)
    if sock is not None and not isinstance(sock, _DeadlineSocket):
        try:
            raw._sock = _DeadlineSocket(sock, budget)
        except Exception:
            if hasattr(sock, "settimeout"):
                try:
                    sock.settimeout(budget.remaining())
                except OSError:
                    pass
    elif isinstance(sock, _DeadlineSocket):
        sock._tighten()


def read_response_bounded(response, max_bytes: int, budget: ExecutionBudget | None = None,
                          *, chunk_size: int = 8192) -> bytes:
    """Read an HTTP response body enforcing both byte limit and absolute deadline.

    Wrapping the underlying socket ensures headers, chunked framing/trailers,
    and slow-drip payload reads cannot extend past the shared execution budget.
    """
    if budget is None:
        payload = response.read(max_bytes + 1)
        if len(payload) > max_bytes:
            raise ValueError("response too large")
        return payload

    collected = bytearray()
    limit = max_bytes + 1
    _wrap_response_socket(response, budget)
    reader = getattr(response, "read1", response.read)
    while len(collected) < limit:
        budget.remaining()
        _wrap_response_socket(response, budget)
        to_read = min(chunk_size, limit - len(collected))
        try:
            chunk = reader(to_read)
        except (TimeoutError, socket.timeout):
            raise ExecutionTimeout("Provider response timed out") from None
        if not chunk:
            if time.monotonic() >= budget.deadline:
                raise ExecutionTimeout("Provider response timed out")
            break
        collected.extend(chunk)
        if len(collected) > max_bytes:
            raise ValueError("response too large")
        if time.monotonic() >= budget.deadline:
            raise ExecutionTimeout("Provider response timed out")
    if time.monotonic() >= budget.deadline:
        raise ExecutionTimeout("Provider response timed out")
    return bytes(collected)
