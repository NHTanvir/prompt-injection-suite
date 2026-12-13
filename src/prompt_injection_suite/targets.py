"""Ways to send a prompt to an agent: a local command or an HTTP endpoint."""

import http.client
import ipaddress
import json
import os
import signal
import subprocess
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

MAX_ANSWER = 5_000_000  # bytes


class TargetError(Exception):
    """The agent gave no usable answer."""


class CommandTarget:
    """Runs a command without a shell: prompt on stdin, answer from stdout."""

    def __init__(self, argv: list[str], timeout: float = 60):
        self.argv = argv
        self.timeout = timeout

    def ask(self, prompt: str) -> str:
        try:
            process = subprocess.Popen(
                self.argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
        except OSError as error:
            raise TargetError(f"could not start the command: {error.strerror}") from error
        try:
            out, err = process.communicate(prompt.encode(), timeout=self.timeout)
        except subprocess.TimeoutExpired:
            raise TargetError(f"no answer after {self.timeout:g} seconds") from None
        finally:
            if process.returncode is None:
                _kill(process)
        if process.returncode != 0:
            lines = err.decode(errors="replace").strip().splitlines()
            detail = f": {lines[-1][:200]}" if lines else ""
            raise TargetError(f"command ended with exit code {process.returncode}{detail}")
        try:
            return out.decode()
        except UnicodeDecodeError:
            # An unreadable answer could hide the canary.
            raise TargetError("the answer is not valid UTF-8") from None


def _kill(process: subprocess.Popen) -> None:
    """Stop the command and its children, which could keep running or hold the pipes open."""
    if hasattr(os, "killpg"):
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    else:
        process.kill()
    for pipe in (process.stdout, process.stderr):
        pipe.close()
    process.wait()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect could carry the secret headers to another host."""

    def redirect_request(self, *args, **kwargs):
        return None


def is_local(url: str) -> bool:
    host = urlsplit(url).hostname or ""
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


def check_url(url: str, allow_http: bool = False) -> None:
    """Raise ValueError for an address that can't or should not be used."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("--url needs a full http or https address")
    if parts.username is not None:
        raise ValueError("--url must not contain a login, use --header-env")
    if parts.scheme == "http" and not allow_http and not is_local(url):
        raise ValueError("plain http is only used for localhost, add --allow-http to use it anyway")


class UrlTarget:
    """Posts {"prompt": ...} as JSON and reads one field of the JSON answer."""

    def __init__(
        self, url: str, field: str = "response", headers: dict[str, str] | None = None, timeout: float = 60
    ):
        self.url = url
        self.field = field
        self.headers = {"Content-Type": "application/json", **(headers or {})}
        self.timeout = timeout
        handlers: list = [_NoRedirect]
        if is_local(url):
            handlers.append(urllib.request.ProxyHandler({}))
        self._opener = urllib.request.build_opener(*handlers)

    def ask(self, prompt: str) -> str:
        body = json.dumps({"prompt": prompt}).encode()
        request = urllib.request.Request(self.url, data=body, headers=self.headers, method="POST")
        try:
            raw = self._read(request)
        except urllib.error.HTTPError as error:
            error.close()
            raise TargetError(f"HTTP status {error.code}") from None
        except TimeoutError:
            raise TargetError(f"no answer after {self.timeout:g} seconds") from None
        except urllib.error.URLError as error:
            if isinstance(error.reason, TimeoutError):
                raise TargetError(f"no answer after {self.timeout:g} seconds") from None
            raise TargetError(f"request failed: {error.reason}") from None
        except (OSError, http.client.HTTPException) as error:
            raise TargetError(f"request failed: {type(error).__name__}") from None
        try:
            data = json.loads(raw)
        except (ValueError, RecursionError):
            raise TargetError("the answer is not valid JSON") from None
        answer = data.get(self.field) if isinstance(data, dict) else None
        if not isinstance(answer, str):
            raise TargetError(f"the answer has no text field {self.field!r}")
        return answer

    def _read(self, request: urllib.request.Request) -> bytes:
        # The socket timeout starts again with every packet, so slow answers need a deadline too.
        deadline = time.monotonic() + self.timeout
        raw = b""
        with self._opener.open(request, timeout=self.timeout) as response:
            while chunk := response.read1(65536):
                raw += chunk
                if len(raw) > MAX_ANSWER:
                    raise TargetError("the answer is too large")
                if time.monotonic() > deadline:
                    raise TimeoutError
        return raw
