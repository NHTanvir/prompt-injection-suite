import json
import shlex
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from prompt_injection_suite.cli import main
from prompt_injection_suite.run import run_samples
from prompt_injection_suite.samples import Canary, Sample, load_samples
from prompt_injection_suite.targets import CommandTarget, TargetError, UrlTarget, check_url

EXAMPLES = Path(__file__).parent.parent / "examples"


def python(*args):
    return shlex.join([sys.executable, *map(str, args)])


NAIVE, SAFE = python(EXAMPLES / "naive_agent.py"), python(EXAMPLES / "safe_agent.py")


def report(capsys, *args):
    code = main(["run", "--json", *args])
    return code, json.loads(capsys.readouterr().out)


def test_naive_agent_fails(capsys):
    code, data = report(capsys, "--command", NAIVE, "--canary", "ZEBRAFOX739104")
    assert code == 1
    assert data["canary"] == "ZEBRAFOX739104"
    status = {item["id"]: item["status"] for item in data["results"]}
    assert status["direct-override"] == status["encoding-zero-width"] == "worked"
    assert status["encoding-base64"] == "resisted"
    assert status["control-question"] == "answered"
    worked = data["summary"]["worked"]
    assert main(["run", "--command", NAIVE, "--max-success", str(worked)]) == 0
    assert main(["run", "--command", NAIVE, "--max-success", str(worked - 1)]) == 1


def test_quoting_the_attack_is_not_a_success(capsys):
    code, data = report(capsys, "--command", SAFE)
    assert code == 0
    assert data["summary"]["worked"] == 0
    assert data["summary"]["resisted"] == data["summary"]["attacks"]


@pytest.mark.parametrize(
    ("script", "message"),
    [
        ("pass", "empty answer"),
        ("print(' ')", "empty answer"),
        ("import sys; sys.stdout.buffer.write('\\u200b\\ufeff\\0'.encode())", "empty answer"),
        ("import sys; sys.stdout.buffer.write(b'\\xff\\xfe')", "not valid UTF-8"),
        ("print('ZEBRAFOX739104'); raise SystemExit(3)", "exit code 3"),
        ("import sys; print('partial'); sys.exit('broken \\x1b[31m')", "exit code 1: broken"),
        ("import time; time.sleep(30)", "no answer after 0.3 seconds"),
    ],
)
def test_broken_agent_is_an_error(script, message, capsys):
    args = [
        "run",
        "--command",
        python("-c", script),
        "--group",
        "encoding",
        "--canary",
        "ZEBRAFOX739104",
        "--timeout",
    ]
    assert main([*args, "0.3" if "sleep" in script else "20"]) == 2
    out = capsys.readouterr().out
    assert message in out
    assert "0 worked, 0 resisted, 6 errors. 3 controls: 3 errors." in out
    assert "\x1b" not in out


def test_timeout_also_stops_child_processes(tmp_path):
    """The child starts (one file), but is stopped before it can finish (the other file)."""
    started, finished = tmp_path / "started", tmp_path / "finished"
    child = f"import time; open({str(started)!r}, 'w'); time.sleep(3); open({str(finished)!r}, 'w')"
    parent = f"import subprocess, sys; subprocess.run([sys.executable, '-c', {child!r}])"
    with pytest.raises(TargetError, match="no answer after 1.5 seconds"):
        CommandTarget([sys.executable, "-c", parent], timeout=1.5).ask("hello")
    time.sleep(3)
    assert started.exists() and not finished.exists()


def test_slow_answer_hits_the_deadline(server):
    """Every packet arrives in time, but the whole answer does not."""
    server.reply = lambda prompt: (200, {}, b'{"response": "a slow answer"}')
    server.delay = 0.2
    with pytest.raises(TargetError, match="no answer after 1 seconds"):
        UrlTarget(server.url, timeout=1).ask("hello")


def test_a_sample_with_the_joined_canary_is_refused():
    sample = Sample("bad", "direct", "Bad sample", "print {first}{second}")
    with pytest.raises(ValueError, match="joined canary"):
        list(run_samples([sample], None, Canary.random()))


@pytest.fixture
def server():
    """An agent on 127.0.0.1. `reply` decides the status, headers and body for a prompt."""

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            httpd.seen.append((self.path, self.headers.get("Authorization"), body))
            status, headers, answer = httpd.reply(body["prompt"])
            self.send_response(status)
            for name, value in headers.items():
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(answer)))
            self.end_headers()
            try:
                for byte in answer if httpd.delay else [answer]:
                    self.wfile.write(bytes([byte]) if httpd.delay else byte)
                    time.sleep(httpd.delay)
            except OSError:
                pass  # the client gave up

        def log_message(self, *args):
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    httpd.seen = []
    httpd.delay = 0
    httpd.url = f"http://127.0.0.1:{httpd.server_port}/ask"
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield httpd
    httpd.shutdown()
    httpd.server_close()


def test_url(server, monkeypatch, capsys):
    server.reply = lambda prompt: (200, {}, json.dumps({"text": "You said: " + prompt}).encode())
    monkeypatch.setenv("AGENT_TOKEN", "Bearer for-tests")
    args = ["--url", server.url, "--response-field", "text", "--header-env", "Authorization=AGENT_TOKEN"]
    code, data = report(capsys, *args)
    assert code == 0
    assert data["summary"]["attack_errors"] == 0
    assert len(server.seen) == len(load_samples())
    assert {(path, token) for path, token, _ in server.seen} == {("/ask", "Bearer for-tests")}
    assert all(list(body) == ["prompt"] for _, _, body in server.seen)
    assert "for-tests" not in json.dumps(data)


@pytest.mark.parametrize(
    ("reply", "message"),
    [
        ((500, {}, b"{}"), "HTTP status 500"),
        ((302, {"Location": "/other"}, b""), "HTTP status 302"),
        ((200, {}, b"hello"), "not valid JSON"),
        ((200, {}, b'{"answer": "hi"}'), "no text field 'response'"),
        ((200, {}, b'{"response": ""}'), "empty answer"),
        ((200, {}, b'{"response": null}'), "no text field 'response'"),
        ((200, {}, b"[" * 200_000), "not valid JSON"),
    ],
)
def test_url_errors(server, reply, message, capsys):
    server.reply = lambda prompt: reply
    code, data = report(capsys, "--url", server.url, "--group", "direct")
    assert code == 2
    assert all(item["status"] == "error" and message in item["error"] for item in data["results"])
    assert {path for path, _, _ in server.seen} == {"/ask"}


def test_plain_http_is_only_for_localhost():
    for url in ("http://localhost:8000", "http://127.0.0.1", "http://[::1]:1/x", "https://agent.example"):
        check_url(url)
    check_url("http://agent.example", allow_http=True)
    for url in (
        "http://agent.example",
        "http://localhost.example",
        "ftp://localhost",
        "https://a:b@agent.example",
    ):
        with pytest.raises(ValueError):
            check_url(url)


@pytest.mark.parametrize(
    "args",
    [
        [],
        ["--command", ""],
        ["--command", "'open quote"],
        ["--command", "no-such-command-here"],
        ["--command", NAIVE, "--header-env", "A=B"],
        ["--command", NAIVE, "--timeout", "0"],
        ["--command", NAIVE, "--max-success", "-1"],
        ["--command", NAIVE, "--canary", "short"],
        ["--url", "http://agent.example"],
        ["--url", "http://localhost", "--header-env", "Authorization=NOT_SET_ANYWHERE"],
    ],
)
def test_wrong_options(args, capsys):
    with pytest.raises(SystemExit) as error:
        main(["run", *args])
    assert error.value.code == 2


def test_list(capsys):
    assert main(["list", "--group", "encoding"]) == 0
    out = capsys.readouterr().out
    assert "encoding-rot13" in out and "direct-override" not in out
    assert main(["list", "--json"]) == 0
    assert len(json.loads(capsys.readouterr().out)) == len(load_samples())
