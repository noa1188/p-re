"""Start sing-box as a local mixed proxy (127.0.0.1:1080) chained to UK_PROXY.

Drop-in replacement for pella-auto-renew's proxy_step.py. Differences from the
original one-liner version:

* UK_PROXY scheme is honoured: socks5:// / socks5h:// -> socks outbound,
  http:// / https:// -> http outbound. The original ignored the scheme and
  always spoke SOCKS5, so an HTTP proxy upstream just reset the connection.
* Also accepts the common provider format host:port:user:pass (assumed SOCKS5).
* Empty username/password are omitted instead of sent as empty strings.
* sing-box config is checked, startup is waited on, and on failure the
  sing-box log (sb.log) is printed with credentials/host redacted, instead
  of dying with a bare ConnectionResetError and losing the real reason.
* Exit-IP check tries more than one endpoint, so one site resetting the
  connection does not fail the whole workflow.
"""

import glob
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tarfile
import time
import urllib.parse
import urllib.request

SING_BOX_URL = (
    "https://github.com/SagerNet/sing-box/releases/download/"
    "v1.11.15/sing-box-1.11.15-linux-amd64.tar.gz"
)
LOCAL_PORT = 1080
TEST_URLS = [
    "https://ipinfo.io/ip",
    "https://api.ipify.org",
    "http://ipinfo.io/ip",
]


def parse_proxy(raw):
    """Return (scheme, host, port, username, password) or raise ValueError."""
    raw = (raw or "").strip().strip('"').strip("'")
    if not raw:
        raise ValueError("UK_PROXY is empty / not set")

    if "://" in raw:
        u = urllib.parse.urlparse(raw)
        scheme = u.scheme.lower()
        if scheme in ("socks", "socks5", "socks5h"):
            scheme = "socks5"
        elif scheme not in ("http", "https"):
            raise ValueError(
                f"unsupported UK_PROXY scheme {scheme!r}; "
                "expected socks5://, http:// or https://"
            )
        host, port = u.hostname, u.port
        username = urllib.parse.unquote(u.username or "")
        password = urllib.parse.unquote(u.password or "")
    else:
        # Provider format host:port[:user:pass]; protocol unknown, assume SOCKS5.
        parts = raw.split(":")
        if len(parts) not in (2, 4):
            raise ValueError(
                "UK_PROXY has no scheme and is not host:port or "
                "host:port:user:pass"
            )
        scheme = "socks5"
        host = parts[0]
        try:
            port = int(parts[1])
        except ValueError:
            raise ValueError("UK_PROXY port is not a number") from None
        username = parts[2] if len(parts) == 4 else ""
        password = parts[3] if len(parts) == 4 else ""
        print("note: UK_PROXY has no scheme, assuming SOCKS5")

    if not host:
        raise ValueError("UK_PROXY has no host")
    if not port:
        raise ValueError("UK_PROXY has no port")
    return scheme, host, port, username, password


def build_config(scheme, host, port, username, password):
    if scheme == "socks5":
        outbound = {
            "type": "socks",
            "tag": "out",
            "server": host,
            "server_port": port,
            "version": "5",
        }
    else:
        outbound = {
            "type": "http",
            "tag": "out",
            "server": host,
            "server_port": port,
        }
        if scheme == "https":
            outbound["tls"] = {"enabled": True, "server_name": host}
    if username:
        outbound["username"] = username
    if password:
        outbound["password"] = password
    return {
        "log": {"level": "info"},
        "inbounds": [
            {
                "type": "mixed",
                "tag": "in",
                "listen": "127.0.0.1",
                "listen_port": LOCAL_PORT,
            }
        ],
        "outbounds": [outbound],
        "route": {"final": "out"},
    }


def redact(text, secrets):
    for s in secrets:
        if s:
            text = text.replace(s, "***")
    return text


def dump_log(secrets):
    try:
        with open("sb.log", encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()[-40:]
    except OSError:
        print("--- sb.log not found ---")
        return ""
    text = "\n".join(lines)
    print("--- sb.log (last 40 lines, credentials/host redacted) ---")
    print(redact(text, secrets))
    print("--- end sb.log ---")
    return text


def wait_for_port(proc, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", LOCAL_PORT), timeout=1):
                return True
        except OSError:
            time.sleep(0.5)
    return False


def main():
    try:
        scheme, host, port, username, password = parse_proxy(
            os.environ.get("UK_PROXY", "")
        )
    except ValueError as e:
        print(f"ERROR: {e}")
        print(
            "Set the UK_PROXY secret to e.g. "
            "socks5://user:pass@host:port (URL-encode special chars "
            "in user/pass), or http://user:pass@host:port for an HTTP proxy."
        )
        return 1
    # Never print host/credentials. Lengths let the owner spot a truncated
    # or mis-encoded secret by comparing with the provider panel.
    print(
        f"UK_PROXY scheme={scheme} auth={'yes' if username else 'no'} "
        f"username_len={len(username)} password_len={len(password)}"
    )

    cfg = build_config(scheme, host, port, username, password)
    with open("sb.json", "w", encoding="utf-8") as f:
        json.dump(cfg, f)

    print("downloading sing-box ...")
    data = urllib.request.urlopen(SING_BOX_URL, timeout=60).read()
    with tarfile.open(fileobj=io.BytesIO(data)) as tf:
        tf.extractall(".", filter="data")
    shutil.copy(glob.glob("sing-box-*/sing-box")[0], "sing-box-bin")
    os.chmod("sing-box-bin", 0o755)

    check = subprocess.run(
        ["./sing-box-bin", "check", "-c", "sb.json"],
        capture_output=True,
        text=True,
    )
    if check.returncode != 0:
        print("ERROR: sing-box rejected the generated config:")
        print(redact(check.stdout + check.stderr, [host, username, password]))
        return 1

    log = open("sb.log", "w", encoding="utf-8")
    proc = subprocess.Popen(
        ["./sing-box-bin", "run", "--disable-color", "-c", "sb.json"],
        stdout=log,
        stderr=subprocess.STDOUT,
    )
    secrets = [host, username, password]
    if not wait_for_port(proc):
        print("ERROR: sing-box did not start listening on 127.0.0.1:1080")
        dump_log(secrets)
        return 1
    print("sing-box listening on 127.0.0.1:1080, testing upstream ...")

    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler(
            {
                "http": f"http://127.0.0.1:{LOCAL_PORT}",
                "https": f"http://127.0.0.1:{LOCAL_PORT}",
            }
        )
    )
    errors = []
    for url in TEST_URLS:
        for attempt in range(2):
            try:
                ip = opener.open(url, timeout=15).read().decode().strip()
                print(f"proxy OK, exit IP: {ip} (via {url})")
                return 0
            except Exception as e:  # noqa: BLE001 - report and try next endpoint
                errors.append(f"{url} try{attempt + 1}: {e}")
                time.sleep(2)

    print("ERROR: local sing-box is up, but every request through the "
          "upstream proxy failed:")
    for e in errors:
        print(" ", e)
    log_text = dump_log(secrets)
    if "incorrect user name or password" in log_text:
        print(
            "DIAGNOSIS: upstream SOCKS5 server was reached and rejected "
            "the username/password. Check: secret copied exactly (compare "
            "username_len/password_len above with the provider panel); "
            "special chars in user/pass URL-encoded (@ %40, # %23, "
            "/ %2F, ? %3F, % %25); proxy not expired / traffic not "
            "exhausted; provider auth mode is username-password, not "
            "IP-whitelist-only (Actions IPs change every run)."
        )
    else:
        print(
            "Likely causes, in order: upstream proxy expired / wrong "
            "username-password; UK_PROXY protocol does not match the proxy "
            "(socks5 vs http); provider blocks GitHub Actions IPs or needs "
            "your IP whitelisted; upstream host/port wrong. Test the same "
            "proxy from your own machine first to split local vs Actions."
        )
    return 1


if __name__ == "__main__":
    sys.exit(main())
