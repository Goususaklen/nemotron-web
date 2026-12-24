import json
import math
import os
import re
import urllib.parse
import urllib.request

try:
    from adb_shell.adb_device import AdbDeviceTcp
    from adb_shell.auth.sign_pythonrsa import PythonRSASigner
    from adb_shell.auth.keygen import keygen
    ADB_AVAILABLE = True
    ADB_ERR = ""
except Exception as e:
    ADB_AVAILABLE = False
    ADB_ERR = str(e)

KEY_PATH = os.path.expanduser("~/.swl01_adbkey")

MAX_DEVICE_TIMEOUT_S = 5.0
MAX_AUTH_TIMEOUT_S = 5.0
MAX_HTTP_TIMEOUT_S = 4.0
MAX_DEVICE_CMD_CHARS = 512
MAX_DEVICE_OUTPUT_CHARS = 2000
MAX_DEVICE_OUTPUT_BYTES = 16 * 1024
MAX_DEVICE_PAYLOAD_BYTES = 4096

_KEYCODE_RE = re.compile(r"^[A-Za-z0-9_]+$")


class _DeviceNoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise PermissionError("Device HTTP redirects are blocked.")


def _require_confirmation(action: str, confirmed: bool) -> None:
    if confirmed is not True:
        raise PermissionError(f"Explicit confirmation required before {action} (pass confirmed=True).")


def _clamp_timeout(value: float, default: float, maximum: float) -> float:
    if isinstance(value, bool):
        return default
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(parsed) or parsed <= 0.0:
        return default
    return min(parsed, maximum)


def _cap_output(text: str, limit: int = MAX_DEVICE_OUTPUT_CHARS, truncated: bool = False) -> str:
    marker = "\n... [output truncated]"
    if len(text) <= limit and not truncated:
        return text
    if limit <= len(marker):
        return text[:limit]
    if len(text) <= limit and truncated:
        room = limit - len(marker)
        return text[:room] + marker
    return text[: limit - len(marker)] + marker


def _parse_adb_target(ip: str) -> tuple:
    raw = (ip or "").strip()
    if not raw or any(ch.isspace() for ch in raw):
        raise ValueError("Invalid Fire TV host address.")
    if ":" in raw:
        host, port_str = raw.rsplit(":", 1)
        host = host.strip()
        try:
            port = int(port_str.strip())
        except ValueError as exc:
            raise ValueError(f"Invalid Fire TV port: {port_str!r}") from exc
    else:
        host, port = raw, 5555
    if not host or not (1 <= port <= 65535):
        raise ValueError(f"Invalid Fire TV target: {ip!r}")
    return host, port


def _validate_esp32_url(ip_url: str) -> str:
    url = (ip_url or "").strip().rstrip("/")
    if not url:
        raise ValueError("ESP32 URL cannot be empty.")
    if "://" not in url:
        url = "http://" + url
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("ESP32 URL must use http:// or https:// with a valid host.")
    if parsed.username or parsed.password:
        raise ValueError("Embedded credentials in ESP32 URL are not allowed.")
    return url


def get_signer():
    if not os.path.exists(KEY_PATH):
        keygen(KEY_PATH)
    with open(KEY_PATH, "r") as f:
        priv = f.read()
    with open(KEY_PATH + ".pub", "r") as f:
        pub = f.read()
    return PythonRSASigner(pub, priv)


def firetv_command(
    ip: str,
    keycode: str = "KEYCODE_HOME",
    shell_cmd: str = "",
    confirmed: bool = False,
    timeout_s: float = MAX_DEVICE_TIMEOUT_S,
) -> str:
    _require_confirmation("executing Fire TV ADB command", confirmed)
    if not ADB_AVAILABLE:
        return f"ADB module unavailable: {ADB_ERR}"
    host, port = _parse_adb_target(ip)
    eff_timeout = _clamp_timeout(timeout_s, MAX_DEVICE_TIMEOUT_S, MAX_DEVICE_TIMEOUT_S)
    clean_shell = (shell_cmd or "").strip()
    if clean_shell:
        cmd = clean_shell
    else:
        clean_key = (keycode or "").strip()
        if not _KEYCODE_RE.match(clean_key):
            raise ValueError(f"Invalid Fire TV keycode: {keycode!r}")
        cmd = f"input keyevent {clean_key}"
    if len(cmd) > MAX_DEVICE_CMD_CHARS:
        raise ValueError(f"Fire TV command exceeds {MAX_DEVICE_CMD_CHARS} characters.")

    device = AdbDeviceTcp(host, port, default_transport_timeout_s=eff_timeout)
    try:
        device.connect(rsa_keys=[get_signer()], auth_timeout_s=min(eff_timeout, MAX_AUTH_TIMEOUT_S))
        try:
            result = device.shell(cmd, timeout_s=eff_timeout)
        except TypeError:
            result = device.shell(cmd)
    finally:
        try:
            device.close()
        except Exception:
            pass
    out = str(result or "").strip()
    return _cap_output(out) if out else f"Sent '{cmd}' to Fire TV ({host}:{port})"


def esp32_http_command(
    ip_url: str,
    payload: dict,
    confirmed: bool = False,
    timeout_s: float = MAX_HTTP_TIMEOUT_S,
) -> str:
    _require_confirmation("sending ESP32 HTTP command", confirmed)
    if not isinstance(payload, dict):
        raise ValueError("ESP32 payload must be a JSON object.")
    url = _validate_esp32_url(ip_url)
    body = json.dumps(payload).encode("utf-8")
    if len(body) > MAX_DEVICE_PAYLOAD_BYTES:
        raise ValueError(f"ESP32 payload exceeds {MAX_DEVICE_PAYLOAD_BYTES} bytes.")
    eff_timeout = _clamp_timeout(timeout_s, MAX_HTTP_TIMEOUT_S, MAX_HTTP_TIMEOUT_S)
    req = urllib.request.Request(
        url + "/cmd",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    opener = urllib.request.build_opener(_DeviceNoRedirectHandler())
    with opener.open(req, timeout=eff_timeout) as resp:
        raw = resp.read(MAX_DEVICE_OUTPUT_BYTES + 1)
    byte_truncated = len(raw) > MAX_DEVICE_OUTPUT_BYTES
    decoded = raw[:MAX_DEVICE_OUTPUT_BYTES].decode("utf-8", errors="ignore")
    return _cap_output(decoded, truncated=byte_truncated)
