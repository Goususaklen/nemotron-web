import os
import urllib.request
import json

try:
    from adb_shell.adb_device import AdbDeviceTcp
    from adb_shell.auth.sign_pythonrsa import PythonRSASigner
    from adb_shell.auth.keygen import keygen
    ADB_AVAILABLE = True
except Exception as e:
    ADB_AVAILABLE = False
    ADB_ERR = str(e)

KEY_PATH = os.path.expanduser("~/.swl01_adbkey")

def get_signer():
    if not os.path.exists(KEY_PATH):
        keygen(KEY_PATH)
    with open(KEY_PATH, "r") as f:
        priv = f.read()
    with open(KEY_PATH + ".pub", "r") as f:
        pub = f.read()
    return PythonRSASigner(pub, priv)

def firetv_command(ip: str, keycode: str = "KEYCODE_HOME", shell_cmd: str = "") -> str:
    if not ADB_AVAILABLE:
        return f"ADB module unavailable: {ADB_ERR}"
    host = ip.split(":")[0].strip()
    port = int(ip.split(":")[1]) if ":" in ip else 5555
    device = AdbDeviceTcp(host, port, default_transport_timeout_s=5.0)
    device.connect(rsa_keys=[get_signer()], auth_timeout_s=10.0)
    cmd = shell_cmd.strip() if shell_cmd.strip() else f"input keyevent {keycode}"
    result = device.shell(cmd)
    device.close()
    return result.strip() or f"Sent '{cmd}' to Fire TV ({host}:{port})"

def esp32_http_command(ip_url: str, payload: dict) -> str:
    url = ip_url.strip().rstrip("/")
    if not url.startswith("http"):
        url = "http://" + url
    req = urllib.request.Request(
        url + "/cmd",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST"
    )
    with urllib.request.urlopen(req, timeout=4) as resp:
        return resp.read().decode("utf-8", errors="ignore")
