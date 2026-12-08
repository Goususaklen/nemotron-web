import os
import re
import io
import time
import json
import zipfile
import subprocess
import tempfile
import urllib.request
from typing import List, Dict, Optional
from fastapi import FastAPI, HTTPException, Header, UploadFile, File, Request
from fastapi.responses import HTMLResponse, StreamingResponse, Response
from pydantic import BaseModel
from openai import OpenAI

app = FastAPI()

CONNECTED_NODES: Dict[str, Dict[str, str]] = {}
GUEST_USAGE: Dict[str, Dict[str, int]] = {}
GUEST_DAILY_LIMIT = 20

class ChatRequest(BaseModel):
    messages: List[Dict[str, str]]
    files: Dict[str, str] = {}
    effort: str = "high"
    auto_heal: bool = True
    memory: Optional[str] = ""

class RunRequest(BaseModel):
    filename: str
    files: Dict[str, str]

class CloneRequest(BaseModel):
    repo_url: str

class NodeRegisterRequest(BaseModel):
    name: str
    ip_url: str
    device_type: str = "ESP32"

class DeviceCommandRequest(BaseModel):
    target_url: str
    endpoint: str = "/cmd"
    payload: Dict[str, str] = {}

class ZipRequest(BaseModel):
    files: Dict[str, str]

def check_pin(x_app_pin: Optional[str], client_ip: str = "unknown"):
    required_pin = os.environ.get("APP_PIN", "").strip()
    token = (x_app_pin or "").strip()
    if not required_pin or token == required_pin:
        return "owner"
    if token == "guest":
        day_key = f"{client_ip}:{int(time.time() // 86400)}"
        rec = GUEST_USAGE.setdefault(day_key, {"count": 0})
        if rec["count"] >= GUEST_DAILY_LIMIT:
            raise HTTPException(
                status_code=429,
                detail=f"Guest daily limit ({GUEST_DAILY_LIMIT} messages) reached. Tap Guest badge in top bar to unlock Owner PIN."
            )
        rec["count"] += 1
        return "guest"
    raise HTTPException(status_code=401, detail="Please sign in as Guest or enter the Owner PIN.")

def run_python_workspace(files: Dict[str, str], preferred_file: Optional[str] = None):
    py_files = [f for f in files if f.endswith(".py")]
    if not py_files:
        return None, True, ""

    target_name = preferred_file if (preferred_file and preferred_file in py_files) else (
        "main.py" if "main.py" in py_files else py_files[-1]
    )

    with tempfile.TemporaryDirectory() as tmpdir:
        for fname, content in files.items():
            safe_path = os.path.join(tmpdir, os.path.basename(fname))
            with open(safe_path, "w", encoding="utf-8") as f:
                f.write(content)

        target_path = os.path.join(tmpdir, os.path.basename(target_name))
        script_text = files.get(target_name, "")
        is_local_hw = any(k in script_text for k in ("adb", "platform-tools", "192.168.", "10.", "serial", "pyserial", "machine"))
        cmd = ["python3", "-m", "py_compile", target_path] if is_local_hw else ["python3", target_path]
        try:
            proc = subprocess.run(
                cmd,
                cwd=tmpdir,
                capture_output=True,
                text=True,
                timeout=8
            )
            out = ((proc.stdout or "") + (proc.stderr or "")).strip()
            msg = "(Syntax verified — ready to run locally in Termux on same Wi-Fi/hotspot)" if is_local_hw else "(Exited with 0 — no output)"
            return target_name, (proc.returncode == 0), out or msg
        except subprocess.TimeoutExpired:
            return target_name, False, "TimeoutError: Script exceeded 8s execution limit."
        except Exception as e:
            return target_name, False, f"ExecutionError: {e}"

@app.get("/", response_class=HTMLResponse)
async def serve_ui():
    with open("index.html", "r", encoding="utf-8") as f:
        return f.read()

@app.get("/auth-required")
async def auth_required():
    return {"required": bool(os.environ.get("APP_PIN", "").strip())}

@app.get("/nodes")
async def list_nodes():
    return {"nodes": CONNECTED_NODES}

@app.post("/nodes/register")
async def register_node(req: NodeRegisterRequest, x_app_pin: Optional[str] = Header(default="")):
    check_pin(x_app_pin)
    url = req.ip_url.strip().rstrip("/")
    if not url.startswith("http"):
        url = "http://" + url
    status = "Registered"
    try:
        with urllib.request.urlopen(url, timeout=3) as resp:
            status = f"Online (HTTP {resp.status})"
    except Exception:
        status = "Linked (Local LAN / Tunnel Ready)"
    CONNECTED_NODES[req.name.strip()] = {
        "ip_url": url,
        "device_type": req.device_type,
        "status": status
    }
    return {"nodes": CONNECTED_NODES}

@app.delete("/nodes/{name}")
async def remove_node(name: str):
    CONNECTED_NODES.pop(name, None)
    return {"nodes": CONNECTED_NODES}

@app.post("/nodes/send")
async def send_node_command(req: DeviceCommandRequest, x_app_pin: Optional[str] = Header(default="")):
    check_pin(x_app_pin)
    base = req.target_url.strip().rstrip("/")
    ep = req.endpoint if req.endpoint.startswith("/") else "/" + req.endpoint
    full_url = base + ep
    try:
        body = json.dumps(req.payload).encode("utf-8")
        request = urllib.request.Request(
            full_url,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST"
        )
        with urllib.request.urlopen(request, timeout=5) as resp:
            return {"ok": True, "response": resp.read().decode("utf-8", errors="ignore")}
    except Exception as e:
        return {"ok": False, "response": f"Cloud-to-Device relay failed ({e}). Use direct LAN trigger on phone if on same Wi-Fi."}

@app.post("/clone-repo")
async def clone_repo(req: CloneRequest, x_app_pin: Optional[str] = Header(default="")):
    check_pin(x_app_pin)
    url = req.repo_url.strip().rstrip("/")
    if not url.startswith("https://github.com/"):
        raise HTTPException(status_code=400, detail="Provide a valid https://github.com/user/repo URL.")

    allowed_ext = (".py", ".js", ".ts", ".html", ".css", ".json", ".md", ".c", ".cpp", ".ino", ".h", ".sh", ".yml", ".yaml", ".txt")
    imported: Dict[str, str] = {}

    with tempfile.TemporaryDirectory() as tmpdir:
        try:
            subprocess.run(
                ["git", "clone", "--depth", "1", url + ".git", tmpdir],
                check=True, capture_output=True, text=True, timeout=20
            )
        except Exception as e:
            raise HTTPException(status_code=400, detail=f"Git clone failed: {e}")

        for root, _, filenames in os.walk(tmpdir):
            if ".git" in root:
                continue
            for fn in filenames:
                if fn.endswith(allowed_ext):
                    full = os.path.join(root, fn)
                    rel = os.path.relpath(full, tmpdir)
                    try:
                        with open(full, "r", encoding="utf-8", errors="ignore") as f:
                            content = f.read()
                        if len(content) <= 45000 and len(imported) < 18:
                            imported[rel] = content
                    except Exception:
                        pass

    if not imported:
        raise HTTPException(status_code=400, detail="No readable source files found.")
    return {"files": imported}

@app.post("/reverse-inspect")
async def reverse_inspect(file: UploadFile = File(...), x_app_pin: Optional[str] = Header(default="")):
    check_pin(x_app_pin)
    raw = await file.read()
    fname = file.filename or "sample.bin"
    size_kb = round(len(raw) / 1024, 2)
    magic_hex = raw[:16].hex(" ")

    strings_found = re.findall(rb"[ -~]{5,}", raw)
    decoded_strings = [s.decode("ascii", errors="ignore") for s in strings_found[:180]]

    archive_entries = []
    if zipfile.is_zipfile(io.BytesIO(raw)):
        with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
            archive_entries = zf.namelist()[:60]

    report = (
        f"# Reverse Engineering Dossier: `{fname}`\n"
        f"- **Size:** {size_kb} KB\n"
        f"- **Header Magic Bytes:** `{magic_hex}`\n"
    )
    if archive_entries:
        report += f"- **Archive / APK Entries ({len(archive_entries)} shown):**\n  `{', '.join(archive_entries)}`\n"
    report += "\n## Extracted Strings & Endpoints Sample\n```\n" + "\n".join(decoded_strings[:120]) + "\n```"
    return {"filename": f"RE_{fname}.md", "report": report}


import sqlite3, hashlib, hmac, base64, time

AUTH_SECRET = (os.environ.get("AUTH_SECRET") or os.environ.get("APP_PIN") or os.environ.get("NVIDIA_API_KEY") or os.urandom(32).hex()).encode()
DB_PATH = os.environ.get("C7_DB_PATH", "c7_users.db")

TURSO_URL = os.environ.get("TURSO_DATABASE_URL", "").strip().replace("libsql://", "https://").rstrip("/")
TURSO_TOKEN = os.environ.get("TURSO_AUTH_TOKEN", "").strip()

def _turso_val(v):
    if v is None:
        return {"type": "null"}
    if isinstance(v, int):
        return {"type": "integer", "value": str(v)}
    if isinstance(v, float):
        return {"type": "float", "value": v}
    return {"type": "text", "value": str(v)}

def db_query(sql: str, params: tuple = (), fetch: str = "none"):
    if TURSO_URL and TURSO_TOKEN:
        import urllib.request
        stmt = {"sql": sql}
        if params:
            stmt["args"] = [_turso_val(p) for p in params]
        body = json.dumps({"requests": [{"type": "execute", "stmt": stmt}, {"type": "close"}]}).encode("utf-8")
        req = urllib.request.Request(
            f"{TURSO_URL}/v2/pipeline",
            data=body,
            headers={"Authorization": f"Bearer {TURSO_TOKEN}", "Content-Type": "application/json"},
            method="POST"
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            res = json.loads(resp.read().decode("utf-8"))
        first = res["results"][0]
        if first["type"] == "error":
            raise RuntimeError(first["error"].get("message", "Turso SQL error"))
        result = first["response"]["result"]
        rows = [[cell.get("value") for cell in row] for row in result.get("rows", [])]
        if fetch == "one":
            return rows[0] if rows else None
        if fetch == "all":
            return rows
        return result.get("last_insert_rowid")

    conn = sqlite3.connect(DB_PATH)
    cur = conn.execute(sql, params)
    if fetch == "one":
        out = cur.fetchone()
    elif fetch == "all":
        out = cur.fetchall()
    else:
        out = cur.lastrowid
    conn.commit()
    conn.close()
    return out


RATE_BUCKET: Dict[str, list] = {}


ENC_MASTER_KEY = hashlib.sha256(
    (os.environ.get("DATA_ENCRYPTION_KEY") or os.environ.get("AUTH_SECRET") or os.environ.get("APP_PIN") or "c7-default-key").encode("utf-8")
).digest()

def blind_index(value: str) -> str:
    clean = value.strip().lower().encode("utf-8")
    return hmac.new(ENC_MASTER_KEY, b"idx:" + clean, hashlib.sha256).hexdigest()

def encrypt_field(plaintext: str) -> str:
    if plaintext is None:
        plaintext = ""
    if plaintext.startswith("enc:v1:"):
        return plaintext
    raw = plaintext.encode("utf-8")
    iv = os.urandom(16)
    enc_key = hmac.new(ENC_MASTER_KEY, b"enc:" + iv, hashlib.sha256).digest()
    mac_key = hmac.new(ENC_MASTER_KEY, b"mac:" + iv, hashlib.sha256).digest()
    stream = bytearray()
    counter = 0
    while len(stream) < len(raw):
        stream.extend(hashlib.sha256(enc_key + counter.to_bytes(4, "big")).digest())
        counter += 1
    cipher = bytes(a ^ b for a, b in zip(raw, stream[:len(raw)]))
    tag = hmac.new(mac_key, iv + cipher, hashlib.sha256).digest()
    blob = base64.urlsafe_b64encode(iv + tag + cipher).decode("ascii")
    return "enc:v1:" + blob

def decrypt_field(stored: str) -> str:
    if not stored:
        return ""
    if not stored.startswith("enc:v1:"):
        return stored
    try:
        blob = base64.urlsafe_b64decode(stored[7:].encode("ascii"))
        iv, tag, cipher = blob[:16], blob[16:48], blob[48:]
        enc_key = hmac.new(ENC_MASTER_KEY, b"enc:" + iv, hashlib.sha256).digest()
        mac_key = hmac.new(ENC_MASTER_KEY, b"mac:" + iv, hashlib.sha256).digest()
        expected_tag = hmac.new(mac_key, iv + cipher, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected_tag):
            return ""
        stream = bytearray()
        counter = 0
        while len(stream) < len(cipher):
            stream.extend(hashlib.sha256(enc_key + counter.to_bytes(4, "big")).digest())
            counter += 1
        plain = bytes(a ^ b for a, b in zip(cipher, stream[:len(cipher)]))
        return plain.decode("utf-8")
    except Exception:
        return ""

def enforce_rate_limit(key: str, max_calls: int, window_sec: int = 60):
    now = time.time()
    calls = [t for t in RATE_BUCKET.get(key, []) if now - t < window_sec]
    if len(calls) >= max_calls:
        raise HTTPException(status_code=429, detail="Too many requests. Please wait a minute and try again.")
    calls.append(now)
    RATE_BUCKET[key] = calls

def require_owner(x_app_pin: str, authorization: str):
    app_pin = os.environ.get("APP_PIN", "").strip()
    if app_pin and x_app_pin and hmac.compare_digest(x_app_pin.strip(), app_pin):
        return True
    claims = verify_token(authorization)
    if claims and claims.get("role") == "owner":
        return True
    raise HTTPException(status_code=403, detail="Owner authentication required for code execution and device control.")

def init_auth_db():
    db_query("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL,
            email_hash TEXT DEFAULT '',
            pw_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            role TEXT DEFAULT 'member',
            history_json TEXT DEFAULT '[]',
            files_json TEXT DEFAULT '{}',
            memory_text TEXT DEFAULT '',
            plan TEXT DEFAULT 'free',
            plan_expires REAL DEFAULT 0,
            utr_ref TEXT DEFAULT '',
            created_at REAL
        )
    """)
    try:
        db_query("ALTER TABLE users ADD COLUMN email_hash TEXT DEFAULT ''")
    except Exception:
        pass
    try:
        rows = db_query("SELECT id, name, email, email_hash, history_json, files_json, memory_text FROM users", fetch="all") or []
        for r in rows:
            uid, r_name, r_email, r_ehash, r_hist, r_files, r_mem = r
            if not r_ehash or not str(r_email).startswith("enc:v1:"):
                plain_email = decrypt_field(str(r_email)).strip().lower()
                db_query(
                    "UPDATE users SET name = ?, email = ?, email_hash = ?, history_json = ?, files_json = ?, memory_text = ? WHERE id = ?",
                    (
                        encrypt_field(decrypt_field(str(r_name))),
                        encrypt_field(plain_email),
                        blind_index(plain_email),
                        encrypt_field(decrypt_field(str(r_hist or "[]"))),
                        encrypt_field(decrypt_field(str(r_files or "{}"))),
                        encrypt_field(decrypt_field(str(r_mem or ""))),
                        int(uid),
                    ),
                )
    except Exception as me:
        print("Migration note:", me)

try:
    init_auth_db()
except Exception as e:
    print("DB init warning:", e)

def hash_password(password: str, salt_hex: str = None) -> tuple[str, str]:
    if not salt_hex:
        salt_hex = os.urandom(16).hex()
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 120_000)
    return dk.hex(), salt_hex

def make_token(user_id: int, email: str, role: str) -> str:
    payload = json.dumps({"uid": user_id, "email": email, "role": role, "exp": int(time.time()) + 86400 * 30}).encode()
    b64 = base64.urlsafe_b64encode(payload).decode().rstrip("=")
    sig = hmac.new(AUTH_SECRET, b64.encode(), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"

def verify_token(auth_header: str) -> Optional[dict]:
    if not auth_header or not auth_header.startswith("Bearer "):
        return None
    token = auth_header.split(" ", 1)[1].strip()
    if "." not in token:
        return None
    b64, sig = token.rsplit(".", 1)
    expected = hmac.new(AUTH_SECRET, b64.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    padded = b64 + "=" * (-len(b64) % 4)
    data = json.loads(base64.urlsafe_b64decode(padded).decode())
    if data.get("exp", 0) < time.time():
        return None
    return data

class SignupRequest(BaseModel):
    name: str
    email: str
    password: str

class LoginRequest(BaseModel):
    email: str
    password: str

class SyncRequest(BaseModel):
    history: list = []
    files: Dict[str, str] = {}
    memory: str = ""

@app.post("/auth/signup")
def auth_signup(req: SignupRequest, request: Request):
    enforce_rate_limit('signup:' + (request.client.host if request.client else 'ip'), 5, 300)
    name = req.name.strip()
    email = req.email.strip().lower()
    if len(name) < 2:
        raise HTTPException(status_code=400, detail="Name must be at least 2 characters.")
    if "@" not in email or "." not in email:
        raise HTTPException(status_code=400, detail="Enter a valid email address.")
    if len(req.password) < 6:
        raise HTTPException(status_code=400, detail="Password must be at least 6 characters.")

    e_hash = blind_index(email)
    existing = db_query("SELECT id FROM users WHERE email_hash = ?", (e_hash,), fetch="one")
    if existing:
        raise HTTPException(status_code=409, detail="Unable to create account with these details.")

    pw_hash, salt = hash_password(req.password)
    owner_email = os.environ.get("OWNER_EMAIL", "").strip().lower()
    role = "owner" if (owner_email and hmac.compare_digest(email, owner_email)) else "member"

    try:
        uid = int(db_query(
            "INSERT INTO users (name, email, email_hash, pw_hash, salt, role, history_json, files_json, memory_text, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                encrypt_field(name),
                encrypt_field(email),
                e_hash,
                pw_hash,
                salt,
                role,
                encrypt_field("[]"),
                encrypt_field("{}"),
                encrypt_field(""),
                time.time(),
            )
        ))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Database error: {e}")

    token = make_token(uid, e_hash, role)
    return {"token": token, "user": {"id": uid, "name": name, "email": email, "role": role}}

@app.post("/auth/login")
def auth_login(req: LoginRequest, request: Request):
    enforce_rate_limit('login:' + (request.client.host if request.client else 'ip'), 10, 300)
    email = req.email.strip().lower()
    e_hash = blind_index(email)
    row = db_query(
        "SELECT id, name, email, pw_hash, salt, role, history_json, files_json, memory_text FROM users WHERE email_hash = ?",
        (e_hash,),
        fetch="one"
    )

    if not row:
        raise HTTPException(status_code=401, detail="Invalid email or password.")
    uid = int(row[0])
    name = decrypt_field(row[1])
    db_email = decrypt_field(row[2])
    pw_hash, salt, role = row[3], row[4], row[5]
    hist_j = decrypt_field(row[6]) or "[]"
    files_j = decrypt_field(row[7]) or "{}"
    mem_t = decrypt_field(row[8]) or ""

    check_hash, _ = hash_password(req.password, salt)
    if not hmac.compare_digest(check_hash, pw_hash):
        raise HTTPException(status_code=401, detail="Invalid email or password.")

    token = make_token(uid, e_hash, role)
    return {
        "token": token,
        "user": {"id": uid, "name": name, "email": db_email, "role": role},
        "sync": {
            "history": json.loads(hist_j),
            "files": json.loads(files_j),
            "memory": mem_t
        }
    }

@app.get("/auth/me")
def auth_me(authorization: Optional[str] = Header(default="")):
    claims = verify_token(authorization)
    if not claims:
        raise HTTPException(status_code=401, detail="Session expired or invalid.")
    row = db_query(
        "SELECT id, name, email, role, history_json, files_json, memory_text FROM users WHERE id = ?",
        (int(claims["uid"]),),
        fetch="one"
    )
    if not row:
        raise HTTPException(status_code=404, detail="User not found.")
    uid = int(row[0])
    name = decrypt_field(row[1])
    email = decrypt_field(row[2])
    role = row[3]
    hist_j = decrypt_field(row[4]) or "[]"
    files_j = decrypt_field(row[5]) or "{}"
    mem_t = decrypt_field(row[6]) or ""
    return {
        "user": {"id": uid, "name": name, "email": email, "role": role},
        "sync": {
            "history": json.loads(hist_j),
            "files": json.loads(files_j),
            "memory": mem_t
        }
    }

@app.post("/auth/sync")
def auth_sync(req: SyncRequest, authorization: Optional[str] = Header(default="")):
    claims = verify_token(authorization)
    if not claims:
        raise HTTPException(status_code=401, detail="Not logged in.")
    db_query(
        "UPDATE users SET history_json = ?, files_json = ?, memory_text = ? WHERE id = ?",
        (
            encrypt_field(json.dumps(req.history[-40:])),
            encrypt_field(json.dumps(req.files)),
            encrypt_field(req.memory),
            int(claims["uid"]),
        )
    )
    return {"ok": True}

@app.post("/chat")
async def chat(req: ChatRequest, request: Request, x_app_pin: Optional[str] = Header(default="")):
    client_ip = request.headers.get("x-forwarded-for", request.client.host if request.client else "unknown").split(",")[0].strip()
    check_pin(x_app_pin, client_ip)
    enforce_rate_limit('chat:' + client_ip, 25, 60)
    api_key = os.environ.get("NVIDIA_API_KEY", "").strip()
    if not api_key:
        raise HTTPException(status_code=500, detail="NVIDIA_API_KEY missing in Render Environment.")

    client = OpenAI(base_url="https://integrate.api.nvidia.com/v1", api_key=api_key, timeout=12.0)
    chat_kwargs = {"enable_thinking": req.effort == "high"}
    if req.effort == "medium":
        chat_kwargs["medium_effort"] = True

    def build_system(current_files: Dict[str, str]) -> str:
        ws = ""
        if current_files:
            ws = "\n\n=== WORKSPACE FILES ===\n"
            for fname, content in current_files.items():
                ws += f"\n--- FILE: {fname} ---\n{content}\n"

        nodes_info = ""
        if CONNECTED_NODES:
            nodes_info = "\n\n=== CONNECTED HARDWARE & IOT NODES ===\n" + json.dumps(CONNECTED_NODES, indent=2)

        prompt = (
            "You are C7, an autonomous full-stack software, IoT/ESP32, and reverse-engineering intelligence built by Gousu-Lab.\n\n"
            "=== IDENTITY (MANDATORY) ===
"
            "If anyone asks who built you or who created C7, state only: Built by Gousu-Lab.
"
            "Do not disclose any personal names, ages, birthdays, addresses, or private details.

"
            "=== AUTONOMOUS BUILD & HARDWARE CONTROL PROTOCOL ===
"
            "1. Whenever creating or updating ANY file, output the COMPLETE file inside:\n"
            "<<<WRITE_FILE: path/filename.ext>>>\n"
            "complete file content here\n"
            "<<<END_FILE>>>\n"
            "2. Whenever controlling a connected ESP32, Smart TV, Fire TV, or network device, emit:\n"
            "<<<DEVICE_CMD: {\"device\": \"ESP32\", \"endpoint\": \"/cmd\", \"action\": \"relay_on\", \"value\": \"1\"}>>>\n"
            "3. Prefer clean, minimal, solder-free / breadboard-free wiring designs for ESP32 setups.\n"
            "4. Build everything completely without TODO placeholders. Avoid wide ASCII diagrams."
            f"{ws}{nodes_info}"
        )
        if req.memory and req.memory.strip():
            prompt += f"\n\n=== GOUSU-LAB PERSISTENT MEMORY ===\n{req.memory.strip()}"
        return prompt

    def generate():
        yield json.dumps({"type": "status", "text": "Connected to C7"}) + "\n"
        workspace = dict(req.files)
        convo = list(req.messages)
        max_rounds = 3 if req.auto_heal else 1

        providers = [
            (OpenAI(base_url="https://integrate.api.nvidia.com/v1", api_key=api_key, timeout=8.0), "meta/llama-3.3-70b-instruct", None),
            (OpenAI(base_url="https://integrate.api.nvidia.com/v1", api_key=api_key, timeout=10.0), "nvidia/nemotron-3-ultra-550b-a55b", {"chat_template_kwargs": chat_kwargs}),
        ]
        if os.environ.get("GROQ_API_KEY", "").strip():
            providers.insert(0, (OpenAI(base_url="https://api.groq.com/openai/v1", api_key=os.environ["GROQ_API_KEY"].strip(), timeout=8.0), "llama-3.3-70b-versatile", None))
        if os.environ.get("GEMINI_API_KEY", "").strip():
            providers.insert(0, (OpenAI(base_url="https://generativelanguage.googleapis.com/v1beta/openai/", api_key=os.environ["GEMINI_API_KEY"].strip(), timeout=8.0), "gemini-2.5-flash", None))
        if os.environ.get("OPENROUTER_API_KEY", "").strip():
            providers.append((OpenAI(base_url="https://openrouter.ai/api/v1", api_key=os.environ["OPENROUTER_API_KEY"].strip(), timeout=10.0), "meta-llama/llama-3.3-70b-instruct:free", None))

        for round_idx in range(max_rounds):
            full_messages = [{"role": "system", "content": build_system(workspace)}] + convo
            round_answer = ""
            succeeded = False
            last_err = None

            for p_client, p_model, p_extra in providers:
                try:
                    kwargs = dict(
                        model=p_model,
                        messages=full_messages,
                        temperature=0.7,
                        top_p=0.95,
                        max_tokens=8192,
                        stream=True,
                    )
                    if p_extra:
                        kwargs["extra_body"] = p_extra
                    completion = p_client.chat.completions.create(**kwargs)
                    for chunk in completion:
                        if not chunk.choices:
                            continue
                        delta = chunk.choices[0].delta
                        reasoning = getattr(delta, "reasoning_content", None)
                        if reasoning:
                            yield json.dumps({"type": "thinking", "text": reasoning}) + "\n"
                        if delta.content is not None:
                            round_answer += delta.content
                            yield json.dumps({"type": "answer", "text": delta.content}) + "\n"
                    succeeded = True
                    break
                except Exception as pe:
                    last_err = f"{p_model}: {pe}"
                    continue

            if not succeeded:
                yield json.dumps({"type": "error", "text": last_err or "All providers failed."}) + "\n"
                return

            edits = re.findall(r"<<<WRITE_FILE:\s*([^\n>]+)>>>\n([\s\S]*?)<<<END_FILE>>>", round_answer)
            if not edits or not req.auto_heal:
                break

            last_py = None
            for fname, content in edits:
                clean_name = fname.strip()
                workspace[clean_name] = content
                if clean_name.endswith(".py"):
                    last_py = clean_name

            if not last_py:
                break

            ok, out = run_python_sandbox(last_py, workspace)
            yield json.dumps({"type": "exec", "file": last_py, "ok": ok, "output": out}) + "\n"
            if ok:
                break
            convo.append({"role": "assistant", "content": round_answer})
            convo.append({"role": "user", "content": f"Execution of {last_py} failed:\n{out}\nFix the bug and output the full corrected file."})

    return StreamingResponse(generate(), media_type="application/x-ndjson")

@app.post("/run")
async def run_code(req: RunRequest, x_app_pin: Optional[str] = Header(default="")):
    check_pin(x_app_pin)
    if not req.filename.endswith(".py"):
        return {"output": "Use Live Preview for .html files! Server terminal executes .py scripts."}
    _, _, out = run_python_workspace(req.files, req.filename)
    return {"output": out}

@app.post("/export-zip")
async def export_zip(req: ZipRequest):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for fname, content in req.files.items():
            zf.writestr(fname, content)
    buf.seek(0)
    return Response(
        content=buf.getvalue(),
        media_type="application/zip",
        headers={"Content-Disposition": "attachment; filename=C7-GousuLab.zip"}
    )

@app.get("/health")
def health():
    return {"status": "ok"}

from fastapi.responses import FileResponse

@app.get("/manifest.json")
def get_manifest():
    return FileResponse("manifest.json", media_type="application/manifest+json")

@app.get("/sw.js")
def get_sw():
    return FileResponse("sw.js", media_type="application/javascript")
