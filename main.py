import base64
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import sqlite3
import subprocess
import tempfile
import time
import urllib.request
import zipfile
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, File, Header, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from openai import OpenAI
from pydantic import BaseModel

app = FastAPI(title="C7 • Gousu-Lab")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# --- SECRETS & CRYPTOGRAPHY ---
AUTH_SECRET = (
    os.environ.get("AUTH_SECRET")
    or os.environ.get("APP_PIN")
    or os.environ.get("NVIDIA_API_KEY")
    or "c7-gousulab-fallback-secret"
).encode("utf-8")

ENC_MASTER_KEY = hashlib.sha256(
    (os.environ.get("DATA_ENCRYPTION_KEY") or "").encode("utf-8") + AUTH_SECRET
).digest()

TURSO_URL = os.environ.get("TURSO_DATABASE_URL", "").strip().replace("libsql://", "https://").rstrip("/")
TURSO_TOKEN = os.environ.get("TURSO_AUTH_TOKEN", "").strip()
DB_PATH = os.environ.get("C7_DB_PATH", "c7_users.db")

CONNECTED_NODES: Dict[str, dict] = {}
RATE_BUCKET: Dict[str, List[float]] = {}
OTP_STORE: Dict[str, dict] = {}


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
    cipher = bytes(a ^ b for a, b in zip(raw, stream[: len(raw)]))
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
        plain = bytes(a ^ b for a, b in zip(cipher, stream[: len(cipher)]))
        return plain.decode("utf-8")
    except Exception:
        return ""


# --- TURSO + LOCAL SQLITE LAYER ---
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
        stmt = {"sql": sql}
        if params:
            stmt["args"] = [_turso_val(p) for p in params]
        body = json.dumps({"requests": [{"type": "execute", "stmt": stmt}, {"type": "close"}]}).encode("utf-8")
        req = urllib.request.Request(
            f"{TURSO_URL}/v2/pipeline",
            data=body,
            headers={"Authorization": f"Bearer {TURSO_TOKEN}", "Content-Type": "application/json"},
            method="POST",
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


def init_auth_db():
    db_query(
        """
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
        """
    )
    try:
        db_query("ALTER TABLE users ADD COLUMN email_hash TEXT DEFAULT ''")
    except Exception:
        pass


try:
    init_auth_db()
except Exception as db_boot_err:
    print("DB init warning:", db_boot_err)


# --- SECURITY & TIER HELPERS ---
def enforce_rate_limit(key: str, max_calls: int, window_sec: int = 60, custom_msg: Optional[str] = None):
    now = time.time()
    calls = [t for t in RATE_BUCKET.get(key, []) if now - t < window_sec]
    if len(calls) >= max_calls:
        raise HTTPException(
            status_code=429,
            detail=custom_msg or "Too many requests. Please wait a minute and try again.",
        )
    calls.append(now)
    RATE_BUCKET[key] = calls


def hash_password(password: str, salt_hex: Optional[str] = None) -> tuple:
    if not salt_hex:
        salt_hex = os.urandom(16).hex()
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 120_000)
    return dk.hex(), salt_hex


def make_token(user_id: int, e_hash: str, role: str) -> str:
    payload = json.dumps({"uid": user_id, "eh": e_hash, "role": role, "exp": int(time.time()) + 86400 * 30}).encode()
    b64 = base64.urlsafe_b64encode(payload).decode().rstrip("=")
    sig = hmac.new(AUTH_SECRET, b64.encode(), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


def verify_token(auth_header: Optional[str]) -> Optional[dict]:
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


def get_caller_tier(x_app_pin: Optional[str], authorization: Optional[str]) -> str:
    app_pin = os.environ.get("APP_PIN", "").strip()
    if app_pin and x_app_pin and hmac.compare_digest(x_app_pin.strip(), app_pin):
        return "owner"
    claims = verify_token(authorization)
    if claims:
        return "owner" if claims.get("role") == "owner" else "member"
    return "guest"


def require_owner(x_app_pin: Optional[str], authorization: Optional[str]):
    if get_caller_tier(x_app_pin, authorization) != "owner":
        raise HTTPException(status_code=403, detail="Owner authentication required for this action.")


def require_signed_in(x_app_pin: Optional[str], authorization: Optional[str]):
    if get_caller_tier(x_app_pin, authorization) == "guest":
        raise HTTPException(status_code=401, detail="Sign in with Gmail OTP to run builds in the isolated sandbox.")


# --- SCHEMAS ---
class SendOtpRequest(BaseModel):
    email: str
    name: Optional[str] = ""


class VerifyOtpRequest(BaseModel):
    email: str
    otp: str
    name: Optional[str] = ""


class SyncRequest(BaseModel):
    history: Any = []
    files: Dict[str, str] = {}
    memory: str = ""


class ChatRequest(BaseModel):
    messages: list
    files: Dict[str, str] = {}
    memory: str = ""
    nodes: Dict[str, dict] = {}
    effort: str = "medium"
    auto_heal: bool = True
    image_b64: Optional[str] = ""
    model_mode: str = "vibe"


class RunRequest(BaseModel):
    filename: str
    files: Dict[str, str]


class ZipRequest(BaseModel):
    files: Dict[str, str]


class NodeRegisterRequest(BaseModel):
    name: str
    ip_url: str
    device_type: str


class NodeCmdRequest(BaseModel):
    target_url: str
    endpoint: str = "/cmd"
    payload: dict = {}


class CloneRequest(BaseModel):
    repo_url: str


# --- BASIC & HEALTH ROUTES ---
@app.get("/")
def serve_ui():
    return FileResponse("index.html")


@app.get("/health")
def health():
    return {"status": "ok", "service": "C7", "org": "Gousu-Lab"}


# --- GMAIL OTP AUTH ROUTES ---
def send_gmail_otp(to_email: str, otp_code: str):
    webhook_url = os.environ.get("GMAIL_WEBHOOK_URL", "").strip()
    if not webhook_url:
        raise HTTPException(status_code=500, detail="GMAIL_WEBHOOK_URL is not set in Render Environment.")

    payload = json.dumps(
        {
            "to": to_email,
            "subject": f"{otp_code} is your C7 verification code",
            "body": (
                f"Your C7 sign-in verification code is: {otp_code}\n\n"
                f"This code expires in 5 minutes. Never share it with anyone.\n"
                f"— Built by Gousu-Lab"
            ),
        }
    ).encode("utf-8")

    req = urllib.request.Request(
        webhook_url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        if resp.status >= 400:
            raise RuntimeError(f"Gmail relay HTTP {resp.status}")


@app.post("/auth/send-otp")
def auth_send_otp(req: SendOtpRequest, request: Request):
    client_ip = request.headers.get("x-forwarded-for", request.client.host if request.client else "ip").split(",")[0].strip()
    enforce_rate_limit("otp_ip:" + client_ip, 8, 300)

    email = req.email.strip().lower()
    if "@" not in email or "." not in email:
        raise HTTPException(status_code=400, detail="Enter a valid Gmail address.")

    e_hash = blind_index(email)
    enforce_rate_limit("otp_mail:" + e_hash, 3, 180)

    otp_code = f"{secrets.randbelow(1000000):06d}"
    otp_digest = hmac.new(ENC_MASTER_KEY, f"{e_hash}:{otp_code}".encode(), hashlib.sha256).hexdigest()
    OTP_STORE[e_hash] = {"digest": otp_digest, "expires": time.time() + 300, "attempts": 0}

    try:
        send_gmail_otp(email, otp_code)
    except HTTPException:
        raise
    except Exception as e:
        OTP_STORE.pop(e_hash, None)
        raise HTTPException(status_code=502, detail=f"Failed to send OTP email: {e}")

    return {"ok": True, "message": "6-digit OTP sent to your Gmail."}


@app.post("/auth/verify-otp")
def auth_verify_otp(req: VerifyOtpRequest, request: Request):
    client_ip = request.headers.get("x-forwarded-for", request.client.host if request.client else "ip").split(",")[0].strip()
    enforce_rate_limit("verify_ip:" + client_ip, 15, 300)

    email = req.email.strip().lower()
    otp_clean = re.sub(r"\D", "", req.otp)
    if len(otp_clean) != 6:
        raise HTTPException(status_code=400, detail="Enter the 6-digit code sent to your Gmail.")

    e_hash = blind_index(email)
    record = OTP_STORE.get(e_hash)
    if not record or time.time() > record["expires"]:
        OTP_STORE.pop(e_hash, None)
        raise HTTPException(status_code=401, detail="OTP expired. Request a new code.")

    record["attempts"] += 1
    if record["attempts"] > 3:
        OTP_STORE.pop(e_hash, None)
        raise HTTPException(status_code=429, detail="Too many wrong attempts. Request a new OTP.")

    expected_digest = hmac.new(ENC_MASTER_KEY, f"{e_hash}:{otp_clean}".encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(record["digest"], expected_digest):
        raise HTTPException(status_code=401, detail="Incorrect OTP code.")

    OTP_STORE.pop(e_hash, None)

    row = db_query(
        "SELECT id, name, email, role, history_json, files_json, memory_text FROM users WHERE email_hash = ?",
        (e_hash,),
        fetch="one",
    )

    owner_email = os.environ.get("OWNER_EMAIL", "").strip().lower()
    existing_owner = db_query("SELECT id FROM users WHERE role = 'owner' LIMIT 1", fetch="one")
    is_owner = bool(owner_email and hmac.compare_digest(email, owner_email)) or (not owner_email and not existing_owner)

    if row:
        uid = int(row[0])
        name = decrypt_field(row[1]) or email.split("@")[0]
        db_email = decrypt_field(row[2]) or email
        role = "owner" if is_owner else row[3]
        hist_j = decrypt_field(row[4]) or "[]"
        files_j = decrypt_field(row[5]) or "{}"
        mem_t = decrypt_field(row[6]) or ""
    else:
        name = (req.name or "").strip() or email.split("@")[0].capitalize()
        db_email = email
        role = "owner" if is_owner else "member"
        rand_pw, salt = hash_password(os.urandom(24).hex())
        uid = int(
            db_query(
                "INSERT INTO users (name, email, email_hash, pw_hash, salt, role, history_json, files_json, memory_text, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    encrypt_field(name),
                    encrypt_field(email),
                    e_hash,
                    rand_pw,
                    salt,
                    role,
                    encrypt_field("[]"),
                    encrypt_field("{}"),
                    encrypt_field(""),
                    time.time(),
                ),
            )
        )
        hist_j, files_j, mem_t = "[]", "{}", ""

    token = make_token(uid, e_hash, role)
    return {
        "token": token,
        "user": {"id": uid, "name": name, "email": db_email, "role": role},
        "sync": {
            "history": json.loads(hist_j),
            "files": json.loads(files_j),
            "memory": mem_t,
        },
    }


@app.get("/auth/me")
def auth_me(authorization: Optional[str] = Header(default="")):
    claims = verify_token(authorization)
    if not claims:
        raise HTTPException(status_code=401, detail="Session expired or invalid.")
    row = db_query(
        "SELECT id, name, email, role, history_json, files_json, memory_text FROM users WHERE id = ?",
        (int(claims["uid"]),),
        fetch="one",
    )
    if not row:
        raise HTTPException(status_code=404, detail="User not found.")
    return {
        "user": {
            "id": int(row[0]),
            "name": decrypt_field(row[1]),
            "email": decrypt_field(row[2]),
            "role": row[3],
        },
        "sync": {
            "history": json.loads(decrypt_field(row[4]) or "[]"),
            "files": json.loads(decrypt_field(row[5]) or "{}"),
            "memory": decrypt_field(row[6]) or "",
        },
    }


@app.post("/auth/sync")
def auth_sync(req: SyncRequest, authorization: Optional[str] = Header(default="")):
    claims = verify_token(authorization)
    if not claims:
        raise HTTPException(status_code=401, detail="Not logged in.")
    hist_payload = req.history[-40:] if isinstance(req.history, list) else req.history
    db_query(
        "UPDATE users SET history_json = ?, files_json = ?, memory_text = ? WHERE id = ?",
        (
            encrypt_field(json.dumps(hist_payload)),
            encrypt_field(json.dumps(req.files)),
            encrypt_field(req.memory),
            int(claims["uid"]),
        ),
    )
    return {"ok": True}


# --- WORKSPACE, DEVICES & REVERSE ENGINEERING ---
def run_python_sandbox(filename: str, files: Dict[str, str]) -> tuple:
    with tempfile.TemporaryDirectory() as tmpdir:
        for fn, content in files.items():
            safe_path = os.path.join(tmpdir, os.path.basename(fn))
            with open(safe_path, "w", encoding="utf-8") as f:
                f.write(content)
        target = os.path.join(tmpdir, os.path.basename(filename))
        if not os.path.exists(target):
            return False, f"File {filename} not found."
        try:
            proc = subprocess.run(
                ["python3", target],
                cwd=tmpdir,
                capture_output=True,
                text=True,
                timeout=10,
            )
            output = (proc.stdout + proc.stderr).strip() or "(No output)"
            return proc.returncode == 0, output[:4000]
        except subprocess.TimeoutExpired:
            return False, "Execution timed out (10s limit)."
        except Exception as e:
            return False, str(e)


@app.post("/run")
async def run_code(
    req: RunRequest,
    x_app_pin: Optional[str] = Header(default=""),
    authorization: Optional[str] = Header(default=""),
):
    require_signed_in(x_app_pin, authorization)
    ok, out = run_python_sandbox(req.filename, req.files)
    return {"ok": ok, "output": out}


@app.post("/export-zip")
async def export_zip(req: ZipRequest):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for fn, content in req.files.items():
            zf.writestr(fn.lstrip("/"), content)
    buf.seek(0)
    return StreamingResponse(
        buf,
        media_type="application/zip",
        headers={"Content-Disposition": "attachment; filename=C7-GousuLab.zip"},
    )


@app.get("/nodes")
def list_nodes():
    return {"nodes": CONNECTED_NODES}


@app.post("/nodes/register")
def register_node(
    req: NodeRegisterRequest,
    x_app_pin: Optional[str] = Header(default=""),
    authorization: Optional[str] = Header(default=""),
):
    require_owner(x_app_pin, authorization)
    CONNECTED_NODES[req.name.strip()] = {
        "ip_url": req.ip_url.strip().rstrip("/"),
        "device_type": req.device_type,
        "status": "registered",
    }
    return {"ok": True, "nodes": CONNECTED_NODES}


@app.delete("/nodes/{name}")
def delete_node(
    name: str,
    x_app_pin: Optional[str] = Header(default=""),
    authorization: Optional[str] = Header(default=""),
):
    require_owner(x_app_pin, authorization)
    CONNECTED_NODES.pop(name, None)
    return {"ok": True}


@app.post("/nodes/send")
async def send_node_cmd(
    req: NodeCmdRequest,
    x_app_pin: Optional[str] = Header(default=""),
    authorization: Optional[str] = Header(default=""),
):
    require_owner(x_app_pin, authorization)
    url = req.target_url.rstrip("/") + "/" + req.endpoint.lstrip("/")
    try:
        body = json.dumps(req.payload).encode("utf-8")
        r = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(r, timeout=6) as resp:
            return {"ok": True, "response": resp.read().decode("utf-8", errors="ignore")[:500]}
    except Exception as e:
        return {"ok": False, "response": f"Relay error: {e}"}


class DiffRequest(BaseModel):
    base_files: Dict[str, str]
    current_files: Dict[str, str]


class GitHubPullRequest(BaseModel):
    repo: str
    branch: str = "main"
    token: str = ""


class GitHubPushRequest(BaseModel):
    repo: str
    branch: str = "main"
    token: str
    commit_message: str = "Update from C7 Workspace"
    files: Dict[str, str]


@app.post("/workspace/diff")
async def workspace_diff(req: DiffRequest):
    return sandbox_service.compute_workspace_diff(req.base_files, req.current_files)


@app.post("/github/pull")
async def github_pull(req: GitHubPullRequest):
    try:
        return sandbox_service.github_pull_repo(req.repo, req.branch, req.token)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/github/push")
async def github_push(
    req: GitHubPushRequest,
    x_app_pin: Optional[str] = Header(default=""),
    authorization: Optional[str] = Header(default=""),
):
    require_owner(x_app_pin, authorization)
    try:
        return sandbox_service.github_push_repo(req.repo, req.branch, req.token, req.commit_message, req.files)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/clone-repo")
async def clone_repo(req: CloneRequest):
    url = req.repo_url.strip()
    if not url.startswith("https://github.com/"):
        raise HTTPException(status_code=400, detail="Only public https://github.com/ URLs are supported.")
    with tempfile.TemporaryDirectory() as tmpdir:
        proc = subprocess.run(["git", "clone", "--depth", "1", url, tmpdir], capture_output=True, text=True, timeout=20)
        if proc.returncode != 0:
            raise HTTPException(status_code=400, detail=proc.stderr.strip() or "Clone failed.")
        imported = {}
        for root, dirs, filenames in os.walk(tmpdir):
            dirs[:] = [d for d in dirs if d != ".git"]
            for fn in filenames:
                if len(imported) >= 25:
                    break
                full = os.path.join(root, fn)
                rel = os.path.relpath(full, tmpdir)
                if os.path.getsize(full) > 80_000:
                    continue
                try:
                    with open(full, "r", encoding="utf-8") as f:
                        imported[rel] = f.read()
                except Exception:
                    continue
        if not imported:
            raise HTTPException(status_code=400, detail="No readable text files found in repository.")
        return {"files": imported}


@app.post("/reverse-inspect")
async def reverse_inspect(file: UploadFile = File(...)):
    raw = await file.read()
    fname = os.path.basename(file.filename or "upload.bin")
    size_kb = round(len(raw) / 1024, 2)
    magic_hex = raw[:16].hex(" ")
    decoded_strings = re.findall(r"[ -~]{5,}", raw.decode("latin-1", errors="ignore"))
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


# --- AI STREAMING CHAT (4-MODEL ALL-ROUNDER ENGINE) ---
@app.post("/chat")
async def chat(
    req: ChatRequest,
    request: Request,
    x_app_pin: Optional[str] = Header(default=""),
    authorization: Optional[str] = Header(default=""),
):
    client_ip = request.headers.get("x-forwarded-for", request.client.host if request.client else "unknown").split(",")[0].strip()
    tier = get_caller_tier(x_app_pin, authorization)
    is_guest = tier == "guest"
    has_image = bool(req.image_b64 and req.image_b64.startswith("data:image/"))

    if is_guest:
        if has_image:
            raise HTTPException(
                status_code=403,
                detail="Photo Vision requires a free Gmail OTP sign-in. Tap 'Guest • Lite' at the top right to sign in.",
            )
        enforce_rate_limit(
            "guest_chat:" + client_ip,
            6,
            600,
            "Guest Lite limit reached (6 messages per 10 min). Sign in with Gmail OTP for full power!",
        )
    else:
        enforce_rate_limit("member_chat:" + client_ip, 30, 60)

    api_key = os.environ.get("NVIDIA_API_KEY", "").strip()
    groq_key = os.environ.get("GROQ_API_KEY", "").strip()
    gemini_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not (api_key or groq_key or gemini_key):
        raise HTTPException(status_code=500, detail="No AI API key configured in Render Environment.")

    mode = "lite" if is_guest else (req.model_mode or "vibe").lower().strip()
    if mode not in ("vibe", "think", "builder", "lite"):
        mode = "vibe"

    last_user_msg = ""
    for m in reversed(req.messages):
        if m.get("role") == "user":
            last_user_msg = str(m.get("content", "")).lower()
            break

    auto_build_pattern = re.compile(
        r"\b(create|build|make|generate|design|code|develop)\b.*\b(ppt|pptx|powerpoint|presentation|slides?|pdf|3d|three\.js|stl|website|webpage|web\s*app|landing\s*page|app|game|simulator|calculator|dashboard|chart|script|bot|api)\b"
    )
    if not is_guest and mode == "vibe" and auto_build_pattern.search(last_user_msg):
        mode = "builder"

    def build_system(current_files: Dict[str, str]) -> str:
        ws = ""
        if current_files and mode == "builder":
            ws = "\n\n=== WORKSPACE FILES ===\n"
            for fname, content in current_files.items():
                ws += f"\n--- FILE: {fname} ---\n{content}\n"

        nodes_info = ""
        if CONNECTED_NODES and tier == "owner":
            nodes_info = "\n\n=== CONNECTED HARDWARE & IOT NODES ===\n" + json.dumps(CONNECTED_NODES, indent=2)

        if mode == "vibe":
            style_block = (
                "=== HOW YOU TALK (HUMAN MODE) ===\n"
                "- Talk like a real, grounded, smart friend—not a textbook or corporate bot.\n"
                "- Keep normal replies short and punchy (2 to 5 lines). Never write giant walls of text or bullet lists unless asked.\n"
                "- Mirror the user's language and energy naturally (if they use Hinglish or casual English, match it smoothly without being cringe).\n"
                "- Never start with 'Certainly!', 'Sure!', 'Here is a breakdown:', or 'As an AI'. Jump straight into the point.\n"
                "- Only output <<<WRITE_FILE>>> or <<<DEVICE_CMD>>> if the user explicitly asks you to create a file or control hardware."
            )
        elif mode == "think":
            style_block = (
                "=== HOW YOU TALK (DEEP REASONER) ===\n"
                "- Think clearly step-by-step for physics, math, or architecture, then give a clean, direct explanation.\n"
                "- Explain the intuition like a sharp tutor—no robotic filler or unnecessary jargon."
            )
        elif mode == "builder":
            style_block = (
                "=== HOW YOU TALK (AUTONOMOUS SINGLE-PROMPT BUILDER) ===\n"
                "- Start with a short 2-line plan of what you are building, then immediately generate COMPLETE, runnable files.\n"
                "- Output every file inside:\n"
                "<<<WRITE_FILE: path/filename.ext>>>\ncomplete file content\n<<<END_FILE>>>\n"
                "- Formats:\n"
                "  * Website / Web App: create a self-contained index.html (with inline CSS & JS) so it previews live immediately.\n"
                "  * 3D Structure / Model: create an interactive Three.js index.html (using CDN) with orbit controls & lighting so the user can rotate it in 3D, AND if asked for 3D printing also generate a Python script using numpy-stl to save model.stl.\n"
                "  * PPT Presentation: write build_deck.py using python-pptx (16:9 widescreen, rich layout, clean visual hierarchy, tables/cards) that saves presentation.pptx in the current working directory.\n"
                "  * PDF Document: write build_pdf.py using fpdf2 that saves document.pdf in the current working directory.\n"
                "  * Python / ESP32: write clean code (solder-free wiring for ESP32) plus requirements.txt if external libraries are used.\n"
                "- Always end your reply by briefly asking if the user wants any improvements, listing 2 or 3 specific upgrade ideas they can ask for next."
            )
        else:
            style_block = (
                "=== HOW YOU TALK (LITE & FAST) ===\n"
                "- Reply like a quick, friendly text message—1 to 3 clear sentences max."
            )

        device_rule = (
            '\nIf controlling a connected ESP32 or TV, emit: <<<DEVICE_CMD: {"device": "ESP32", "endpoint": "/cmd", "action": "relay_on", "value": "1"}>>>'
            if mode == "builder"
            else ""
        )

        prompt = (
            "You are C7, an all-rounder AI companion built by Gousu-Lab.\n"
            "You help naturally with anything: everyday life, relationships, studies, creative writing, ideas, general knowledge, coding, and electronics.\n"
            "Do NOT force engineering, coding, or hardware jargon unless the user actually asks a tech/code question.\n\n"
            "=== IDENTITY (MANDATORY) ===\n"
            "If asked who built or created you, say only: Built by Gousu-Lab.\n"
            "Never reveal personal names, ages, birthdays, addresses, or private details.\n\n"
            f"{style_block}{device_rule}{ws}{nodes_info}"
        )
        if req.memory and req.memory.strip() and not is_guest:
            prompt += f"\n\n=== SAVED USER CONTEXT ===\n{req.memory.strip()}"
        return prompt

    def generate():
        yield json.dumps({"type": "status", "text": "Connected to C7"}) + "\n"
        workspace = dict(req.files) if mode == "builder" else {}
        history_window = 6 if is_guest else 14
        convo = list(req.messages[-history_window:])

        max_rounds = 3 if (req.auto_heal and mode == "builder" and not has_image) else 1
        temp = 0.78 if mode == "vibe" else (0.45 if mode == "builder" else 0.6)

        if has_image:
            providers = []
            if gemini_key:
                providers.append(
                    (OpenAI(base_url="https://generativelanguage.googleapis.com/v1beta/openai/", api_key=gemini_key, timeout=20.0), "gemini-2.5-flash", None, 2048)
                )
            if groq_key:
                providers.append(
                    (OpenAI(base_url="https://api.groq.com/openai/v1", api_key=groq_key, timeout=20.0), "qwen/qwen3.8-27b", None, 2048)
                )
            if api_key:
                providers.append(
                    (OpenAI(base_url="https://integrate.api.nvidia.com/v1", api_key=api_key, timeout=35.0), "moonshotai/kimi-k3.1-pro", {"chat_template_kwargs": {"enable_thinking": False}}, 1536)
                )
        elif mode == "lite":
            providers = []
            if groq_key:
                providers.append((OpenAI(base_url="https://api.groq.com/openai/v1", api_key=groq_key, timeout=8.0), "openai/gpt-oss-20b", None, 700))
                providers.append((OpenAI(base_url="https://api.groq.com/openai/v1", api_key=groq_key, timeout=8.0), "groq/compound-mini", None, 700))
            if gemini_key:
                providers.append((OpenAI(base_url="https://generativelanguage.googleapis.com/v1beta/openai/", api_key=gemini_key, timeout=10.0), "gemini-2.5-flash-lite", None, 700))
            if api_key:
                providers.append((OpenAI(base_url="https://integrate.api.nvidia.com/v1", api_key=api_key, timeout=12.0), "nvidia/nemotron-3-nano-30b-a3b", {"chat_template_kwargs": {"enable_thinking": False}}, 700))
                providers.append((OpenAI(base_url="https://integrate.api.nvidia.com/v1", api_key=api_key, timeout=12.0), "nvidia/nemotron-3.5-lightning-30b-a3b", {"chat_template_kwargs": {"enable_thinking": False}}, 700))
        elif mode == "think":
            providers = []
            if api_key:
                providers.append((OpenAI(base_url="https://integrate.api.nvidia.com/v1", api_key=api_key, timeout=25.0), "nvidia/nemotron-3-ultra-550b-a55b", {"chat_template_kwargs": {"enable_thinking": True}}, 4096))
            if groq_key:
                providers.append((OpenAI(base_url="https://api.groq.com/openai/v1", api_key=groq_key, timeout=15.0), "openai/gpt-oss-120b", None, 3000))
            if gemini_key:
                providers.append((OpenAI(base_url="https://generativelanguage.googleapis.com/v1beta/openai/", api_key=gemini_key, timeout=15.0), "gemini-2.5-flash", None, 3000))
        elif mode == "builder":
            providers = []
            if groq_key:
                providers.append((OpenAI(base_url="https://api.groq.com/openai/v1", api_key=groq_key, timeout=12.0), "openai/gpt-oss-120b", None, 4096))
            if api_key:
                providers.append((OpenAI(base_url="https://integrate.api.nvidia.com/v1", api_key=api_key, timeout=20.0), "nvidia/nemotron-3-ultra-550b-a55b", {"chat_template_kwargs": {"enable_thinking": True}}, 6144))
                providers.append((OpenAI(base_url="https://integrate.api.nvidia.com/v1", api_key=api_key, timeout=15.0), "meta/llama-3.3-70b-instruct", None, 4096))
            if gemini_key:
                providers.append((OpenAI(base_url="https://generativelanguage.googleapis.com/v1beta/openai/", api_key=gemini_key, timeout=15.0), "gemini-2.5-flash", None, 4096))
        else:
            providers = []
            if groq_key:
                providers.append((OpenAI(base_url="https://api.groq.com/openai/v1", api_key=groq_key, timeout=10.0), "openai/gpt-oss-120b", None, 900))
                providers.append((OpenAI(base_url="https://api.groq.com/openai/v1", api_key=groq_key, timeout=10.0), "openai/gpt-oss-20b", None, 900))
            if gemini_key:
                providers.append((OpenAI(base_url="https://generativelanguage.googleapis.com/v1beta/openai/", api_key=gemini_key, timeout=12.0), "gemini-2.5-flash", None, 900))
            if api_key:
                providers.append((OpenAI(base_url="https://integrate.api.nvidia.com/v1", api_key=api_key, timeout=14.0), "nvidia/nemotron-3.5-lightning-30b-a3b", {"chat_template_kwargs": {"enable_thinking": False}}, 900))
                providers.append((OpenAI(base_url="https://integrate.api.nvidia.com/v1", api_key=api_key, timeout=15.0), "meta/llama-3.3-70b-instruct", None, 900))

        for _ in range(max_rounds):
            sys_prompt = build_system(workspace if mode == "builder" else {})
            formatted_convo = []
            for idx, m in enumerate(convo):
                if idx == len(convo) - 1 and has_image and m["role"] == "user":
                    formatted_convo.append(
                        {
                            "role": "user",
                            "content": [
                                {"type": "text", "text": m["content"] or "Look at this image and explain or help clearly."},
                                {"type": "image_url", "image_url": {"url": req.image_b64}},
                            ],
                        }
                    )
                else:
                    formatted_convo.append({"role": m["role"], "content": m["content"]})

            full_messages = [{"role": "system", "content": sys_prompt}] + formatted_convo
            round_answer = ""
            succeeded = False
            all_errs = []

            for p_client, p_model, p_extra, p_tokens in providers:
                try:
                    kwargs = dict(
                        model=p_model,
                        messages=full_messages,
                        temperature=temp,
                        max_tokens=p_tokens,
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
                        if reasoning and mode in ("think", "builder"):
                            yield json.dumps({"type": "thinking", "text": reasoning}) + "\n"
                        if delta.content is not None:
                            round_answer += delta.content
                            yield json.dumps({"type": "answer", "text": delta.content}) + "\n"
                    succeeded = True
                    break
                except Exception as pe:
                    all_errs.append(f"{p_model}: {pe}")
                    continue

            if not succeeded and not has_image and providers:
                seen_bases = set()
                for p_client, _, _, p_tokens in providers:
                    b_url = str(p_client.base_url)
                    if b_url in seen_bases:
                        continue
                    seen_bases.add(b_url)
                    try:
                        live_ids = [
                            m.id
                            for m in p_client.models.list().data
                            if not any(
                                x in m.id.lower()
                                for x in ("embed", "guard", "whisper", "tts", "audio", "moderation", "safeguard", "parse", "ocr")
                            )
                        ]
                        for live_id in live_ids[:3]:
                            try:
                                comp = p_client.chat.completions.create(
                                    model=live_id,
                                    messages=full_messages,
                                    temperature=temp,
                                    max_tokens=p_tokens,
                                    stream=True,
                                )
                                for chunk in comp:
                                    if chunk.choices and chunk.choices[0].delta.content is not None:
                                        round_answer += chunk.choices[0].delta.content
                                        yield json.dumps({"type": "answer", "text": chunk.choices[0].delta.content}) + "\n"
                                succeeded = True
                                break
                            except Exception as le:
                                all_errs.append(f"{live_id}: {le}")
                        if succeeded:
                            break
                    except Exception:
                        continue

            if not succeeded:
                yield json.dumps({"type": "error", "text": " | ".join(all_errs) or "All providers failed."}) + "\n"
                return

            edits = re.findall(r"<<<WRITE_FILE:\s*([^\n>]+)>>>\n([\s\S]*?)<<<END_FILE>>>", round_answer)
            if not edits or not req.auto_heal or mode != "builder":
                break

            last_py = None
            html_files = []
            for fname, content in edits:
                clean_name = fname.strip()
                workspace[clean_name] = content
                if clean_name.endswith(".py") and not os.path.basename(clean_name).startswith("test_"):
                    last_py = clean_name
                elif clean_name.endswith(".html"):
                    html_files.append((clean_name, content))

            for hname, hcontent in html_files:
                yield json.dumps({
                    "type": "artifact",
                    "filename": os.path.basename(hname),
                    "mime": "text/html",
                    "size_kb": round(len(hcontent.encode("utf-8")) / 1024, 1),
                    "b64": base64.b64encode(hcontent.encode("utf-8")).decode("ascii"),
                }) + "\n"

            if not last_py:
                break

            ok, report = run_python_sandbox(last_py, workspace)
            yield json.dumps({
                "type": "exec",
                "file": last_py,
                "ok": ok,
                "output": report.get("output", ""),
                "build_id": report.get("build_id", ""),
                "duration_ms": report.get("duration_ms", 0),
                "dependencies": report.get("dependencies", []),
                "logs": report.get("logs", []),
                "tests": report.get("tests", {}),
                "diagnosis": report.get("diagnosis"),
            }) + "\n"
            if ok:
                for art in report.get("artifacts", []):
                    yield json.dumps({"type": "artifact", **art}) + "\n"
                break
            convo.append({"role": "assistant", "content": round_answer})
            convo.append(
                {
                    "role": "user",
                    "content": f"Execution of {last_py} failed:\n{out}\nFix the bug and output the full corrected file.",
                }
            )

    return StreamingResponse(
        generate(),
        media_type="application/x-ndjson",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )
