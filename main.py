import asyncio
import base64
import hashlib
import hmac
import importlib.util
import io
import ipaddress
import json
import logging
import math
import os
import re
import secrets
import socket
import sqlite3
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import weakref
import zipfile
from collections import deque
from contextlib import asynccontextmanager
from typing import Any, Dict, List, Optional, Tuple

from argon2 import PasswordHasher, Type as Argon2Type
from argon2 import exceptions as argon2_exceptions
from fastapi import BackgroundTasks, FastAPI, File, Header, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, Response, StreamingResponse
from openai import AsyncOpenAI
try:
    from openai import APIConnectionError as _OpenAIConnError, APITimeoutError as _OpenAITimeoutError
except ImportError:
    _OpenAIConnError = ()  # type: ignore[assignment]
    _OpenAITimeoutError = ()  # type: ignore[assignment]
from pydantic import BaseModel

try:
    import httpx2 as httpx
except ImportError:
    try:
        import httpx
    except ImportError:
        httpx = None

import sandbox_service
import verification_engine


def _http2_supported() -> bool:
    return httpx is not None and importlib.util.find_spec("h2") is not None


def _build_shared_http_client():
    if httpx is None:
        return None
    limits = httpx.Limits(
        max_connections=100,
        max_keepalive_connections=30,
        keepalive_expiry=45.0,
    )
    timeout = httpx.Timeout(connect=3.5, read=35.0, write=8.0, pool=3.0)
    return httpx.AsyncClient(
        http2=_http2_supported(),
        limits=limits,
        timeout=timeout,
        follow_redirects=True,
    )


SHARED_HTTP_CLIENT: Optional[Any] = None


_SHARED_CLIENT_LOOP_REF: Optional[weakref.ReferenceType] = None


def _current_running_loop():
    try:
        return asyncio.get_running_loop()
    except RuntimeError:
        return None


def get_shared_http_client():
    global SHARED_HTTP_CLIENT, _SHARED_CLIENT_LOOP_REF
    cur_loop = _current_running_loop()
    bound_loop = _SHARED_CLIENT_LOOP_REF() if _SHARED_CLIENT_LOOP_REF is not None else None
    loop_changed = (
        SHARED_HTTP_CLIENT is not None
        and cur_loop is not None
        and bound_loop is not cur_loop
    )
    if (
        SHARED_HTTP_CLIENT is None
        or getattr(SHARED_HTTP_CLIENT, "is_closed", False)
        or loop_changed
    ):
        SHARED_HTTP_CLIENT = _build_shared_http_client()
        _SHARED_CLIENT_LOOP_REF = weakref.ref(cur_loop) if cur_loop is not None else None
        ASYNC_CLIENT_POOL.clear()
    return SHARED_HTTP_CLIENT


@asynccontextmanager
async def lifespan(_app: FastAPI):
    global SHARED_HTTP_CLIENT, _SHARED_CLIENT_LOOP_REF
    ASYNC_CLIENT_POOL.clear()
    SHARED_HTTP_CLIENT = _build_shared_http_client()
    cur_loop = _current_running_loop()
    _SHARED_CLIENT_LOOP_REF = weakref.ref(cur_loop) if cur_loop is not None else None
    try:
        yield
    finally:
        if SHARED_HTTP_CLIENT is not None and not getattr(SHARED_HTTP_CLIENT, "is_closed", True):
            await SHARED_HTTP_CLIENT.aclose()
        SHARED_HTTP_CLIENT = None
        _SHARED_CLIENT_LOOP_REF = None
        ASYNC_CLIENT_POOL.clear()


app = FastAPI(title="C7 V2.1 • Secure Engineering Core", lifespan=lifespan)

app.add_middleware(GZipMiddleware, minimum_size=600)

def _parse_cors_origins() -> List[str]:
    defaults = [
        "https://nemotron-web.onrender.com",
        "http://127.0.0.1:8000",
        "http://localhost:8000",
    ]
    raw = os.environ.get("CORS_ORIGINS", "").strip()
    if not raw:
        return defaults
    parsed = [o.strip().rstrip("/") for o in raw.split(",") if o.strip() and o.strip() != "*"]
    return parsed or defaults


app.add_middleware(
    CORSMiddleware,
    allow_origins=_parse_cors_origins(),
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-App-Pin"],
)


# --- STRUCTURED JSON LOGGING & IN-MEMORY LATENCY TRACKER ---
class _JsonLogFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: Dict[str, Any] = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(record.created)),
            "level": record.levelname,
            "event": record.getMessage(),
        }
        extra = getattr(record, "c7_fields", None)
        if isinstance(extra, dict):
            payload.update(extra)
        return json.dumps(payload, ensure_ascii=False, default=str)


C7_LOGGER = logging.getLogger("c7")
if not C7_LOGGER.handlers:
    _log_handler = logging.StreamHandler()
    _log_handler.setFormatter(_JsonLogFormatter())
    C7_LOGGER.addHandler(_log_handler)
C7_LOGGER.setLevel(getattr(logging, os.environ.get("C7_LOG_LEVEL", "INFO").upper(), logging.INFO))
C7_LOGGER.propagate = False


def log_event(event: str, level: str = "INFO", **fields: Any) -> None:
    lvl = getattr(logging, level.upper(), logging.INFO)
    C7_LOGGER.log(lvl, event, extra={"c7_fields": fields} if fields else {})


class LatencyTracker:
    """Thread-safe bounded in-memory ring-buffer latency tracker (p50/p95/p99)."""

    def __init__(self, maxlen: int = 500):
        self._lock = threading.Lock()
        self._maxlen = maxlen
        self._all: deque = deque(maxlen=maxlen)
        self._by_route: Dict[str, deque] = {}
        self._total_requests = 0
        self._total_errors = 0
        self._route_counts: Dict[str, int] = {}
        self._route_errors: Dict[str, int] = {}

    @staticmethod
    def _percentile(sorted_vals: List[float], pct: float) -> float:
        if not sorted_vals:
            return 0.0
        idx = min(len(sorted_vals) - 1, max(0, math.ceil((pct / 100.0) * len(sorted_vals)) - 1))
        return round(sorted_vals[idx], 2)

    def record(self, route: str, duration_ms: float, status_code: int) -> None:
        ms = round(max(0.0, float(duration_ms)), 2)
        is_err = int(status_code) >= 400
        norm_route = (route or "/unknown")[:120]
        with self._lock:
            self._all.append(ms)
            self._total_requests += 1
            if is_err:
                self._total_errors += 1
            bucket = self._by_route.get(norm_route)
            if bucket is None:
                if len(self._by_route) >= 64:
                    norm_route = "/other"
                    bucket = self._by_route.setdefault(norm_route, deque(maxlen=self._maxlen))
                else:
                    bucket = deque(maxlen=self._maxlen)
                    self._by_route[norm_route] = bucket
            bucket.append(ms)
            self._route_counts[norm_route] = self._route_counts.get(norm_route, 0) + 1
            if is_err:
                self._route_errors[norm_route] = self._route_errors.get(norm_route, 0) + 1

    def summary(self, include_routes: bool = False) -> Dict[str, Any]:
        with self._lock:
            all_sorted = sorted(self._all)
            out: Dict[str, Any] = {
                "count": self._total_requests,
                "errors": self._total_errors,
                "samples": len(all_sorted),
                "p50_ms": self._percentile(all_sorted, 50),
                "p95_ms": self._percentile(all_sorted, 95),
                "p99_ms": self._percentile(all_sorted, 99),
            }
            if include_routes:
                routes: Dict[str, Dict[str, Any]] = {}
                for r_name, r_deque in self._by_route.items():
                    rs = sorted(r_deque)
                    routes[r_name] = {
                        "count": self._route_counts.get(r_name, 0),
                        "errors": self._route_errors.get(r_name, 0),
                        "p50_ms": self._percentile(rs, 50),
                        "p95_ms": self._percentile(rs, 95),
                        "p99_ms": self._percentile(rs, 99),
                    }
                out["routes"] = routes
            return out

    def reset(self) -> None:
        with self._lock:
            self._all.clear()
            self._by_route.clear()
            self._total_requests = 0
            self._total_errors = 0
            self._route_counts.clear()
            self._route_errors.clear()


LATENCY_TRACKER = LatencyTracker(maxlen=500)
SESSION_COOKIE_NAME = "c7_session"


def _is_production() -> bool:
    return bool(os.environ.get("RENDER")) or os.environ.get("C7_ENV", "").strip().lower() == "production"


def _set_session_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=86400 * 30,
        httponly=True,
        secure=_is_production(),
        samesite="lax",
        path="/",
    )


def _clear_session_cookie(response: Response) -> None:
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        httponly=True,
        secure=_is_production(),
        samesite="lax",
        path="/",
    )


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    t0 = time.perf_counter()
    response = await call_next(request)
    duration_ms = (time.perf_counter() - t0) * 1000.0
    matched_route = request.scope.get("route")
    route_path = getattr(matched_route, "path", None) or request.url.path
    LATENCY_TRACKER.record(route_path, duration_ms, response.status_code)

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["X-Response-Time-Ms"] = f"{duration_ms:.2f}"
    if _is_production():
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

    state = getattr(request, "state", None)
    if state is not None:
        set_tok = getattr(state, "_c7_set_session_cookie", None)
        if set_tok:
            _set_session_cookie(response, set_tok)
        elif getattr(state, "_c7_clear_session_cookie", False):
            _clear_session_cookie(response)

    if route_path not in ("/favicon.ico",):
        log_event(
            "http_request",
            method=request.method,
            route=route_path,
            status=response.status_code,
            duration_ms=round(duration_ms, 2),
        )
    return response


# --- CRYPTOGRAPHY & FAIL-CLOSED SECRET HYGIENE ---
def _resolve_auth_secrets() -> Tuple[bytes, Optional[bytes], bytes, Optional[bytes]]:
    dedicated = os.environ.get("AUTH_SECRET", "").strip()
    previous = os.environ.get("AUTH_SECRET_PREVIOUS", "").strip()
    dek = (os.environ.get("DATA_ENCRYPTION_KEY") or "").encode("utf-8")
    in_prod = _is_production()

    if dedicated:
        if in_prod and len(dedicated) < 32:
            raise RuntimeError(
                "AUTH_SECRET must be at least 32 characters in production. "
                "Generate one with `openssl rand -hex 32` and update Render Environment "
                "(set AUTH_SECRET_PREVIOUS during rotation)."
            )
        primary_raw = dedicated
    elif in_prod:
        raise RuntimeError(
            "AUTH_SECRET is required in production (Render/C7_ENV=production). "
            "Set a random >=32 char AUTH_SECRET in Render Environment — do not rely on APP_PIN or NVIDIA_API_KEY fallbacks. "
            "If migrating existing user data, run scripts/migrate_auth_secret.py and set AUTH_SECRET_PREVIOUS temporarily."
        )
    else:
        primary_raw = secrets.token_hex(32)
        print("WARNING: AUTH_SECRET unset in non-production mode; using ephemeral per-boot signing key.")

    primary_secret = primary_raw.encode("utf-8")
    primary_master = hashlib.sha256(dek + primary_secret).digest()

    prev_secret: Optional[bytes] = None
    prev_master: Optional[bytes] = None
    if previous:
        if previous == primary_raw:
            print("WARNING: AUTH_SECRET_PREVIOUS matches AUTH_SECRET; dual-read rotation disabled.")
        else:
            prev_secret = previous.encode("utf-8")
            prev_master = hashlib.sha256(dek + prev_secret).digest()
            print("INFO: Dual-read key rotation active (AUTH_SECRET_PREVIOUS configured).")

    return primary_secret, prev_secret, primary_master, prev_master


AUTH_SECRET, PREV_AUTH_SECRET, ENC_MASTER_KEY, PREV_ENC_MASTER_KEY = _resolve_auth_secrets()

TURSO_URL = os.environ.get("TURSO_DATABASE_URL", "").strip().replace("libsql://", "https://").rstrip("/")
TURSO_TOKEN = os.environ.get("TURSO_AUTH_TOKEN", "").strip()
DB_PATH = os.environ.get("C7_DB_PATH", "c7_users.db")

CONNECTED_NODES: Dict[str, dict] = {}
RATE_BUCKET: Dict[str, List[float]] = {}
OTP_STORE: Dict[str, dict] = {}
PROVIDER_COOLDOWNS: Dict[str, float] = {}
PROVIDER_CIRCUIT_STATE: Dict[str, Dict[str, Any]] = {}
ASYNC_CLIENT_POOL: Dict[Tuple[str, str], Any] = {}
_SQLITE_WAL_READY_PATHS: set = set()
_AUTH_DB_READY_BACKENDS: set = set()
_THREADS_TABLE_READY_BACKENDS: set = set()
_AUTH_DB_INIT_RETRY_AT: Dict[Any, float] = {}
_AUTH_DB_LAST_ERR: Dict[Any, str] = {}
_DB_INIT_LOCK = threading.Lock()
_OTP_LOCK = threading.Lock()
_RATE_LOCK = threading.Lock()
_CIRCUIT_LOCK = threading.Lock()

PROVIDER_COOLDOWN_POLICY: Dict[str, Dict[str, int]] = {
    "nvidia": {"rate_limit": 60, "server_error": 45, "timeout": 45, "auth_error": 300, "default": 90, "max": 300},
    "groq": {"rate_limit": 60, "server_error": 45, "timeout": 40, "auth_error": 300, "default": 90, "max": 300},
    "perplexity": {"rate_limit": 60, "server_error": 45, "timeout": 40, "auth_error": 300, "default": 90, "max": 300},
    "default": {"rate_limit": 60, "server_error": 45, "timeout": 45, "auth_error": 300, "default": 120, "max": 300},
}

_ARGON2_HASHER = PasswordHasher(time_cost=2, memory_cost=65536, parallelism=2, type=Argon2Type.ID)


def make_provider_timeout(read_timeout: float, connect_timeout: float = 3.5):
    if httpx is None:
        return read_timeout
    return httpx.Timeout(
        connect=connect_timeout,
        read=read_timeout,
        write=8.0,
        pool=3.0,
    )


def get_async_pooled_client(base_url: str, api_key: str, timeout: float = 30.0, connect_timeout: float = 3.5):
    http_client = get_shared_http_client()
    key_hash = hashlib.sha256(api_key.encode("utf-8")).hexdigest()[:16]
    key = (base_url, key_hash)
    client = ASYNC_CLIENT_POOL.get(key)
    if client is None:
        kwargs: Dict[str, Any] = {
            "base_url": base_url,
            "api_key": api_key,
            "max_retries": 0,
        }
        if http_client is not None:
            kwargs["http_client"] = http_client
        client = AsyncOpenAI(**kwargs)
        ASYNC_CLIENT_POOL[key] = client
    return client.with_options(timeout=make_provider_timeout(timeout, connect_timeout=connect_timeout))


def blind_index(value: str, master_key: Optional[bytes] = None) -> str:
    clean = value.strip().lower().encode("utf-8")
    key = ENC_MASTER_KEY if master_key is None else master_key
    return hmac.new(key, b"idx:" + clean, hashlib.sha256).hexdigest()


def blind_index_candidates(value: str) -> List[str]:
    hashes = [blind_index(value, ENC_MASTER_KEY)]
    if PREV_ENC_MASTER_KEY is not None:
        legacy = blind_index(value, PREV_ENC_MASTER_KEY)
        if legacy not in hashes:
            hashes.append(legacy)
    return hashes


def _encrypt_with_key(plaintext: str, master_key: bytes) -> str:
    if plaintext is None:
        plaintext = ""
    raw = plaintext.encode("utf-8")
    iv = os.urandom(16)
    enc_key = hmac.new(master_key, b"enc:" + iv, hashlib.sha256).digest()
    mac_key = hmac.new(master_key, b"mac:" + iv, hashlib.sha256).digest()
    stream = bytearray()
    counter = 0
    while len(stream) < len(raw):
        stream.extend(hashlib.sha256(enc_key + counter.to_bytes(4, "big")).digest())
        counter += 1
    cipher = bytes(a ^ b for a, b in zip(raw, stream[: len(raw)]))
    tag = hmac.new(mac_key, iv + cipher, hashlib.sha256).digest()
    blob = base64.urlsafe_b64encode(iv + tag + cipher).decode("ascii")
    return "enc:v1:" + blob


def _decrypt_with_key(stored: str, master_key: bytes) -> Optional[str]:
    try:
        blob = base64.urlsafe_b64decode(stored[7:].encode("ascii"))
        if len(blob) < 48:
            return None
        iv, tag, cipher = blob[:16], blob[16:48], blob[48:]
        enc_key = hmac.new(master_key, b"enc:" + iv, hashlib.sha256).digest()
        mac_key = hmac.new(master_key, b"mac:" + iv, hashlib.sha256).digest()
        expected_tag = hmac.new(mac_key, iv + cipher, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected_tag):
            return None
        stream = bytearray()
        counter = 0
        while len(stream) < len(cipher):
            stream.extend(hashlib.sha256(enc_key + counter.to_bytes(4, "big")).digest())
            counter += 1
        plain = bytes(a ^ b for a, b in zip(cipher, stream[: len(cipher)]))
        return plain.decode("utf-8")
    except Exception:
        return None


def encrypt_field(plaintext: str) -> str:
    return _encrypt_with_key(plaintext, ENC_MASTER_KEY)


def _decrypt_field_opt(stored: str) -> Optional[str]:
    if not stored:
        return ""
    if not stored.startswith("enc:v1:"):
        return stored
    primary_plain = _decrypt_with_key(stored, ENC_MASTER_KEY)
    if primary_plain is not None:
        return primary_plain
    if PREV_ENC_MASTER_KEY is not None:
        legacy_plain = _decrypt_with_key(stored, PREV_ENC_MASTER_KEY)
        if legacy_plain is not None:
            return legacy_plain
    return None


def decrypt_field(stored: str) -> str:
    plain = _decrypt_field_opt(stored)
    return "" if plain is None else plain


# --- TURSO + LOCAL SQLITE LAYER ---
def _turso_val(v):
    if v is None:
        return {"type": "null"}
    if isinstance(v, bool):
        return {"type": "integer", "value": "1" if v else "0"}
    if isinstance(v, int):
        return {"type": "integer", "value": str(v)}
    if isinstance(v, float):
        return {"type": "float", "value": v}
    return {"type": "text", "value": str(v)}


def _build_turso_payload(sql: str, params: tuple = ()) -> dict:
    stmt: Dict[str, Any] = {"sql": sql}
    if params:
        stmt["args"] = [_turso_val(p) for p in params]
    return {"requests": [{"type": "execute", "stmt": stmt}, {"type": "close"}]}


def _parse_turso_result(res: dict, fetch: str = "none"):
    results = res.get("results") if isinstance(res, dict) else None
    if not results or not isinstance(results[0], dict):
        raise RuntimeError("Turso returned empty pipeline results")
    first = results[0]
    if first.get("type") == "error":
        err_obj = first.get("error") or {}
        raise RuntimeError(err_obj.get("message", "Turso SQL error"))
    resp_obj = first.get("response") or {}
    result = resp_obj.get("result") or {}
    rows = [[cell.get("value") for cell in row] for row in result.get("rows", [])]
    if fetch == "one":
        return rows[0] if rows else None
    if fetch == "all":
        return rows
    return result.get("last_insert_rowid")


def _turso_configured() -> bool:
    return bool(TURSO_URL and TURSO_TOKEN)


def _db_backend_key(sqlite_only: bool = False) -> Tuple[str, str]:
    if not sqlite_only and _turso_configured():
        return ("turso", TURSO_URL)
    return ("sqlite", os.path.abspath(DB_PATH))


def _is_idempotent_sql(sql: str) -> bool:
    head = (sql or "").lstrip().upper()
    return (
        head.startswith("SELECT")
        or head.startswith("CREATE TABLE IF NOT EXISTS")
        or head.startswith("CREATE UNIQUE INDEX IF NOT EXISTS")
        or head.startswith("INSERT OR REPLACE")
    )


class _TursoNoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise RuntimeError("Turso redirect blocked")


def _is_transient_turso_error(exc: Exception) -> bool:
    if isinstance(exc, urllib.error.HTTPError):
        return exc.code >= 500
    if _OpenAITimeoutError and isinstance(exc, _OpenAITimeoutError):
        return True
    if _OpenAIConnError and isinstance(exc, _OpenAIConnError):
        return True
    if httpx is not None:
        resp = getattr(exc, "response", None)
        if resp is not None:
            status = getattr(resp, "status_code", 0)
            if isinstance(status, int) and status > 0:
                return status >= 500
        if isinstance(exc, httpx.TimeoutException) or isinstance(exc, httpx.RequestError):
            return True
    code = getattr(exc, "code", None)
    if isinstance(code, int) and code > 0:
        return code >= 500
    if isinstance(exc, (TimeoutError, OSError)):
        return True
    return False


def _open_sqlite() -> sqlite3.Connection:
    abs_path = os.path.abspath(DB_PATH)
    parent = os.path.dirname(abs_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    existed = os.path.exists(abs_path)
    conn = sqlite3.connect(abs_path, timeout=10.0)
    if not existed:
        try:
            os.chmod(abs_path, 0o600)
        except OSError:
            pass
    if abs_path not in _SQLITE_WAL_READY_PATHS:
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            _SQLITE_WAL_READY_PATHS.add(abs_path)
        except Exception:
            pass
    return conn


def _sqlite_query(sql: str, params: tuple = (), fetch: str = "none"):
    conn = _open_sqlite()
    try:
        cur = conn.execute(sql, params)
        if fetch == "one":
            out = cur.fetchone()
        elif fetch == "all":
            out = cur.fetchall()
        else:
            out = cur.lastrowid
        conn.commit()
        return out
    finally:
        conn.close()


def _safe_json_loads(raw: Any, fallback: Any):
    if not raw:
        return fallback
    try:
        return json.loads(raw)
    except Exception:
        return fallback


def db_query(sql: str, params: tuple = (), fetch: str = "none", allow_sqlite_fallback: bool = False, retry: Optional[bool] = None):
    if _turso_configured():
        can_retry = _is_idempotent_sql(sql) if retry is None else bool(retry)
        body = json.dumps(_build_turso_payload(sql, params)).encode("utf-8")
        opener = urllib.request.build_opener(_TursoNoRedirectHandler())
        last_err: Optional[Exception] = None
        for attempt in range(2 if can_retry else 1):
            try:
                req = urllib.request.Request(
                    f"{TURSO_URL}/v2/pipeline",
                    data=body,
                    headers={"Authorization": f"Bearer {TURSO_TOKEN}", "Content-Type": "application/json"},
                    method="POST",
                )
                with opener.open(req, timeout=10) as resp:
                    res = json.loads(resp.read().decode("utf-8"))
                return _parse_turso_result(res, fetch=fetch)
            except Exception as exc:
                last_err = exc
                if can_retry and attempt == 0 and _is_transient_turso_error(exc):
                    time.sleep(0.25)
                    continue
                break
        if allow_sqlite_fallback and last_err is not None and _is_transient_turso_error(last_err):
            print(f"WARNING: Turso unavailable ({type(last_err).__name__}); falling back to local SQLite.")
            return _sqlite_query(sql, params, fetch=fetch)
        assert last_err is not None
        raise last_err

    return _sqlite_query(sql, params, fetch=fetch)


async def async_db_query(sql: str, params: tuple = (), fetch: str = "none", allow_sqlite_fallback: bool = False, retry: Optional[bool] = None):
    if _turso_configured():
        can_retry = _is_idempotent_sql(sql) if retry is None else bool(retry)
        last_err: Optional[Exception] = None
        for attempt in range(2 if can_retry else 1):
            try:
                client = get_shared_http_client()
                if client is None:
                    return await asyncio.to_thread(db_query, sql, params, fetch, allow_sqlite_fallback, can_retry)
                resp = await client.post(
                    f"{TURSO_URL}/v2/pipeline",
                    json=_build_turso_payload(sql, params),
                    headers={"Authorization": f"Bearer {TURSO_TOKEN}", "Content-Type": "application/json"},
                    timeout=make_provider_timeout(10.0, connect_timeout=3.5),
                    follow_redirects=False,
                )
                if 300 <= resp.status_code < 400:
                    raise RuntimeError("Turso redirect blocked")
                resp.raise_for_status()
                return _parse_turso_result(resp.json(), fetch=fetch)
            except Exception as exc:
                last_err = exc
                if can_retry and attempt == 0 and _is_transient_turso_error(exc):
                    await asyncio.sleep(0.25)
                    continue
                break
        if allow_sqlite_fallback and last_err is not None and _is_transient_turso_error(last_err):
            print(f"WARNING: Turso unavailable ({type(last_err).__name__}); falling back to local SQLite.")
            return await asyncio.to_thread(_sqlite_query, sql, params, fetch)
        assert last_err is not None
        raise last_err
    return await asyncio.to_thread(_sqlite_query, sql, params, fetch)


_USERS_SCHEMA_SQL = """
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


def init_auth_db():
    backend = _db_backend_key()
    db_query(_USERS_SCHEMA_SQL)
    try:
        db_query("ALTER TABLE users ADD COLUMN email_hash TEXT DEFAULT ''")
    except Exception:
        pass
    try:
        db_query("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_hash ON users(email_hash) WHERE email_hash != ''")
    except Exception:
        pass
    _AUTH_DB_READY_BACKENDS.add(backend)
    _AUTH_DB_INIT_RETRY_AT.pop(backend, None)
    _AUTH_DB_LAST_ERR.pop(backend, None)


def _ensure_auth_db_ready():
    backend = _db_backend_key()
    if backend in _AUTH_DB_READY_BACKENDS:
        return
    with _DB_INIT_LOCK:
        if backend in _AUTH_DB_READY_BACKENDS:
            return
        now = time.time()
        retry_at = _AUTH_DB_INIT_RETRY_AT.get(backend, 0.0)
        if now < retry_at:
            err_name = _AUTH_DB_LAST_ERR.get(backend, "DBUnavailable")
            raise RuntimeError(f"Auth DB initialization cooling down ({err_name})")
        try:
            init_auth_db()
        except Exception as exc:
            _AUTH_DB_INIT_RETRY_AT[backend] = now + 5.0
            _AUTH_DB_LAST_ERR[backend] = type(exc).__name__
            raise exc


try:
    init_auth_db()
except Exception as db_boot_err:
    print("DB init warning:", db_boot_err)


def _client_ip(request: Request) -> str:
    try:
        hops = max(0, int(os.environ.get("TRUSTED_PROXY_HOPS", "1").strip() or "1"))
    except ValueError:
        hops = 1
    xff = (request.headers.get("x-forwarded-for") or "").strip()
    if hops > 0 and xff:
        parts = [p.strip() for p in xff.split(",") if p.strip()]
        if parts:
            idx = max(0, len(parts) - hops)
            return parts[idx]
    if request.client and request.client.host:
        return str(request.client.host)
    return "unknown"


# --- SECURITY & TIER HELPERS ---
def enforce_rate_limit(key: str, max_calls: int, window_sec: int = 60, custom_msg: Optional[str] = None):
    now = time.time()
    with _RATE_LOCK:
        if len(RATE_BUCKET) > 500:
            stale = [k for k, ts in RATE_BUCKET.items() if not ts or now - ts[-1] > 600]
            for k in stale:
                RATE_BUCKET.pop(k, None)
        if len(RATE_BUCKET) > 5000:
            oldest = sorted(RATE_BUCKET.items(), key=lambda kv: kv[1][-1] if kv[1] else 0)[: len(RATE_BUCKET) - 4000]
            for k, _ in oldest:
                RATE_BUCKET.pop(k, None)
        calls = [t for t in RATE_BUCKET.get(key, []) if now - t < window_sec]
        if len(calls) >= max_calls:
            oldest_in_window = min(calls) if calls else now
            retry_after = max(1, int(math.ceil(window_sec - (now - oldest_in_window))))
            raise HTTPException(
                status_code=429,
                detail=custom_msg or "Too many requests. Please wait a minute and try again.",
                headers={"Retry-After": str(retry_after)},
            )
        calls.append(now)
        RATE_BUCKET[key] = calls


def enforce_dual_rate_limit(
    scope: str,
    client_ip: str,
    user_id: Optional[str],
    ip_max: int,
    user_max: int,
    window_sec: int = 60,
    custom_msg: Optional[str] = None,
):
    enforce_rate_limit(f"{scope}_ip:{client_ip}", ip_max, window_sec, custom_msg)
    if user_id:
        enforce_rate_limit(f"{scope}_user:{user_id}", user_max, window_sec, custom_msg)


def _evict_expired_otps():
    now = time.time()
    expired = [k for k, v in OTP_STORE.items() if now > v.get("expires", 0)]
    for k in expired:
        OTP_STORE.pop(k, None)


def _hash_password_legacy_pbkdf2(password: str, salt_hex: str) -> str:
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 120_000)
    return dk.hex()


def hash_password(password: str, salt_hex: Optional[str] = None) -> tuple:
    """Hashes a password/PIN using Argon2id (embedded salt). Explicit salt_hex keeps legacy PBKDF2 compat."""
    if salt_hex is not None:
        return _hash_password_legacy_pbkdf2(password, salt_hex), salt_hex
    return _ARGON2_HASHER.hash(password), "argon2id"


def verify_password(password: str, stored_hash: str, salt_hex: str = "") -> bool:
    """Verifies Argon2id hashes and backward-compatible legacy PBKDF2-SHA256 hashes."""
    if not isinstance(password, str) or not isinstance(stored_hash, str) or not stored_hash:
        return False
    if stored_hash.startswith("$argon2"):
        try:
            return bool(_ARGON2_HASHER.verify(stored_hash, password))
        except (argon2_exceptions.VerifyMismatchError, argon2_exceptions.InvalidHashError, argon2_exceptions.VerificationError):
            return False
    if not salt_hex:
        return False
    try:
        expected = _hash_password_legacy_pbkdf2(password, salt_hex)
        return hmac.compare_digest(expected.encode("utf-8"), stored_hash.strip().lower().encode("utf-8"))
    except (ValueError, TypeError):
        return False


def password_needs_rehash(stored_hash: str) -> bool:
    if not isinstance(stored_hash, str) or not stored_hash.startswith("$argon2id$"):
        return True
    try:
        return bool(_ARGON2_HASHER.check_needs_rehash(stored_hash))
    except Exception:
        return True


def verify_app_pin(pin_clean: str) -> bool:
    """Verifies APP_PIN_HASH (Argon2id preferred) or legacy APP_PIN."""
    if not pin_clean or pin_clean == "guest":
        return False
    pin_hash = os.environ.get("APP_PIN_HASH", "").strip()
    if pin_hash:
        return verify_password(pin_clean, pin_hash)
    app_pin = os.environ.get("APP_PIN", "").strip()
    if not app_pin:
        return False
    if app_pin.startswith("$argon2"):
        return verify_password(pin_clean, app_pin)
    return hmac.compare_digest(pin_clean.encode("utf-8"), app_pin.encode("utf-8"))


def make_token(user_id: int, e_hash: str, role: str) -> str:
    now = int(time.time())
    payload = json.dumps({"uid": user_id, "eh": e_hash, "role": role, "iat": now, "exp": now + 86400 * 30}).encode()
    b64 = base64.urlsafe_b64encode(payload).decode().rstrip("=")
    sig = hmac.new(AUTH_SECRET, b64.encode(), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


def _resolve_authorization(authorization: Optional[str], request: Optional[Request] = None) -> str:
    auth_raw = (authorization or "").strip()
    if auth_raw:
        return auth_raw
    if request is not None:
        cookies = getattr(request, "cookies", None) or {}
        cookie_tok = str(cookies.get(SESSION_COOKIE_NAME, "") or "").strip()
        if cookie_tok:
            return f"Bearer {cookie_tok}"
    return ""


def verify_token(auth_header: Optional[str]) -> Optional[dict]:
    if not auth_header or not auth_header.startswith("Bearer "):
        return None
    token = auth_header.split(" ", 1)[1].strip()
    if "." not in token:
        return None
    b64, sig = token.rsplit(".", 1)
    valid_sig = False
    for secret_key in (AUTH_SECRET, PREV_AUTH_SECRET):
        if secret_key is None:
            continue
        expected = hmac.new(secret_key, b64.encode(), hashlib.sha256).hexdigest()
        if hmac.compare_digest(sig, expected):
            valid_sig = True
            break
    if not valid_sig:
        return None
    try:
        padded = b64 + "=" * (-len(b64) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded).decode())
        now = time.time()
        if data.get("exp", 0) < now or data.get("iat", 0) > now + 60:
            return None
        return data
    except Exception:
        return None


def _is_owner_email(email: str) -> bool:
    owner_email = os.environ.get("OWNER_EMAIL", "").strip().lower()
    if not owner_email or not email:
        return False
    return hmac.compare_digest(email.strip().lower().encode("utf-8"), owner_email.encode("utf-8"))


def _claims_match_owner(claims: dict) -> bool:
    if claims.get("role") != "owner":
        return False
    owner_email = os.environ.get("OWNER_EMAIL", "").strip().lower()
    if not owner_email:
        return True
    claim_eh = str(claims.get("eh") or "")
    if not claim_eh:
        return False
    return any(hmac.compare_digest(claim_eh.encode("utf-8"), cand.encode("utf-8")) for cand in blind_index_candidates(owner_email))


def _caller_user_id(authorization: Optional[str]) -> Optional[str]:
    claims = verify_token(authorization)
    if not claims:
        return None
    uid = claims.get("uid") or claims.get("user_id") or claims.get("sub") or claims.get("eh")
    return str(uid) if uid is not None and str(uid) != "" else None


def get_caller_tier(x_app_pin: Optional[str], authorization: Optional[str], client_id: str = "global") -> str:
    claims = verify_token(authorization)
    if claims:
        if _claims_match_owner(claims):
            return "owner"
        return "member"
    has_pin_secret = bool(os.environ.get("APP_PIN_HASH", "").strip() or os.environ.get("APP_PIN", "").strip())
    pin_clean = (x_app_pin or "").strip()
    if has_pin_secret and pin_clean and pin_clean != "guest":
        enforce_rate_limit("pin_try:" + client_id, 12, 300, "Too many PIN attempts. Wait 5 minutes.")
        if verify_app_pin(pin_clean):
            return "owner"
    return "guest"


def require_owner(x_app_pin: Optional[str], authorization: Optional[str], client_id: str = "global"):
    if get_caller_tier(x_app_pin, authorization, client_id) != "owner":
        raise HTTPException(status_code=403, detail="Owner authentication required for this action.")


def require_signed_in(x_app_pin: Optional[str], authorization: Optional[str], client_id: str = "global"):
    if get_caller_tier(x_app_pin, authorization, client_id) == "guest":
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
    auto_heal: bool = False
    image_b64: Optional[str] = ""
    model_mode: str = "vibe"


class RunRequest(BaseModel):
    filename: str
    files: Dict[str, str]
    confirmed: bool = False
    timeout_sec: Optional[float] = None


class ExportZipRequest(BaseModel):
    files: Dict[str, str]
    report: Optional[Dict[str, Any]] = None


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


# --- SMART AI ROUTER & CIRCUIT BREAKER ---
def mark_provider_unhealthy(model_id: str, cooldown_sec: int = 120, reason: str = ""):
    if cooldown_sec <= 0:
        return
    now = time.time()
    provider = _infer_provider_name(model_id)
    policy = PROVIDER_COOLDOWN_POLICY.get(provider, PROVIDER_COOLDOWN_POLICY["default"])
    capped = max(1, min(int(cooldown_sec), policy["max"]))
    open_until = now + capped
    with _CIRCUIT_LOCK:
        PROVIDER_COOLDOWNS[model_id] = open_until
        state = PROVIDER_CIRCUIT_STATE.setdefault(
            model_id,
            {"provider": provider, "failures": 0, "last_error": "", "last_failure_at": 0.0, "open_until": 0.0},
        )
        state["provider"] = provider
        state["failures"] = int(state.get("failures", 0)) + 1
        state["last_error"] = (reason or state.get("last_error") or "provider_error")[:160]
        state["last_failure_at"] = now
        state["open_until"] = open_until
    log_event("provider_circuit_open", level="WARNING", provider=provider, model=model_id, cooldown_sec=capped)


def mark_provider_healthy(model_id: str):
    with _CIRCUIT_LOCK:
        PROVIDER_COOLDOWNS.pop(model_id, None)
        state = PROVIDER_CIRCUIT_STATE.get(model_id)
        if state is not None:
            state["failures"] = 0
            state["open_until"] = 0.0
            state["last_success_at"] = time.time()


def is_provider_healthy(model_id: str) -> bool:
    with _CIRCUIT_LOCK:
        until = PROVIDER_COOLDOWNS.get(model_id, 0)
        if until and time.time() < until:
            return False
        PROVIDER_COOLDOWNS.pop(model_id, None)
        state = PROVIDER_CIRCUIT_STATE.get(model_id)
        if state is not None:
            state["open_until"] = 0.0
        return True


def get_provider_circuit_status() -> Dict[str, Any]:
    now = time.time()
    out: Dict[str, Any] = {}
    with _CIRCUIT_LOCK:
        all_models = set(PROVIDER_COOLDOWNS.keys()) | set(PROVIDER_CIRCUIT_STATE.keys())
        for m in sorted(all_models):
            until = PROVIDER_COOLDOWNS.get(m, 0.0)
            st = PROVIDER_CIRCUIT_STATE.get(m) or {}
            remaining = max(0, int(math.ceil(until - now))) if until > now else 0
            out[m] = {
                "provider": st.get("provider") or _infer_provider_name(m),
                "state": "open" if remaining > 0 else "closed",
                "cooldown_remaining_sec": remaining,
                "failures": int(st.get("failures", 0)),
                "last_error": st.get("last_error", ""),
            }
    return out


def classify_and_route(
    requested_mode: str,
    messages: list,
    has_image: bool,
    is_guest: bool,
    workspace_files: Dict[str, str],
) -> Tuple[str, str]:
    """Determines optimal execution mode ('vibe', 'think', 'builder', 'lite') and routing reason."""
    if is_guest:
        return "lite", "Guest tier locked to C7 Lite"

    mode = (requested_mode or "vibe").lower().strip()
    if mode not in ("vibe", "think", "builder", "lite"):
        mode = "vibe"

    if has_image:
        return mode, "Multimodal vision pipeline"

    last_user_msg = ""
    for m in reversed(messages):
        if isinstance(m, dict) and m.get("role") == "user":
            last_user_msg = str(m.get("content", "")).strip()
            break
    low = last_user_msg.lower()

    if mode != "vibe":
        return mode, f"User-selected {mode} mode"

    build_re = re.compile(
        r"\b(create|build|make|generate|design|code|develop|implement|fix|debug|refactor|write)\b.*\b(ppt|pptx|powerpoint|presentation|slides?|pdf|3d|three\.js|stl|website|webpage|web\s*app|landing\s*page|app|game|simulator|calculator|dashboard|chart|script|bot|api|function|class|test|esp32|arduino)\b"
    )
    if build_re.search(low) or "<<<WRITE_FILE" in last_user_msg:
        return "builder", "Auto-routed to C7 Builder for code/artifact creation"

    think_re = re.compile(
        r"\b(derive|derivation|prove|proof|theorem|integral|differential|kinematics|thermodynamics|quantum|architecture|trade-?offs?|step[- ]by[- ]step|algorithm|time complexity)\b"
    )
    if think_re.search(low) or len(last_user_msg) > 450:
        return "think", "Auto-routed to C7 Think for deep analytical reasoning"

    if len(low) <= 24 and not workspace_files:
        return "vibe", "Fast conversational peer routing"

    return "vibe", "Balanced all-rounder routing"


# --- BASIC & HEALTH ROUTES ---
@app.api_route("/", methods=["GET", "HEAD"])
def serve_ui():
    return FileResponse("index.html")


@app.get("/favicon.ico")
def serve_favicon():
    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">'
        '<rect width="64" height="64" rx="14" fill="#141413"/>'
        '<text x="50%" y="54%" text-anchor="middle" dominant-baseline="middle" '
        'font-family="monospace" font-weight="700" font-size="28" fill="#ff5722">C7</text>'
        '</svg>'
    )
    return Response(content=svg, media_type="image/svg+xml", headers={"Cache-Control": "public, max-age=604800"})


@app.get("/manifest.json")
def serve_manifest():
    return FileResponse("manifest.json", media_type="application/manifest+json")


@app.get("/sw.js")
def serve_sw():
    return FileResponse(
        "sw.js",
        media_type="application/javascript",
        headers={"Cache-Control": "no-cache"},
    )


@app.get("/health")
def health():
    now = time.time()
    with _CIRCUIT_LOCK:
        unhealthy = [m for m, exp in PROVIDER_COOLDOWNS.items() if now < exp]
    return {
        "status": "ok",
        "service": "C7",
        "version": "2.1.0",
        "org": "Gousu-Lab",
        "cooling_down": unhealthy,
        "http_pool": httpx.__name__ if httpx is not None else "disabled",
        "http2": _http2_supported(),
        "latency": LATENCY_TRACKER.summary(include_routes=False),
    }


# --- GMAIL OTP AUTH ROUTES ---
def _send_gmail_otp_sync(webhook_url: str, payload_dict: dict):
    payload = json.dumps(payload_dict).encode("utf-8")
    req = urllib.request.Request(
        webhook_url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        if resp.status >= 400:
            raise RuntimeError(f"Gmail relay HTTP {resp.status}")


async def send_gmail_otp(to_email: str, otp_code: str):
    webhook_url = os.environ.get("GMAIL_WEBHOOK_URL", "").strip()
    if not webhook_url:
        raise HTTPException(status_code=500, detail="GMAIL_WEBHOOK_URL is not set in Render Environment.")

    payload_dict = {
        "to": to_email,
        "subject": f"{otp_code} is your C7 verification code",
        "body": (
            f"Your C7 sign-in verification code is: {otp_code}\n\n"
            f"This code expires in 5 minutes. Never share it with anyone.\n"
            f"— Built by Gousu-Lab"
        ),
    }

    client = get_shared_http_client()
    if client is not None:
        resp = await client.post(
            webhook_url,
            json=payload_dict,
            headers={"Content-Type": "application/json"},
            timeout=make_provider_timeout(15.0, connect_timeout=4.0),
        )
        if resp.status_code >= 400:
            raise RuntimeError(f"Gmail relay HTTP {resp.status_code}")
        return
    await asyncio.to_thread(_send_gmail_otp_sync, webhook_url, payload_dict)


@app.post("/auth/send-otp")
async def auth_send_otp(req: SendOtpRequest, request: Request):
    with _OTP_LOCK:
        _evict_expired_otps()
    client_ip = _client_ip(request)
    enforce_rate_limit("otp_ip:" + client_ip, 8, 300)

    email = req.email.strip().lower()
    if "@" not in email or "." not in email or len(email) > 120:
        raise HTTPException(status_code=400, detail="Enter a valid Gmail address.")

    e_hash = blind_index(email)
    enforce_rate_limit("otp_mail:" + e_hash, 3, 180)

    otp_code = f"{secrets.randbelow(1000000):06d}"
    otp_digest = hmac.new(ENC_MASTER_KEY, f"{e_hash}:{otp_code}".encode(), hashlib.sha256).hexdigest()
    with _OTP_LOCK:
        OTP_STORE[e_hash] = {"digest": otp_digest, "expires": time.time() + 300, "attempts": 0}

    try:
        await send_gmail_otp(email, otp_code)
    except HTTPException:
        with _OTP_LOCK:
            OTP_STORE.pop(e_hash, None)
        raise
    except Exception as e:
        with _OTP_LOCK:
            OTP_STORE.pop(e_hash, None)
        print("auth_send_otp relay error:", type(e).__name__)
        raise HTTPException(status_code=502, detail="Failed to send OTP email. Please try again later.")

    return {"ok": True, "message": "6-digit OTP sent to your Gmail."}


@app.post("/auth/verify-otp")
def auth_verify_otp(req: VerifyOtpRequest, request: Request):
    client_ip = _client_ip(request)
    enforce_rate_limit("verify_ip:" + client_ip, 15, 300)

    email = req.email.strip().lower()
    otp_clean = re.sub(r"\D", "", req.otp)
    if len(otp_clean) != 6:
        raise HTTPException(status_code=400, detail="Enter the 6-digit code sent to your Gmail.")

    e_hash = blind_index(email)
    enforce_rate_limit("verify_mail:" + e_hash, 10, 300)
    expected_digest = hmac.new(ENC_MASTER_KEY, f"{e_hash}:{otp_clean}".encode(), hashlib.sha256).hexdigest()
    with _OTP_LOCK:
        _evict_expired_otps()
        record = OTP_STORE.get(e_hash)
        if not record or time.time() > record["expires"]:
            OTP_STORE.pop(e_hash, None)
            raise HTTPException(status_code=401, detail="OTP expired. Request a new code.")

        record["attempts"] += 1
        if record["attempts"] > 3:
            OTP_STORE.pop(e_hash, None)
            raise HTTPException(status_code=429, detail="Too many wrong attempts. Request a new OTP.")

        if not hmac.compare_digest(record["digest"], expected_digest):
            raise HTTPException(status_code=401, detail="Incorrect OTP code.")

        consumed_record = OTP_STORE.pop(e_hash, None)

    try:
        _ensure_auth_db_ready()
        row = None
        matched_legacy_hash = False
        for idx_pos, cand_hash in enumerate(blind_index_candidates(email)):
            row = db_query(
                "SELECT id, name, email, role, history_json, files_json, memory_text FROM users WHERE email_hash = ?",
                (cand_hash,),
                fetch="one",
            )
            if row:
                matched_legacy_hash = idx_pos > 0
                break

        owner_email = os.environ.get("OWNER_EMAIL", "").strip().lower()
        existing_owner = db_query("SELECT id FROM users WHERE role = 'owner' LIMIT 1", fetch="one")
        is_owner = _is_owner_email(email) or (not owner_email and not existing_owner)

        if row:
            uid = int(row[0])
            dec_fields = [
                _decrypt_field_opt(row[1]),
                _decrypt_field_opt(row[2]),
                _decrypt_field_opt(row[4]),
                _decrypt_field_opt(row[5]),
                _decrypt_field_opt(row[6]),
            ]
            can_rekey = all(val is not None for val in dec_fields)
            name = (dec_fields[0] or "") or email.split("@")[0]
            db_email = (dec_fields[1] or "") or email
            role = ("owner" if is_owner else "member") if owner_email else ("owner" if is_owner else row[3])
            hist_j = (dec_fields[2] or "") or "[]"
            files_j = (dec_fields[3] or "") or "{}"
            mem_t = dec_fields[4] or ""
            if matched_legacy_hash and can_rekey:
                # Conditional re-key so a concurrent /auth/sync write is never overwritten with a stale snapshot
                db_query(
                    "UPDATE users SET name = ?, email = ?, email_hash = ?, history_json = ?, files_json = ?, memory_text = ? "
                    "WHERE id = ? AND COALESCE(email_hash, '') = ? AND COALESCE(name, '') = ? AND COALESCE(email, '') = ? "
                    "AND COALESCE(history_json, '') = ? AND COALESCE(files_json, '') = ? AND COALESCE(memory_text, '') = ?",
                    (
                        encrypt_field(name),
                        encrypt_field(db_email),
                        e_hash,
                        encrypt_field(hist_j),
                        encrypt_field(files_j),
                        encrypt_field(mem_t),
                        uid,
                        cand_hash or "",
                        row[1] or "",
                        row[2] or "",
                        row[4] or "",
                        row[5] or "",
                        row[6] or "",
                    ),
                    retry=False,
                )
                fresh_row = db_query(
                    "SELECT id, name, email, role, history_json, files_json, memory_text FROM users WHERE id = ?",
                    (uid,),
                    fetch="one",
                )
                if fresh_row:
                    name = (_decrypt_field_opt(fresh_row[1]) or "") or name
                    db_email = (_decrypt_field_opt(fresh_row[2]) or "") or db_email
                    role = ("owner" if is_owner else "member") if owner_email else ("owner" if is_owner else fresh_row[3])
                    hist_j = (_decrypt_field_opt(fresh_row[4]) or "") or hist_j
                    files_j = (_decrypt_field_opt(fresh_row[5]) or "") or files_j
                    fresh_mem = _decrypt_field_opt(fresh_row[6])
                    mem_t = mem_t if fresh_mem is None else fresh_mem
        else:
            name = (req.name or "").strip() or email.split("@")[0].capitalize()
            db_email = email
            role = "owner" if is_owner else "member"
            rand_pw, salt = hash_password(os.urandom(24).hex())
            inserted_id = db_query(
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
                retry=False,
            )
            if inserted_id is None:
                raise RuntimeError("Database did not return a user ID.")
            uid = int(inserted_id)
            hist_j, files_j, mem_t = "[]", "{}", ""
    except HTTPException:
        raise
    except Exception as db_err:
        if consumed_record is not None and time.time() <= consumed_record.get("expires", 0):
            with _OTP_LOCK:
                OTP_STORE.setdefault(e_hash, consumed_record)
        print("auth_verify_otp DB error:", type(db_err).__name__)
        raise HTTPException(status_code=503, detail="Account database temporarily unavailable. Please retry in a moment.")

    token = make_token(uid, e_hash, role)
    req_state = getattr(request, "state", None)
    if req_state is not None:
        req_state._c7_set_session_cookie = token
    return {
        "token": token,
        "user": {"id": uid, "name": name, "email": db_email, "role": role},
        "sync": {
            "history": _safe_json_loads(hist_j, []),
            "files": _safe_json_loads(files_j, {}),
            "memory": mem_t,
        },
    }


@app.post("/auth/logout")
def auth_logout(request: Request):
    req_state = getattr(request, "state", None)
    if req_state is not None:
        req_state._c7_clear_session_cookie = True
    return {"ok": True}


@app.get("/auth/me")
def auth_me(request: Request, authorization: Optional[str] = Header(default="")):
    client_ip = _client_ip(request)
    eff_auth = _resolve_authorization(authorization, request)
    claims = verify_token(eff_auth)
    enforce_dual_rate_limit("auth_me", client_ip, str(claims["uid"]) if claims and "uid" in claims else None, 60, 60, 60)
    if not claims:
        raise HTTPException(status_code=401, detail="Session expired or invalid.")
    try:
        uid = int(claims["uid"])
    except (KeyError, TypeError, ValueError):
        raise HTTPException(status_code=401, detail="Session expired or invalid.")
    try:
        _ensure_auth_db_ready()
        row = db_query(
            "SELECT id, name, email, role, history_json, files_json, memory_text FROM users WHERE id = ?",
            (uid,),
            fetch="one",
        )
    except Exception as db_err:
        print("auth_me DB error:", type(db_err).__name__)
        raise HTTPException(status_code=503, detail="Account database temporarily unavailable.")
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
            "history": _safe_json_loads(decrypt_field(row[4]) or "[]", []),
            "files": _safe_json_loads(decrypt_field(row[5]) or "{}", {}),
            "memory": decrypt_field(row[6]) or "",
        },
    }


async def _persist_auth_sync(uid: int, hist_payload: Any, files_payload: Dict[str, str], memory_payload: str):
    try:
        enc_hist, enc_files, enc_mem = await asyncio.to_thread(
            lambda: (
                encrypt_field(json.dumps(hist_payload)),
                encrypt_field(json.dumps(files_payload)),
                encrypt_field(memory_payload),
            )
        )
        await async_db_query(
            "UPDATE users SET history_json = ?, files_json = ?, memory_text = ? WHERE id = ?",
            (enc_hist, enc_files, enc_mem, uid),
        )
    except Exception as sync_err:
        print("Background auth sync warning:", type(sync_err).__name__)


@app.post("/auth/sync")
async def auth_sync(
    req: SyncRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    authorization: Optional[str] = Header(default=""),
):
    eff_auth = _resolve_authorization(authorization, request)
    claims = verify_token(eff_auth)
    if not claims:
        raise HTTPException(status_code=401, detail="Not logged in.")
    enforce_dual_rate_limit("auth_sync", _client_ip(request), str(claims.get("uid") or ""), 30, 30, 60)
    try:
        uid = int(claims["uid"])
    except (KeyError, TypeError, ValueError):
        raise HTTPException(status_code=401, detail="Invalid session token.")
    hist_payload = req.history[-40:] if isinstance(req.history, list) else req.history
    background_tasks.add_task(
        _persist_auth_sync,
        uid,
        hist_payload,
        dict(req.files),
        req.memory,
    )
    return {"ok": True}


# --- WORKSPACE, SANDBOX, GIT & DEVICES ---
def run_python_sandbox(
    filename: str,
    files: Dict[str, str],
    confirmed: bool = False,
    timeout_sec: Optional[float] = None,
) -> Tuple[bool, Dict[str, Any]]:
    res = sandbox_service.execute_build_and_test(
        filename,
        files,
        run_tests=True,
        confirmed=confirmed,
        timeout_sec=timeout_sec,
    )
    return bool(res.get("ok")), res



class VerifyRequest(BaseModel):
    files: Dict[str, str]
    original_files: Optional[Dict[str, str]] = None
    baseline_test_hash: Optional[str] = None


_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_MAX_REVERSE_INSPECT_BYTES = 5 * 1024 * 1024


def _is_forbidden_ip(ip_obj: Any) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    return (
        ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
        or ip_obj.is_reserved
        or (isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NET)
    )


def _validate_node_url(raw_url: str, resolve_dns: bool = True) -> str:
    candidate = (raw_url or "").strip().rstrip("/")
    parsed = urllib.parse.urlparse(candidate)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise HTTPException(status_code=400, detail="Node URL must use http:// or https:// with a valid host.")
    if parsed.username or parsed.password:
        raise HTTPException(status_code=400, detail="Embedded credentials in node URL are not allowed.")
    host = parsed.hostname.strip().lower()
    if host == "localhost" or host.endswith((".localhost", ".local", ".internal")):
        raise HTTPException(status_code=403, detail="Blocked by SSRF guard: local/internal hostnames are not allowed.")
    try:
        ip_obj = ipaddress.ip_address(host)
        if _is_forbidden_ip(ip_obj):
            raise HTTPException(status_code=403, detail="Blocked by SSRF guard: forbidden IP address.")
    except ValueError:
        if resolve_dns:
            try:
                infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), proto=socket.IPPROTO_TCP)
            except OSError as exc:
                raise HTTPException(status_code=400, detail=f"Could not resolve node host: {exc}") from exc
            for info in infos:
                try:
                    resolved_ip = ipaddress.ip_address(info[4][0])
                except ValueError:
                    continue
                if _is_forbidden_ip(resolved_ip):
                    raise HTTPException(status_code=403, detail="Blocked by SSRF guard: host resolves to a forbidden IP.")
    return candidate


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise HTTPException(status_code=403, detail="Blocked by SSRF guard: redirects are disabled for node relay.")


@app.post("/verify")
async def verify_workspace(
    req: VerifyRequest,
    request: Request,
    x_app_pin: Optional[str] = Header(default=""),
    authorization: Optional[str] = Header(default=""),
):
    client_ip = _client_ip(request)
    eff_auth = _resolve_authorization(authorization, request)
    require_signed_in(x_app_pin, eff_auth, client_ip)
    enforce_dual_rate_limit("verify_ws", client_ip, _caller_user_id(eff_auth), 20, 20, 60)
    engine = verification_engine.IndependentVerificationEngine()
    report = await asyncio.to_thread(
        engine.verify,
        req.files,
        req.original_files,
        req.baseline_test_hash,
    )
    payload = json.loads(report.to_json())
    payload["verification"] = report.to_metadata()
    return payload


@app.post("/run")
async def run_code(
    req: RunRequest,
    request: Request,
    x_app_pin: Optional[str] = Header(default=""),
    authorization: Optional[str] = Header(default=""),
):
    client_ip = _client_ip(request)
    eff_auth = _resolve_authorization(authorization, request)
    require_signed_in(x_app_pin, eff_auth, client_ip)
    enforce_dual_rate_limit("sandbox_run", client_ip, _caller_user_id(eff_auth), 20, 20, 60)
    return await asyncio.to_thread(
        sandbox_service.execute_build_and_test,
        req.filename,
        req.files,
        True,
        req.confirmed,
        req.timeout_sec,
    )


@app.post("/export-zip")
async def export_zip(req: ExportZipRequest, request: Request):
    client_ip = _client_ip(request)
    enforce_rate_limit("export_zip:" + client_ip, 20, 60)
    buf = sandbox_service.build_export_archive(req.files, req.report)
    return StreamingResponse(
        buf,
        media_type="application/zip",
        headers={"Content-Disposition": "attachment; filename=C7-GousuLab-Export.zip"},
    )


@app.post("/workspace/diff")
async def workspace_diff(req: DiffRequest):
    return sandbox_service.compute_workspace_diff(req.base_files, req.current_files)


@app.post("/github/pull")
async def github_pull(
    req: GitHubPullRequest,
    request: Request,
    x_app_pin: Optional[str] = Header(default=""),
    authorization: Optional[str] = Header(default=""),
):
    client_ip = _client_ip(request)
    eff_auth = _resolve_authorization(authorization, request)
    require_signed_in(x_app_pin, eff_auth, client_ip)
    enforce_dual_rate_limit("gh_pull", client_ip, _caller_user_id(eff_auth), 15, 15, 60)
    try:
        return await asyncio.to_thread(sandbox_service.github_pull_repo, req.repo, req.branch, req.token)
    except Exception as e:
        raise HTTPException(status_code=400, detail=_sanitize_provider_error(e))


@app.post("/github/push")
async def github_push(
    req: GitHubPushRequest,
    request: Request,
    x_app_pin: Optional[str] = Header(default=""),
    authorization: Optional[str] = Header(default=""),
):
    client_ip = _client_ip(request)
    eff_auth = _resolve_authorization(authorization, request)
    require_owner(x_app_pin, eff_auth, client_ip)
    enforce_dual_rate_limit("gh_push", client_ip, _caller_user_id(eff_auth), 15, 15, 60)
    try:
        return await asyncio.to_thread(sandbox_service.github_push_repo, req.repo, req.branch, req.token, req.commit_message, req.files)
    except Exception as e:
        raise HTTPException(status_code=400, detail=_sanitize_provider_error(e))


@app.get("/nodes")
def list_nodes(
    request: Request,
    x_app_pin: Optional[str] = Header(default=""),
    authorization: Optional[str] = Header(default=""),
):
    client_ip = _client_ip(request)
    require_owner(x_app_pin, _resolve_authorization(authorization, request), client_ip)
    return {"nodes": CONNECTED_NODES}


@app.post("/nodes/register")
def register_node(
    req: NodeRegisterRequest,
    request: Request,
    x_app_pin: Optional[str] = Header(default=""),
    authorization: Optional[str] = Header(default=""),
):
    client_ip = _client_ip(request)
    require_owner(x_app_pin, _resolve_authorization(authorization, request), client_ip)
    safe_url = _validate_node_url(req.ip_url)
    CONNECTED_NODES[req.name.strip()] = {
        "ip_url": safe_url,
        "device_type": req.device_type,
        "status": "registered",
    }
    return {"ok": True, "nodes": CONNECTED_NODES}


@app.delete("/nodes/{name}")
def delete_node(
    name: str,
    request: Request,
    x_app_pin: Optional[str] = Header(default=""),
    authorization: Optional[str] = Header(default=""),
):
    client_ip = _client_ip(request)
    require_owner(x_app_pin, _resolve_authorization(authorization, request), client_ip)
    CONNECTED_NODES.pop(name, None)
    return {"ok": True}


@app.post("/nodes/send")
async def send_node_cmd(
    req: NodeCmdRequest,
    request: Request,
    x_app_pin: Optional[str] = Header(default=""),
    authorization: Optional[str] = Header(default=""),
):
    client_ip = _client_ip(request)
    require_owner(x_app_pin, _resolve_authorization(authorization, request), client_ip)
    base_url = _validate_node_url(req.target_url)
    ep = (req.endpoint or "/cmd").strip()
    if not ep.startswith("/") or ep.startswith("//") or "@" in ep:
        raise HTTPException(status_code=400, detail="Endpoint must be a relative path starting with '/'.")
    url = base_url + ep
    try:
        client = get_shared_http_client()
        if client is not None:
            resp = await client.post(
                url,
                json=req.payload,
                headers={"Content-Type": "application/json"},
                timeout=make_provider_timeout(6.0, connect_timeout=3.0),
                follow_redirects=False,
            )
            if 300 <= resp.status_code < 400:
                return {"ok": False, "response": "Blocked redirect from node relay."}
            return {"ok": resp.status_code < 400, "response": resp.text[:500]}

        def _sync_send():
            opener = urllib.request.build_opener(_NoRedirectHandler())
            body = json.dumps(req.payload).encode("utf-8")
            r = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"}, method="POST")
            with opener.open(r, timeout=6) as resp:
                return resp.read().decode("utf-8", errors="ignore")[:500]

        out = await asyncio.to_thread(_sync_send)
        return {"ok": True, "response": out}
    except HTTPException:
        raise
    except Exception as e:
        return {"ok": False, "response": f"Relay error: {_sanitize_provider_error(e)}"}


def _clone_repo_sync(url: str) -> Dict[str, str]:
    with tempfile.TemporaryDirectory() as tmpdir:
        proc = subprocess.run(["git", "clone", "--depth", "1", "--", url, tmpdir], capture_output=True, text=True, timeout=20)
        if proc.returncode != 0:
            raise HTTPException(status_code=400, detail="Clone failed. Check that the repository exists and is public.")
        imported: Dict[str, str] = {}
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
        return imported


@app.post("/clone-repo")
async def clone_repo(
    req: CloneRequest,
    request: Request,
    x_app_pin: Optional[str] = Header(default=""),
    authorization: Optional[str] = Header(default=""),
):
    client_ip = _client_ip(request)
    eff_auth = _resolve_authorization(authorization, request)
    require_signed_in(x_app_pin, eff_auth, client_ip)
    enforce_dual_rate_limit("clone_repo", client_ip, _caller_user_id(eff_auth), 10, 10, 60)
    url = req.repo_url.strip()
    if not re.match(r"^https://github\.com/[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+(\.git)?/?$", url):
        raise HTTPException(status_code=400, detail="Only valid public https://github.com/owner/repo URLs are supported.")
    return {"files": await asyncio.to_thread(_clone_repo_sync, url)}


@app.post("/reverse-inspect")
async def reverse_inspect(
    request: Request,
    file: UploadFile = File(...),
    x_app_pin: Optional[str] = Header(default=""),
    authorization: Optional[str] = Header(default=""),
):
    client_ip = _client_ip(request)
    eff_auth = _resolve_authorization(authorization, request)
    require_signed_in(x_app_pin, eff_auth, client_ip)
    enforce_dual_rate_limit("rev_inspect", client_ip, _caller_user_id(eff_auth), 15, 15, 60)
    chunks: List[bytes] = []
    total = 0
    while True:
        chunk = await file.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > _MAX_REVERSE_INSPECT_BYTES:
            raise HTTPException(status_code=413, detail="File exceeds maximum 5 MB inspection limit.")
        chunks.append(chunk)
    raw = b"".join(chunks)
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


# --- AI STREAMING CHAT (V2.1 SMART ROUTER + RESILIENT AUTO-HEAL) ---
_SECRET_REDACT_RE = re.compile(
    r"(?:Bearer\s+\S+"
    r"|eyJ[A-Za-z0-9_\-.]{10,}"
    r"|github_pat_[A-Za-z0-9_]+"
    r"|gh[pousr]_[A-Za-z0-9_]{12,}"
    r"|(?:^|(?<=[^A-Za-z0-9]))(?:nvapi|gsk|pplx|sk)[A-Za-z0-9_\-]{12,})"
)
_URL_SECRET_PARAM_RE = re.compile(r"(?i)([?&](?:key|api_key|token|auth|secret)=)[^&\s]+")


def _sanitize_provider_error(exc: Exception, max_len: int = 180) -> str:
    msg = f"{type(exc).__name__}: {exc}"
    for env_key in (
        "NVIDIA_API_KEY",
        "GROQ_API_KEY",
        "PERPLEXITY_API_KEY",
        "TURSO_AUTH_TOKEN",
        "GMAIL_WEBHOOK_URL",
        "AUTH_SECRET",
        "AUTH_SECRET_PREVIOUS",
        "DATA_ENCRYPTION_KEY",
        "APP_PIN",
    ):
        val = os.environ.get(env_key, "").strip()
        if val and len(val) >= 6:
            msg = msg.replace(val, "[REDACTED]")
    msg = _URL_SECRET_PARAM_RE.sub(r"\1[REDACTED]", msg)
    msg = _SECRET_REDACT_RE.sub("[REDACTED]", msg)
    msg = re.sub(r"\s+", " ", msg).strip()
    if len(msg) > max_len:
        return msg[: max_len - 3] + "..."
    return msg


def _provider_cooldown_for_error(exc: Exception, model_id: str = "") -> int:
    provider = _infer_provider_name(model_id) if model_id else "default"
    policy = PROVIDER_COOLDOWN_POLICY.get(provider, PROVIDER_COOLDOWN_POLICY["default"])
    status_code = getattr(exc, "status_code", None)
    resp = getattr(exc, "response", None)
    if status_code is None and resp is not None:
        status_code = getattr(resp, "status_code", None)

    if status_code in (400, 413, 422):
        return 0
    if status_code == 429:
        retry_after = None
        if resp is not None and getattr(resp, "headers", None):
            retry_after = resp.headers.get("retry-after") or resp.headers.get("Retry-After")
        if retry_after:
            try:
                parsed = float(retry_after)
                if math.isfinite(parsed):
                    return max(15, min(180, int(parsed)))
            except (ValueError, OverflowError):
                pass
        return policy["rate_limit"]
    if status_code in (401, 403):
        return policy["auth_error"]
    if isinstance(status_code, int) and status_code >= 500:
        return policy["server_error"]
    if isinstance(exc, asyncio.TimeoutError):
        return policy["timeout"]
    if _OpenAITimeoutError and isinstance(exc, _OpenAITimeoutError):
        return policy["timeout"]
    if _OpenAIConnError and isinstance(exc, _OpenAIConnError):
        return policy["timeout"]
    if httpx is not None and isinstance(exc, (httpx.TimeoutException, httpx.TransportError)):
        return policy["timeout"]
    return policy["default"]


def _infer_provider_name(model_id: str) -> str:
    low = (model_id or "").strip().lower()
    pplx_env_model = os.environ.get("PERPLEXITY_MODEL", "").strip().lower()
    if low.startswith("nvidia/") or "nemotron" in low:
        return "nvidia"
    if low.startswith(("sonar", "perplexity/", "r1-1776")) or (pplx_env_model and low == pplx_env_model):
        return "perplexity"
    if low.startswith(("openai/", "groq/", "qwen/")) or "gpt-oss" in low:
        return "groq"
    return "unknown"


async def _close_stream_safely(completion: Any, timeout: float = 2.0) -> None:
    if completion is None or not hasattr(completion, "close"):
        return
    try:
        maybe_coro = completion.close()
        if asyncio.iscoroutine(maybe_coro):
            await asyncio.wait_for(maybe_coro, timeout=timeout)
    except Exception:
        pass


def _format_verification_event(
    v_report: Any,
    tampered_flag: bool,
    blocked_v_edits: List[str],
    active_provider: str = "",
    active_model: str = "",
) -> Dict[str, Any]:
    extra_notes: List[str] = []
    if blocked_v_edits and not v_report.tests_tampered:
        extra_notes.append(f"Blocked verification test edit(s): {', '.join(blocked_v_edits)}")
    meta = v_report.to_metadata(tampered_override=tampered_flag, extra_notes=extra_notes or None)
    if blocked_v_edits and not v_report.tests_tampered:
        base_reason = str(meta.get("reason") or "")
        meta["reason"] = (base_reason + f" | Blocked verification test edit(s): {', '.join(blocked_v_edits)}").strip(" |")
    event: Dict[str, Any] = {
        "type": "verification",
        **meta,
        "report_json": v_report.to_json(),
    }
    if active_provider:
        event["provider"] = active_provider
    if active_model:
        event["model"] = active_model
    return event


@app.get("/debug/providers")
def debug_providers(
    request: Request,
    x_app_pin: Optional[str] = Header(default=""),
    authorization: Optional[str] = Header(default=""),
):
    client_ip = _client_ip(request)
    require_owner(x_app_pin, _resolve_authorization(authorization, request), client_ip)
    now = time.time()
    with _CIRCUIT_LOCK:
        cooling = [m for m, exp in PROVIDER_COOLDOWNS.items() if now < exp]
    return {
        "nvidia": bool(os.environ.get("NVIDIA_API_KEY", "").strip()),
        "groq": bool(os.environ.get("GROQ_API_KEY", "").strip()),
        "perplexity": bool(os.environ.get("PERPLEXITY_API_KEY", "").strip()),
        "perplexity_model": os.environ.get("PERPLEXITY_MODEL", "").strip() or "sonar",
        "cooling_down": cooling,
        "circuit_breakers": get_provider_circuit_status(),
    }


@app.get("/metrics")
def owner_metrics(
    request: Request,
    x_app_pin: Optional[str] = Header(default=""),
    authorization: Optional[str] = Header(default=""),
):
    client_ip = _client_ip(request)
    require_owner(x_app_pin, _resolve_authorization(authorization, request), client_ip)
    return {
        "service": "C7",
        "version": "2.1.0",
        "latency": LATENCY_TRACKER.summary(include_routes=True),
        "circuit_breakers": get_provider_circuit_status(),
    }


@app.post("/chat")
async def chat(
    req: ChatRequest,
    request: Request,
    x_app_pin: Optional[str] = Header(default=""),
    authorization: Optional[str] = Header(default=""),
):
    client_ip = _client_ip(request)
    eff_auth = _resolve_authorization(authorization, request)
    tier = get_caller_tier(x_app_pin, eff_auth, client_ip)
    if eff_auth and tier == "guest":
        raise HTTPException(status_code=401, detail="Session expired or invalid.")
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
        enforce_dual_rate_limit("member_chat", client_ip, _caller_user_id(eff_auth), 30, 30, 60)

    api_key = os.environ.get("NVIDIA_API_KEY", "").strip()
    groq_key = os.environ.get("GROQ_API_KEY", "").strip()
    perplexity_key = os.environ.get("PERPLEXITY_API_KEY", "").strip()
    if not (api_key or groq_key or perplexity_key):
        raise HTTPException(status_code=500, detail="No AI API key configured in Render Environment.")
    if not req.messages and not has_image:
        raise HTTPException(status_code=400, detail="Message list cannot be empty.")

    mode, route_reason = classify_and_route(req.model_mode, req.messages, has_image, is_guest, req.files)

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
                "- Mirror the user's language and energy naturally (if they use Hinglish or casual English, match it smoothly).\n"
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
                "- Include a companion unit test file (test_<module>.py) for non-trivial Python modules so automated tests verify behavior.\n"
                "- Formats:\n"
                "  * Website / Web App: self-contained index.html (inline CSS & JS) for instant live preview.\n"
                "  * 3D Structure / Model: self-contained index.html using <script type=\"importmap\"> mapping \"three\" to \"https://unpkg.com/three@0.160.0/build/three.module.js\" and \"three/addons/\" to \"https://unpkg.com/three@0.160.0/examples/jsm/\". Always include AmbientLight(0xffffff, 1.2), DirectionalLight(0xffffff, 2.0), GridHelper, OrbitControls with damping, full-viewport html,body{margin:0;width:100%;height:100%;overflow:hidden;background:#0b0c0e}, and dark-themed HUD sliders.\n"
                "  * PPT Presentation: build_deck.py using python-pptx (16:9 widescreen) saving presentation.pptx.\n"
                "  * PDF Document: build_pdf.py using fpdf2 saving document.pdf.\n"
                "  * Python / ESP32: clean code (solder-free wiring for ESP32) plus requirements.txt if external libraries are used.\n"
                "- Never claim unit tests succeeded before sandbox execution runs; briefly list 2 or 3 optional improvements at the end.\n"
                "- Whenever generating Python modules, always emit two separate test suites alongside the source file: `generated_tests/test_app.py` (basic usage checks) and `verification_tests/test_verify.py` (strict independent edge-case and boundary tests using `unittest`, without importing `os.environ` or `subprocess`).\n"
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
            "You are C7 V2.1, an all-rounder AI and engineering companion built by Gousu-Lab.\n"
            "You help naturally with everyday life, studies, creative writing, ideas, coding, and electronics.\n"
            "Do NOT force engineering jargon unless the user actually asks a tech/code question.\n\n"
            "=== IDENTITY (MANDATORY) ===\n"
            "If asked who built or created you, say only: Built by Gousu-Lab.\nIf asked which AI model or architecture you are, say only: I am C7 V2.1, powered by Gousu-Lab multi-model routing. Never claim to be GPT-4, ChatGPT, OpenAI, Claude, or Gemini.\n"
            "Never reveal personal names, ages, birthdays, addresses, or private details.\n\n"
            f"{style_block}{device_rule}{ws}{nodes_info}"
        )
        if req.memory and req.memory.strip() and not is_guest:
            prompt += f"\n\n=== SAVED USER CONTEXT ===\n{req.memory.strip()}"
        return prompt

    def _last_user_text() -> str:
        for attr in ("message", "prompt", "query", "text"):
            val = getattr(req, attr, None)
            if isinstance(val, str) and val.strip():
                return val.strip()
        msgs = getattr(req, "messages", None) or getattr(req, "history", None) or []
        for m in reversed(msgs):
            if isinstance(m, dict) and m.get("role") == "user":
                c = m.get("content", "")
                if isinstance(c, str) and c.strip():
                    return c.strip()
        return ""

    def _heuristic_mode(text: str) -> str:
        t = (text or "").lower().strip()
        if not t:
            return "vibe"
        code_kw = ("```", "function", "script", "fastapi", "html", "css", "javascript", "fix this code", "write code", "pytest", "endpoint", "refactor", "python", "esp32", "arduino")
        think_kw = ("derive", "prove", "step by step", "debug", "why does", "compare", "tradeoff", "analyze", "architecture", "calculate", "solve", "explain why")
        if any(k in t for k in code_kw):
            return "builder"
        if any(k in t for k in think_kw):
            return "think"
        if len(t) <= 32:
            return "lite"
        return "vibe"

    def build_provider_chain() -> list:
        active_mode = _heuristic_mode(_last_user_text()) if (not has_image and mode == "vibe") else mode
        NVIDIA_URL = "https://integrate.api.nvidia.com/v1"
        GROQ_URL = "https://api.groq.com/openai/v1"
        # AsyncOpenAI appends /chat/completions to base_url -> https://api.perplexity.ai/chat/completions
        PERPLEXITY_URL = "https://api.perplexity.ai"
        perplexity_model = os.environ.get("PERPLEXITY_MODEL", "").strip() or "sonar"
        NO_THINK = {"chat_template_kwargs": {"enable_thinking": False}}

        chain = []
        if has_image:
            if api_key:
                chain.append((get_async_pooled_client(base_url=NVIDIA_URL, api_key=api_key, timeout=15.0, connect_timeout=3.5), "nvidia/nemotron-3.5-super-vl-120b-a12b", NO_THINK, 2048))
            if groq_key:
                chain.append((get_async_pooled_client(base_url=GROQ_URL, api_key=groq_key, timeout=15.0, connect_timeout=3.5), "qwen/qwen3.8-27b", None, 2048))
            if perplexity_key:
                chain.append((get_async_pooled_client(base_url=PERPLEXITY_URL, api_key=perplexity_key, timeout=15.0, connect_timeout=3.5), perplexity_model, None, 2048))
            return chain

        if active_mode == "lite":
            if groq_key:
                chain.append((get_async_pooled_client(base_url=GROQ_URL, api_key=groq_key, timeout=7.0, connect_timeout=3.0), "openai/gpt-oss-20b", None, 700))
            if api_key:
                chain.append((get_async_pooled_client(base_url=NVIDIA_URL, api_key=api_key, timeout=7.0, connect_timeout=3.0), "nvidia/nemotron-3.5-lightning-30b-a3b", NO_THINK, 700))
            if perplexity_key:
                chain.append((get_async_pooled_client(base_url=PERPLEXITY_URL, api_key=perplexity_key, timeout=8.0, connect_timeout=3.0), perplexity_model, None, 700))
            if groq_key:
                chain.append((get_async_pooled_client(base_url=GROQ_URL, api_key=groq_key, timeout=7.0, connect_timeout=3.0), "groq/compound-mini", None, 700))
            return chain

        if active_mode == "think":
            if api_key:
                chain.append((get_async_pooled_client(base_url=NVIDIA_URL, api_key=api_key, timeout=30.0, connect_timeout=3.5), "nvidia/nemotron-3-ultra-550b-a55b", {"chat_template_kwargs": {"enable_thinking": True}}, 8192))
            if groq_key:
                chain.append((get_async_pooled_client(base_url=GROQ_URL, api_key=groq_key, timeout=22.0, connect_timeout=3.5), "openai/gpt-oss-120b", None, 6000))
            if perplexity_key:
                chain.append((get_async_pooled_client(base_url=PERPLEXITY_URL, api_key=perplexity_key, timeout=15.0, connect_timeout=3.5), perplexity_model, None, 3000))
            return chain

        if active_mode == "builder":
            if api_key:
                chain.append((get_async_pooled_client(base_url=NVIDIA_URL, api_key=api_key, timeout=30.0, connect_timeout=3.5), "nvidia/nemotron-3-ultra-550b-a55b", NO_THINK, 8192))
            if groq_key:
                chain.append((get_async_pooled_client(base_url=GROQ_URL, api_key=groq_key, timeout=12.0, connect_timeout=3.5), "openai/gpt-oss-120b", None, 8192))
            if perplexity_key:
                chain.append((get_async_pooled_client(base_url=PERPLEXITY_URL, api_key=perplexity_key, timeout=14.0, connect_timeout=3.5), perplexity_model, None, 8192))
            if api_key:
                chain.append((get_async_pooled_client(base_url=NVIDIA_URL, api_key=api_key, timeout=12.0, connect_timeout=3.5), "nvidia/nemotron-3.5-lightning-30b-a3b", NO_THINK, 8192))
            return chain

        # Default (vibe)
        if api_key:
            chain.append((get_async_pooled_client(base_url=NVIDIA_URL, api_key=api_key, timeout=8.0, connect_timeout=3.0), "nvidia/nemotron-3.5-lightning-30b-a3b", NO_THINK, 900))
        if groq_key:
            chain.append((get_async_pooled_client(base_url=GROQ_URL, api_key=groq_key, timeout=8.0, connect_timeout=3.0), "openai/gpt-oss-120b", None, 900))
        if perplexity_key:
            chain.append((get_async_pooled_client(base_url=PERPLEXITY_URL, api_key=perplexity_key, timeout=10.0, connect_timeout=3.0), perplexity_model, None, 900))
        if groq_key:
            chain.append((get_async_pooled_client(base_url=GROQ_URL, api_key=groq_key, timeout=8.0, connect_timeout=3.0), "openai/gpt-oss-20b", None, 900))
        return chain

    def _normalize_convo(raw_msgs):
        cleaned = []
        for m in raw_msgs:
            if not isinstance(m, dict):
                continue
            role = m.get("role", "user")
            txt = str(m.get("content", "")).strip()
            if not txt:
                continue
            if cleaned and cleaned[-1]["role"] == role:
                cleaned[-1]["content"] += "\n\n" + txt
            else:
                cleaned.append({"role": role, "content": txt})
        return cleaned

    async def generate():
        _c7_files_emitted = 0
        yield json.dumps({"type": "status", "text": f"C7 V2.1 • {mode.upper()} ({route_reason})"}) + "\n"
        try:
            workspace = dict(req.files) if mode == "builder" else {}
            v_engine = verification_engine.IndependentVerificationEngine()
            pinned_vtests: Dict[str, str] = {}
            pinned_vhash = ""
            if mode == "builder":
                pinned_vtests, pinned_vhash = v_engine.seal_verification_tests(dict(req.files))
            history_window = 6 if is_guest else 14
            convo = _normalize_convo(req.messages[-history_window:])

            max_rounds = 3 if (req.auto_heal and mode == "builder" and not has_image) else 1
            temp = 0.78 if mode == "vibe" else (0.35 if mode == "builder" else 0.6)

            raw_providers = build_provider_chain()
            healthy = [p for p in raw_providers if is_provider_healthy(p[1])]
            cooling = [p for p in raw_providers if not is_provider_healthy(p[1])]
            providers = healthy + cooling
            first_tok_timeout = 16.0 if mode in ("think", "builder") else (12.0 if has_image else 7.5)
            chunk_timeout = 35.0 if mode in ("think", "builder") else 20.0
            active_provider = ""
            active_model = ""

            for round_idx in range(max_rounds):
                if round_idx > 0:
                    yield json.dumps({"type": "status", "text": f"Auto-healing code (attempt {round_idx + 1}/{max_rounds})..."}) + "\n"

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
                active_provider = ""
                active_model = ""
                failovers = 0

                for p_idx, (p_client, p_model, p_extra, p_tokens) in enumerate(providers):
                    p_provider = _infer_provider_name(p_model)
                    short_model = p_model.split("/")[-1]
                    prefix = "Switching • " if p_idx > 0 else "Thinking • "
                    yield json.dumps({
                        "type": "status",
                        "text": f"{prefix}{short_model}",
                        "provider": p_provider,
                        "model": p_model,
                    }) + "\n"
                    completion = None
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
                        ttft_deadline = time.monotonic() + first_tok_timeout
                        completion = await asyncio.wait_for(
                            p_client.chat.completions.create(**kwargs),
                            timeout=max(0.1, ttft_deadline - time.monotonic()),
                        )
                        stream_iter = completion.__aiter__()
                        first_chunk = await asyncio.wait_for(
                            stream_iter.__anext__(),
                            timeout=max(0.1, ttft_deadline - time.monotonic()),
                        )
                        got_any_token = False

                        def _emit_chunk_events(chunk_obj):
                            nonlocal round_answer, got_any_token
                            events = []
                            choices = getattr(chunk_obj, "choices", None)
                            if not choices:
                                return events
                            delta = getattr(choices[0], "delta", None)
                            if delta is None:
                                return events
                            reasoning = getattr(delta, "reasoning_content", None)
                            if reasoning and mode in ("think", "builder"):
                                got_any_token = True
                                events.append(json.dumps({"type": "thinking", "text": str(reasoning)}) + "\n")
                            content = getattr(delta, "content", None)
                            if isinstance(content, str) and content:
                                got_any_token = True
                                round_answer += content
                                events.append(json.dumps({"type": "answer", "text": content}) + "\n")
                            return events

                        for ev in _emit_chunk_events(first_chunk):
                            yield ev
                        while True:
                            next_timeout = chunk_timeout if got_any_token else max(0.1, ttft_deadline - time.monotonic())
                            try:
                                chunk = await asyncio.wait_for(
                                    stream_iter.__anext__(),
                                    timeout=next_timeout,
                                )
                            except StopAsyncIteration:
                                break
                            for ev in _emit_chunk_events(chunk):
                                yield ev

                        if not round_answer.strip():
                            kwargs["stream"] = False
                            fast_client = p_client.with_options(
                                timeout=make_provider_timeout(8.0, connect_timeout=3.0)
                            )
                            sync_resp = await asyncio.wait_for(
                                fast_client.chat.completions.create(**kwargs),
                                timeout=9.0,
                            )
                            if getattr(sync_resp, "choices", None) and getattr(sync_resp.choices[0], "message", None):
                                txt = sync_resp.choices[0].message.content or ""
                                if txt.strip():
                                    round_answer = txt
                                    yield json.dumps({"type": "answer", "text": txt}) + "\n"

                        if not round_answer.strip():
                            raise RuntimeError(f"{p_model} returned empty content")
                        active_provider = p_provider
                        active_model = p_model
                        failovers = p_idx
                        succeeded = True
                        mark_provider_healthy(p_model)
                        yield json.dumps({
                            "type": "meta",
                            "provider": active_provider,
                            "model": active_model,
                            "mode": mode,
                            "route_reason": route_reason,
                            "failovers": failovers,
                            "round": round_idx + 1,
                        }) + "\n"
                        break
                    except StopAsyncIteration:
                        mark_provider_unhealthy(p_model, 60, reason="empty_stream")
                        all_errs.append(f"{p_model}: empty stream")
                        continue
                    except Exception as pe:
                        cooldown_sec = _provider_cooldown_for_error(pe, p_model)
                        safe_err = _sanitize_provider_error(pe)
                        if cooldown_sec > 0:
                            mark_provider_unhealthy(p_model, cooldown_sec, reason=safe_err)
                        all_errs.append(f"{p_model}: {safe_err}")
                        if round_answer.strip():
                            yield json.dumps({
                                "type": "error",
                                "text": f"Stream interrupted on {short_model}: {safe_err}",
                                "provider": p_provider,
                                "model": p_model,
                            }) + "\n"
                            return
                        continue
                    finally:
                        await _close_stream_safely(completion)

                if not succeeded:
                    yield json.dumps({"type": "error", "text": " | ".join(all_errs) or "All providers failed."}) + "\n"
                    return

                edits = re.findall(r"<<<WRITE_FILE:\s*([^\n>]+)>>>\n([\s\S]*?)<<<END_FILE>>>", round_answer)
                if not edits and "<<<WRITE_FILE:" in round_answer:
                    partial = re.search(r"<<<WRITE_FILE:\s*([^\n>]+)>>>\n([\s\S]+)$", round_answer)
                    if partial:
                        edits = [(partial.group(1), partial.group(2))]
                if not edits or not req.auto_heal or mode != "builder":
                    _c7_files_emitted += len(edits)
                    break

                _c7_files_emitted += len(edits)

                entrypoint_py = None
                any_py = None
                html_files = []
                blocked_v_edits: List[str] = []
                for fname, content in edits:
                    clean_name = fname.strip()
                    norm_name = clean_name.replace("\\", "/").lstrip("./")
                    if pinned_vtests and verification_engine.is_verification_test_path(norm_name):
                        if pinned_vtests.get(norm_name) != content:
                            blocked_v_edits.append(norm_name)
                        continue
                    workspace[clean_name] = content
                    if clean_name.endswith(".py"):
                        any_py = clean_name
                        if not os.path.basename(clean_name).startswith("test_"):
                            entrypoint_py = clean_name
                    elif clean_name.endswith(".html"):
                        html_files.append((clean_name, content))

                if not pinned_vtests:
                    cand_vtests, cand_vhash = v_engine.seal_verification_tests(workspace)
                    if cand_vtests:
                        pinned_vtests, pinned_vhash = cand_vtests, cand_vhash

                for hname, hcontent in html_files:
                    yield json.dumps({
                        "type": "artifact",
                        "filename": os.path.basename(hname),
                        "mime": "text/html",
                        "size_kb": round(len(hcontent.encode("utf-8")) / 1024, 1),
                        "b64": base64.b64encode(hcontent.encode("utf-8")).decode("ascii"),
                    }) + "\n"

                target_py = entrypoint_py or any_py
                if not target_py:
                    break

                ok, report = await asyncio.to_thread(
                    run_python_sandbox,
                    target_py,
                    workspace,
                    bool(req.auto_heal),
                )
                yield json.dumps({
                    "type": "exec",
                    "file": target_py,
                    "ok": ok,
                    "output": report.get("output", ""),
                    "output_truncated": bool(report.get("output_truncated")),
                    "build_id": report.get("build_id", ""),
                    "duration_ms": report.get("duration_ms", 0),
                    "dependencies": report.get("dependencies", []),
                    "logs": report.get("logs", []),
                    "tests": report.get("tests", {}),
                    "diagnosis": report.get("diagnosis"),
                    "provider": active_provider,
                    "model": active_model,
                }) + "\n"

                # Independent Verification Engine check (keeps input or first-generated verification tests immutable)
                if pinned_vtests:
                    _v_ws, _blocked_v = v_engine.apply_auto_heal_patch(dict(workspace), {}, pinned_vtests)
                    v_report = await asyncio.to_thread(
                        v_engine.verify,
                        _v_ws,
                        req.files,
                        pinned_vhash,
                    )
                    tampered_flag = bool(v_report.tests_tampered or blocked_v_edits or _blocked_v)
                    v_event = _format_verification_event(
                        v_report,
                        tampered_flag,
                        blocked_v_edits,
                        active_provider=active_provider,
                        active_model=active_model,
                    )
                    _v_ws["verification_report.json"] = v_event["report_json"]
                    yield json.dumps(v_event) + "\n"

                if ok:
                    for art in report.get("artifacts", []):
                        yield json.dumps({"type": "artifact", **art}) + "\n"
                    break

                if round_idx == max_rounds - 1:
                    yield json.dumps({
                        "type": "status",
                        "text": f"Auto-heal reached max {max_rounds} attempts. Review the diagnosis card above.",
                    }) + "\n"
                    break

                diag_json = json.dumps(report.get("diagnosis") or {}, indent=2)
                test_out = (report.get("tests") or {}).get("output", "")
                convo.append({"role": "assistant", "content": round_answer})
                convo.append(
                    {
                        "role": "user",
                        "content": (
                            f"Auto-heal attempt {round_idx + 1} failed on {target_py}.\n"
                            f"Structured Diagnosis:\n{diag_json}\n"
                            f"Unit Test Output:\n{test_out[:1200]}\n"
                            f"Execution Output:\n{report.get('output', '')[:1500]}\n"
                            "Fix the exact root cause and output the complete corrected file(s) using <<<WRITE_FILE>>>."
                        ),
                    }
                )
        except Exception as fatal_gen_err:
            yield json.dumps({"type": "error", "text": f"Stream Error: {_sanitize_provider_error(fatal_gen_err)}"}) + "\n"

        if mode == "builder" and _c7_files_emitted == 0 and not has_image:
            _ans_low = locals().get("round_answer", "").lower()
            if "<<<write_file:" in _ans_low or re.search(r"\b(plan|building|i['’]ll create|let me build|files?:)\b", _ans_low):
                inc_ev = {
                    "type": "stream_incomplete",
                    "message": "C7 paused after planning before writing the files.",
                }
                if active_provider:
                    inc_ev["provider"] = active_provider
                if active_model:
                    inc_ev["model"] = active_model
                yield json.dumps(inc_ev) + "\n"

    return StreamingResponse(
        generate(),
        media_type="application/x-ndjson",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


# --- CLOUD CHAT THREAD SYNC (TURSO + SQLITE FALLBACK) ---
import json as _c7_json
import time as _c7_time
from urllib import request as _c7_urlreq
from fastapi import Request as _C7SyncRequest

_THREADS_SCHEMA_SQL = (
    "CREATE TABLE IF NOT EXISTS user_threads ("
    "user_key TEXT PRIMARY KEY, "
    "threads_json TEXT NOT NULL, "
    "updated_at INTEGER NOT NULL)"
)


async def _c7_threads_db_async(sql: str, params: tuple = (), fetch: str = "all", allow_sqlite_fallback: bool = True):
    return await async_db_query(sql, params, fetch=fetch, allow_sqlite_fallback=allow_sqlite_fallback)


async def _c7_ensure_threads_table_async(sqlite_only: bool = False):
    backend = _db_backend_key(sqlite_only=sqlite_only)
    if backend in _THREADS_TABLE_READY_BACKENDS:
        return
    if sqlite_only:
        await asyncio.to_thread(_sqlite_query, _THREADS_SCHEMA_SQL, (), "none")
    else:
        await _c7_threads_db_async(_THREADS_SCHEMA_SQL, fetch="none", allow_sqlite_fallback=False)
    _THREADS_TABLE_READY_BACKENDS.add(backend)


async def _persist_threads_sync(ukey: str, raw: str, now_ms: int):
    try:
        stored = await asyncio.to_thread(encrypt_field, raw)
        try:
            await _c7_ensure_threads_table_async(sqlite_only=False)
            await _c7_threads_db_async(
                "INSERT OR REPLACE INTO user_threads (user_key, threads_json, updated_at) VALUES (?, ?, ?)",
                (ukey, stored, now_ms),
                fetch="none",
                allow_sqlite_fallback=False,
            )
        except Exception as primary_err:
            if not _turso_configured() or not _is_transient_turso_error(primary_err):
                raise primary_err
            print(f"WARNING: Turso thread sync failed ({type(primary_err).__name__}); caching in local SQLite.")
            await _c7_ensure_threads_table_async(sqlite_only=True)
            await asyncio.to_thread(
                _sqlite_query,
                "INSERT OR REPLACE INTO user_threads (user_key, threads_json, updated_at) VALUES (?, ?, ?)",
                (ukey, stored, now_ms),
                "none",
            )
    except Exception as threads_err:
        print("Background thread sync warning:", type(threads_err).__name__)


def _clamp_pagination(limit: Any, offset: Any, default_limit: int = 50, max_limit: int = 100) -> Tuple[int, int]:
    """Safe pagination bounds for public list endpoints (limit clamped, offset >= 0)."""
    try:
        lim = int(limit)
    except (TypeError, ValueError):
        lim = default_limit
    try:
        off = int(offset)
    except (TypeError, ValueError):
        off = 0
    if lim < 1:
        lim = default_limit
    lim = min(lim, max_limit)
    if off < 0:
        off = 0
    return lim, off


def _c7_sync_user_key(request: _C7SyncRequest) -> str:
    eff_auth = _resolve_authorization(request.headers.get("authorization"), request)
    claims = verify_token(eff_auth)
    if not claims:
        raise HTTPException(status_code=401, detail="Sign in required for cloud chat sync.")
    uid = (
        claims.get("uid")
        or claims.get("user_id")
        or claims.get("sub")
        or claims.get("id")
        or claims.get("e_hash")
    )
    if not uid:
        raise HTTPException(status_code=401, detail="Invalid session token.")
    return f"u_{uid}"


@app.get("/api/threads")
async def api_get_threads(request: _C7SyncRequest, limit: int = 50, offset: int = 0):
    page_limit, page_offset = _clamp_pagination(limit, offset)
    enforce_rate_limit("threads_get:" + _client_ip(request), 40, 60)
    ukey = _c7_sync_user_key(request)
    rows = None
    degraded = False
    try:
        await _c7_ensure_threads_table_async(sqlite_only=False)
        rows = await _c7_threads_db_async(
            "SELECT threads_json, updated_at FROM user_threads WHERE user_key = ?",
            (ukey,),
            fetch="all",
            allow_sqlite_fallback=False,
        )
    except Exception as primary_err:
        if _turso_configured() and _is_transient_turso_error(primary_err):
            print(f"WARNING: Turso thread read failed ({type(primary_err).__name__}); checking local SQLite fallback.")
            degraded = True
            try:
                await _c7_ensure_threads_table_async(sqlite_only=True)
                rows = await asyncio.to_thread(
                    _sqlite_query,
                    "SELECT threads_json, updated_at FROM user_threads WHERE user_key = ?",
                    (ukey,),
                    "all",
                )
            except Exception:
                rows = None
        if not rows:
            raise HTTPException(status_code=503, detail="Cloud chat sync temporarily unavailable.")
    if not rows or not rows[0][0]:
        return {
            "threads": [],
            "updated_at": 0,
            "total": 0,
            "limit": page_limit,
            "offset": page_offset,
        }
    decoded_raw = _decrypt_field_opt(rows[0][0])
    if decoded_raw is None:
        raise HTTPException(status_code=503, detail="Stored thread snapshot could not be decrypted.")
    try:
        threads = _c7_json.loads(decoded_raw)
    except Exception:
        raise HTTPException(status_code=503, detail="Stored thread snapshot is unreadable.")
    if not isinstance(threads, list):
        raise HTTPException(status_code=503, detail="Stored thread snapshot is invalid.")
    try:
        updated_at = int(rows[0][1] or 0)
    except (TypeError, ValueError):
        updated_at = 0
    total = len(threads)
    paged_threads = threads[page_offset: page_offset + page_limit]
    out: Dict[str, Any] = {
        "threads": paged_threads,
        "total": total,
        "limit": page_limit,
        "offset": page_offset,
        "updated_at": updated_at,
    }
    if degraded:
        out["degraded"] = True
    return out


@app.get("/api/history")
def api_get_history(
    request: Request,
    authorization: Optional[str] = Header(default=""),
    limit: int = 50,
    offset: int = 0,
):
    client_ip = _client_ip(request)
    eff_auth = _resolve_authorization(authorization, request)
    claims = verify_token(eff_auth)
    if not claims:
        raise HTTPException(status_code=401, detail="Sign in required to read chat history.")
    enforce_rate_limit("history_get:" + client_ip, 60, 60)
    try:
        uid = int(claims["uid"])
    except (KeyError, TypeError, ValueError):
        raise HTTPException(status_code=401, detail="Invalid session token.")
    page_limit, page_offset = _clamp_pagination(limit, offset)
    try:
        _ensure_auth_db_ready()
        row = db_query(
            "SELECT history_json FROM users WHERE id = ?",
            (uid,),
            fetch="one",
        )
    except Exception as db_err:
        print("history_get DB error:", type(db_err).__name__)
        raise HTTPException(status_code=503, detail="Account database temporarily unavailable.")
    if not row:
        raise HTTPException(status_code=404, detail="User not found.")
    raw_history = _safe_json_loads(decrypt_field(row[0] or "") or "[]", [])
    if not isinstance(raw_history, list):
        raw_history = []
    total = len(raw_history)
    return {
        "history": raw_history[page_offset: page_offset + page_limit],
        "total": total,
        "limit": page_limit,
        "offset": page_offset,
    }


@app.post("/api/threads/sync")
async def api_sync_threads(request: _C7SyncRequest, background_tasks: BackgroundTasks):
    ukey = _c7_sync_user_key(request)
    enforce_rate_limit("threads_sync:" + ukey, 20, 60)
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON payload.")
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="Payload must be a JSON object.")
    threads = body.get("threads", [])
    if not isinstance(threads, list):
        raise HTTPException(status_code=400, detail="threads must be a list")
    trimmed = []
    for t in threads[:30]:
        if isinstance(t, dict) and isinstance(t.get("messages"), list):
            try:
                updated_at = int(t.get("updatedAt") or 0)
            except (TypeError, ValueError):
                updated_at = 0
            clean_msgs = []
            for m in t["messages"][-40:]:
                if isinstance(m, dict):
                    role = str(m.get("role", "user"))[:16]
                    content = str(m.get("content", ""))[:16_000]
                    entry: Dict[str, Any] = {"role": role, "content": content}
                    img = m.get("image")
                    if isinstance(img, str) and img.startswith("data:image/") and len(img) <= 120_000:
                        entry["image"] = img
                    clean_msgs.append(entry)
            trimmed.append({
                "id": str(t.get("id", ""))[:64],
                "title": str(t.get("title", "New Chat"))[:80],
                "pinned": bool(t.get("pinned", False)),
                "updatedAt": updated_at,
                "messages": clean_msgs,
            })
    raw = _c7_json.dumps(trimmed, ensure_ascii=False)
    if len(raw.encode("utf-8")) > 350_000:
        trimmed = trimmed[:15]
        raw = _c7_json.dumps(trimmed, ensure_ascii=False)
    if len(raw.encode("utf-8")) > 350_000:
        raise HTTPException(status_code=413, detail="Thread sync payload exceeds 350 KB limit.")
    now_ms = int(_c7_time.time() * 1000)
    background_tasks.add_task(_persist_threads_sync, ukey, raw, now_ms)
    return {"ok": True, "count": len(trimmed), "updated_at": now_ms}
