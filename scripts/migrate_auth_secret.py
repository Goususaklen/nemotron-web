#!/usr/bin/env python3
"""Safe, reversible AUTH_SECRET migration utility for C7 (nemotron-web).

Re-encrypts user records (name, email, history_json, files_json, memory_text)
and re-keys email_hash blind indexes from OLD_AUTH_SECRET to NEW_AUTH_SECRET.

Never prints plaintext user fields or secret values. Supports SQLite and Turso.
Default mode is --dry-run (zero writes).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import shutil
import sqlite3
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

ENC_FIELDS = ("name", "email", "history_json", "files_json", "memory_text")


def derive_master_key(data_encryption_key: str, auth_secret: str) -> bytes:
    return hashlib.sha256(data_encryption_key.encode("utf-8") + auth_secret.encode("utf-8")).digest()


def blind_index(value: str, master_key: bytes) -> str:
    return hmac.new(master_key, b"idx:" + value.strip().lower().encode("utf-8"), hashlib.sha256).hexdigest()


def encrypt_v1(plaintext: str, master_key: bytes) -> str:
    raw = (plaintext or "").encode("utf-8")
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
    return "enc:v1:" + base64.urlsafe_b64encode(iv + tag + cipher).decode("ascii")


def decrypt_v1(stored: str, master_key: bytes) -> Optional[str]:
    if not stored:
        return ""
    if not stored.startswith("enc:v1:"):
        return stored
    try:
        blob = base64.urlsafe_b64decode(stored[7:].encode("ascii"))
        if len(blob) < 48:
            return None
        iv, tag, cipher = blob[:16], blob[16:48], blob[48:]
        enc_key = hmac.new(master_key, b"enc:" + iv, hashlib.sha256).digest()
        mac_key = hmac.new(master_key, b"mac:" + iv, hashlib.sha256).digest()
        expected = hmac.new(mac_key, iv + cipher, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected):
            return None
        stream = bytearray()
        counter = 0
        while len(stream) < len(cipher):
            stream.extend(hashlib.sha256(enc_key + counter.to_bytes(4, "big")).digest())
            counter += 1
        return bytes(a ^ b for a, b in zip(cipher, stream[: len(cipher)])).decode("utf-8")
    except Exception:
        return None


def _open_sqlite_runner(db_path: Path) -> Tuple[Callable, Callable]:
    conn = sqlite3.connect(str(db_path))

    def query(sql: str, params: tuple = ()) -> List[list]:
        cur = conn.execute(sql, params)
        if sql.lstrip().upper().startswith("SELECT"):
            return [list(r) for r in cur.fetchall()]
        if not conn.in_transaction:
            conn.commit()
        return []

    def begin() -> None:
        conn.execute("BEGIN")

    def commit() -> None:
        conn.commit()

    def rollback() -> None:
        conn.rollback()

    query.begin = begin  # type: ignore[attr-defined]
    query.commit = commit  # type: ignore[attr-defined]
    query.rollback = rollback  # type: ignore[attr-defined]

    def close() -> None:
        conn.close()

    return query, close


def _turso_val(v: Any) -> dict:
    if v is None:
        return {"type": "null"}
    if isinstance(v, bool):
        return {"type": "integer", "value": "1" if v else "0"}
    if isinstance(v, int):
        return {"type": "integer", "value": str(v)}
    if isinstance(v, float):
        return {"type": "float", "value": v}
    return {"type": "text", "value": str(v)}


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise RuntimeError("Turso redirect blocked")


def _open_turso_runner(url: str, token: str) -> Tuple[Callable, Callable]:
    base = url.strip().replace("libsql://", "https://").rstrip("/")
    if not base.startswith("https://"):
        raise ValueError("TURSO_DATABASE_URL must use https:// or libsql://")
    opener = urllib.request.build_opener(_NoRedirectHandler())

    def _post_pipeline(requests_list: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        req = urllib.request.Request(
            f"{base}/v2/pipeline",
            data=json.dumps({"requests": [*requests_list, {"type": "close"}]}).encode("utf-8"),
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            method="POST",
        )
        try:
            with opener.open(req, timeout=15) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raise RuntimeError(f"Turso request failed: HTTP {exc.code}") from None
        except Exception as exc:
            raise RuntimeError(f"Turso request failed: {type(exc).__name__}") from None
        results = data.get("results") if isinstance(data, dict) else None
        if not results:
            raise RuntimeError("Turso returned empty pipeline results")
        return results

    def _stmt(sql: str, params: tuple = ()) -> Dict[str, Any]:
        stmt: Dict[str, Any] = {"sql": sql}
        if params:
            stmt["args"] = [_turso_val(p) for p in params]
        return {"type": "execute", "stmt": stmt}

    def query(sql: str, params: tuple = ()) -> List[list]:
        results = _post_pipeline([_stmt(sql, params)])
        first = results[0] if isinstance(results[0], dict) else {}
        if first.get("type") == "error":
            err_obj = first.get("error") or {}
            raise RuntimeError(err_obj.get("message", "Turso SQL error"))
        resp_obj = first.get("response") or {}
        result = resp_obj.get("result") or {}
        rows = result.get("rows", [])
        return [[cell.get("value") for cell in row] for row in rows]

    def batch_atomic(statements: List[Tuple[str, tuple]]) -> None:
        if not statements:
            return
        steps: List[Dict[str, Any]] = [
            {"condition": None, "stmt": {"sql": "BEGIN"}},
        ]
        for idx, (sql, params) in enumerate(statements, start=1):
            stmt: Dict[str, Any] = {"sql": sql}
            if params:
                stmt["args"] = [_turso_val(p) for p in params]
            steps.append({"condition": {"type": "ok", "step": idx - 1}, "stmt": stmt})
        last_update_step = len(statements)
        commit_idx = last_update_step + 1
        rollback_idx = last_update_step + 2
        steps.append({"condition": {"type": "ok", "step": last_update_step}, "stmt": {"sql": "COMMIT"}})
        steps.append({
            "condition": {
                "type": "and",
                "conds": [
                    {"type": "ok", "step": 0},
                    {"type": "not", "cond": {"type": "ok", "step": last_update_step}},
                ],
            },
            "stmt": {"sql": "ROLLBACK"},
        })
        results = _post_pipeline([{"type": "batch", "batch": {"steps": steps}}])
        first = results[0] if isinstance(results[0], dict) else {}
        if first.get("type") == "error":
            err_obj = first.get("error") or {}
            raise RuntimeError(f"Turso batch failed: {err_obj.get('message', 'error')}")
        batch_res = (first.get("response") or {}).get("result") or {}
        step_results = batch_res.get("step_results") or []
        step_errors = batch_res.get("step_errors") or []
        for idx, err in enumerate(step_errors):
            if err is not None:
                msg = err.get("message", "error") if isinstance(err, dict) else "error"
                rolled_back = rollback_idx < len(step_results) and step_results[rollback_idx] is not None
                raise RuntimeError(
                    f"Turso batch statement {idx} failed (rolled_back={rolled_back}): {msg}"
                )
        if commit_idx >= len(step_results) or step_results[commit_idx] is None:
            raise RuntimeError("Turso batch did not commit.")

    query.batch_atomic = batch_atomic  # type: ignore[attr-defined]
    return query, lambda: None


def _decrypt_field_any(val: str, src_key: bytes, dst_key: bytes) -> Tuple[Optional[str], str]:
    """Decrypts a single field with src_key or dst_key, supporting dual-read mixed rows."""
    if not val:
        return "", "empty"
    if not val.startswith("enc:v1:"):
        return val, "plain"
    p_src = decrypt_v1(val, src_key)
    if p_src is not None:
        return p_src, "src"
    p_dst = decrypt_v1(val, dst_key)
    if p_dst is not None:
        return p_dst, "dst"
    return None, "unreadable"


def _has_user_threads_table(query: Callable[[str, tuple], List[list]]) -> bool:
    rows = query("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'user_threads'", ())
    return bool(rows)


def run_migration(
    query: Callable[[str, tuple], List[list]],
    old_secret: str,
    new_secret: str,
    data_encryption_key: str,
    mode: str = "dry-run",
) -> Dict[str, Any]:
    if mode not in ("dry-run", "apply", "rollback"):
        raise ValueError(f"Unsupported mode: {mode}")
    if not old_secret or not new_secret:
        raise ValueError("Both OLD_AUTH_SECRET and NEW_AUTH_SECRET are required.")
    if old_secret == new_secret:
        raise ValueError("OLD_AUTH_SECRET and NEW_AUTH_SECRET must differ.")
    if mode == "apply" and len(new_secret) < 32:
        raise ValueError("NEW_AUTH_SECRET must be at least 32 characters.")

    src_secret, dst_secret = (new_secret, old_secret) if mode == "rollback" else (old_secret, new_secret)
    src_key = derive_master_key(data_encryption_key, src_secret)
    dst_key = derive_master_key(data_encryption_key, dst_secret)

    rows = query("SELECT id, name, email, email_hash, history_json, files_json, memory_text FROM users ORDER BY id ASC", ())
    summary: Dict[str, Any] = {
        "mode": mode,
        "total_users": len(rows),
        "ready_to_migrate": 0,
        "already_on_target": 0,
        "migrated": 0,
        "unreadable_ids": [],
        "threads_table_present": False,
        "total_threads": 0,
        "threads_ready_to_migrate": 0,
        "threads_already_on_target": 0,
        "threads_migrated": 0,
        "unreadable_thread_keys": [],
    }
    updates: List[tuple] = []
    thread_updates: List[Tuple[str, str]] = []

    for row in rows:
        if len(row) != 7:
            raise RuntimeError(f"Unexpected column count ({len(row)}) while reading users table.")
        uid, name_c, email_c, e_hash, hist_c, files_c, mem_c = row
        fields = [name_c or "", email_c or "", hist_c or "", files_c or "", mem_c or ""]

        decoded_pairs = [_decrypt_field_any(val, src_key, dst_key) for val in fields]
        if any(plain is None for plain, _ in decoded_pairs):
            summary["unreadable_ids"].append(int(uid))
            continue

        plains = [plain or "" for plain, _ in decoded_pairs]
        origins = [origin for _, origin in decoded_pairs]
        has_src_or_plain = any(o in ("src", "plain") for o in origins)
        dst_hash = blind_index(plains[1], dst_key) if plains[1] else (e_hash or "")
        src_hash = blind_index(plains[1], src_key) if plains[1] else (e_hash or "")

        if not has_src_or_plain:
            if (e_hash or "") != dst_hash:
                summary["unreadable_ids"].append(int(uid))
                continue
            summary["already_on_target"] += 1
            continue

        # Mixed-key dual-read rows must still have a blind index matching either src_key or dst_key (when email present)
        if any(o == "dst" for o in origins) and plains[1] and (e_hash or "") not in (src_hash, dst_hash):
            summary["unreadable_ids"].append(int(uid))
            continue

        summary["ready_to_migrate"] += 1
        new_vals = [encrypt_v1(p, dst_key) for p in plains]
        updates.append((*new_vals[:2], dst_hash, *new_vals[2:], int(uid)))

    if _has_user_threads_table(query):
        summary["threads_table_present"] = True
        thread_rows = query("SELECT user_key, threads_json FROM user_threads ORDER BY user_key ASC", ())
        summary["total_threads"] = len(thread_rows)
        for trow in thread_rows:
            if len(trow) != 2:
                raise RuntimeError(f"Unexpected column count ({len(trow)}) while reading user_threads table.")
            ukey, threads_raw = trow
            plain_t, origin_t = _decrypt_field_any(threads_raw or "", src_key, dst_key)
            if plain_t is None:
                summary["unreadable_thread_keys"].append(str(ukey))
                continue
            if origin_t == "dst":
                summary["threads_already_on_target"] += 1
                continue
            if origin_t == "empty":
                summary["threads_already_on_target"] += 1
                continue
            summary["threads_ready_to_migrate"] += 1
            thread_updates.append((encrypt_v1(plain_t, dst_key), str(ukey)))

    if summary["unreadable_ids"] or summary["unreadable_thread_keys"]:
        if mode != "dry-run":
            raise RuntimeError(
                f"Aborting {mode}: unreadable users={summary['unreadable_ids']}, "
                f"threads={summary['unreadable_thread_keys']}"
            )
        return summary

    def _verify_writes() -> None:
        for upd in updates:
            chk = query(
                "SELECT name, email, email_hash, history_json, files_json, memory_text FROM users WHERE id = ?",
                (upd[-1],),
            )
            if not chk:
                raise RuntimeError(f"Post-write check failed for user id={upd[-1]}")
            if (chk[0][2] or "") != (upd[2] or ""):
                raise RuntimeError(f"Post-write email_hash mismatch for user id={upd[-1]}")
            for raw_val in (chk[0][0], chk[0][1], chk[0][3], chk[0][4], chk[0][5]):
                if decrypt_v1(raw_val or "", dst_key) is None:
                    raise RuntimeError(f"Post-write decryption failed for user id={upd[-1]}")
            summary["migrated"] += 1
        for _enc_threads, ukey in thread_updates:
            chk_t = query("SELECT threads_json FROM user_threads WHERE user_key = ?", (ukey,))
            if not chk_t or decrypt_v1(chk_t[0][0] or "", dst_key) is None:
                raise RuntimeError(f"Post-write thread decryption failed for user_key={ukey}")
            summary["threads_migrated"] += 1

    if mode in ("apply", "rollback") and (updates or thread_updates):
        user_sql = "UPDATE users SET name = ?, email = ?, email_hash = ?, history_json = ?, files_json = ?, memory_text = ? WHERE id = ?"
        thread_sql = "UPDATE user_threads SET threads_json = ? WHERE user_key = ?"
        all_stmts: List[Tuple[str, tuple]] = [(user_sql, upd) for upd in updates] + [
            (thread_sql, tupd) for tupd in thread_updates
        ]
        batch_atomic = getattr(query, "batch_atomic", None)
        if callable(batch_atomic):
            batch_atomic(all_stmts)
            _verify_writes()
        else:
            tx_begin = getattr(query, "begin", None)
            tx_commit = getattr(query, "commit", None)
            tx_rollback = getattr(query, "rollback", None)
            use_tx = callable(tx_begin) and callable(tx_commit) and callable(tx_rollback)
            if use_tx:
                tx_begin()
            try:
                for sql, params in all_stmts:
                    query(sql, params)
                _verify_writes()
                if use_tx:
                    tx_commit()
            except Exception:
                if use_tx:
                    tx_rollback()
                raise

    return summary


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Migrate C7 user encryption & blind indexes between AUTH_SECRET values.")
    parser.add_argument("--mode", choices=("dry-run", "apply", "rollback"), default="dry-run")
    parser.add_argument("--sqlite", help="Path to local SQLite DB file (creates .bak copy before write)")
    parser.add_argument("--turso", action="store_true", help="Use TURSO_DATABASE_URL and TURSO_AUTH_TOKEN env vars")
    args = parser.parse_args(argv)

    old_secret = os.environ.get("OLD_AUTH_SECRET", "").strip()
    new_secret = os.environ.get("NEW_AUTH_SECRET", "").strip()
    dek = os.environ.get("DATA_ENCRYPTION_KEY", "")

    if bool(args.sqlite) == bool(args.turso):
        parser.error("Specify exactly one of --sqlite PATH or --turso.")

    if args.sqlite:
        db_path = Path(args.sqlite)
        if not db_path.exists():
            print(f"ERROR: SQLite file not found: {db_path}", file=sys.stderr)
            return 2
        if args.mode in ("apply", "rollback"):
            backup = db_path.with_suffix(db_path.suffix + f".{args.mode}.bak")
            if backup.exists():
                backup = db_path.with_suffix(db_path.suffix + f".{args.mode}.{int(time.time())}.bak")
            src_conn = sqlite3.connect(str(db_path))
            dst_conn = sqlite3.connect(str(backup))
            try:
                src_conn.backup(dst_conn)
            finally:
                dst_conn.close()
                src_conn.close()
            try:
                os.chmod(backup, 0o600)
            except OSError:
                pass
            print(f"Backup created: {backup}")
        query, close = _open_sqlite_runner(db_path)
    else:
        url = os.environ.get("TURSO_DATABASE_URL", "").strip()
        tok = os.environ.get("TURSO_AUTH_TOKEN", "").strip()
        if not (url and tok):
            print("ERROR: TURSO_DATABASE_URL and TURSO_AUTH_TOKEN must be set for --turso.", file=sys.stderr)
            return 2
        query, close = _open_turso_runner(url, tok)

    try:
        result = run_migration(query, old_secret, new_secret, dek, mode=args.mode)
        print(json.dumps(result, indent=2))
        return 1 if (result["unreadable_ids"] or result["unreadable_thread_keys"]) else 0
    finally:
        close()


if __name__ == "__main__":
    raise SystemExit(main())
