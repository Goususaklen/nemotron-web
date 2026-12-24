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
        conn.commit()
        return []

    def close() -> None:
        conn.close()

    return query, close


def _turso_val(v: Any) -> dict:
    if v is None:
        return {"type": "null"}
    if isinstance(v, int):
        return {"type": "integer", "value": str(v)}
    return {"type": "text", "value": str(v)}


def _open_turso_runner(url: str, token: str) -> Tuple[Callable, Callable]:
    base = url.strip().replace("libsql://", "https://").rstrip("/")

    def query(sql: str, params: tuple = ()) -> List[list]:
        stmt: Dict[str, Any] = {"sql": sql}
        if params:
            stmt["args"] = [_turso_val(p) for p in params]
        req = urllib.request.Request(
            f"{base}/v2/pipeline",
            data=json.dumps({"requests": [{"type": "execute", "stmt": stmt}, {"type": "close"}]}).encode("utf-8"),
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        first = data["results"][0]
        if first["type"] == "error":
            raise RuntimeError(first["error"].get("message", "Turso SQL error"))
        rows = first["response"]["result"].get("rows", [])
        return [[cell.get("value") for cell in row] for row in rows]

    return query, lambda: None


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
    }
    updates: List[tuple] = []

    for row in rows:
        uid, name_c, email_c, e_hash, hist_c, files_c, mem_c = row
        fields = [name_c or "", email_c or "", hist_c or "", files_c or "", mem_c or ""]

        src_plain = [decrypt_v1(val, src_key) for val in fields]
        if all(p is not None for p in src_plain):
            assert src_plain[1] is not None
            summary["ready_to_migrate"] += 1
            new_hash = blind_index(src_plain[1], dst_key) if src_plain[1] else (e_hash or "")
            new_vals = [encrypt_v1(p or "", dst_key) for p in src_plain]
            updates.append((*new_vals[:2], new_hash, *new_vals[2:], int(uid)))
            continue

        dst_plain = [decrypt_v1(val, dst_key) for val in fields]
        if all(p is not None for p in dst_plain):
            summary["already_on_target"] += 1
            continue

        summary["unreadable_ids"].append(int(uid))

    if summary["unreadable_ids"]:
        if mode != "dry-run":
            raise RuntimeError(
                f"Aborting {mode}: unreadable record ID(s) detected: {summary['unreadable_ids']}"
            )
        return summary

    if mode in ("apply", "rollback"):
        for upd in updates:
            query(
                "UPDATE users SET name = ?, email = ?, email_hash = ?, history_json = ?, files_json = ?, memory_text = ? WHERE id = ?",
                upd,
            )
            # Post-write integrity check (read back without printing plaintext)
            chk = query(
                "SELECT name, email, email_hash, history_json, files_json, memory_text FROM users WHERE id = ?",
                (upd[-1],),
            )
            if not chk:
                raise RuntimeError(f"Post-write check failed for user id={upd[-1]}")
            for raw_val in (chk[0][0], chk[0][1], chk[0][3], chk[0][4], chk[0][5]):
                if decrypt_v1(raw_val or "", dst_key) is None:
                    raise RuntimeError(f"Post-write decryption failed for user id={upd[-1]}")
            summary["migrated"] += 1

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
            shutil.copy2(db_path, backup)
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
        return 1 if result["unreadable_ids"] else 0
    finally:
        close()


if __name__ == "__main__":
    raise SystemExit(main())
