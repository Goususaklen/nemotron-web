#!/usr/bin/env python3
"""Consistent backup/dump utility for C7 (nemotron-web) SQLite and Turso databases.

Supports:
  - Local SQLite online backup (`--format sqlite`, uses sqlite3.Connection.backup)
  - Local SQLite SQL dump (`--format sql`, uses conn.iterdump)
  - Turso HTTP pipeline read-only SQL dump (`--format sql`)

Never logs credentials, tokens, or row payloads. Writes backups with 0600 permissions.
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import re
import sqlite3
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

_SAFE_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_DEFAULT_TABLES = ("users", "user_threads")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise RuntimeError("Turso redirect blocked during backup")


def _validate_turso_url(raw_url: str) -> str:
    url = raw_url.strip().replace("libsql://", "https://").rstrip("/")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("TURSO_DATABASE_URL must be an https:// (or libsql://) URL.")
    return url


def _turso_exec(url: str, token: str, sql: str, params: Sequence[Any] = (), timeout: float = 15.0) -> Dict[str, Any]:
    stmt: Dict[str, Any] = {"sql": sql}
    if params:
        args = []
        for p in params:
            if p is None:
                args.append({"type": "null"})
            elif isinstance(p, bool):
                args.append({"type": "integer", "value": "1" if p else "0"})
            elif isinstance(p, int):
                args.append({"type": "integer", "value": str(p)})
            elif isinstance(p, float):
                args.append({"type": "float", "value": p})
            else:
                args.append({"type": "text", "value": str(p)})
        stmt["args"] = args
    body = json.dumps({"requests": [{"type": "execute", "stmt": stmt}, {"type": "close"}]}).encode("utf-8")
    req = urllib.request.Request(
        f"{url}/v2/pipeline",
        data=body,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        method="POST",
    )
    opener = urllib.request.build_opener(_NoRedirectHandler())
    with opener.open(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    results = data.get("results") or []
    if not results or not isinstance(results[0], dict):
        raise RuntimeError("Turso returned empty pipeline result.")
    first = results[0]
    if first.get("type") == "error":
        err_msg = (first.get("error") or {}).get("message", "Turso SQL error")
        raise RuntimeError(err_msg)
    return (first.get("response") or {}).get("result") or {}


def _sql_literal(cell: Any) -> str:
    if isinstance(cell, dict):
        ctype = cell.get("type")
        val = cell.get("value")
        if ctype == "null" or val is None:
            return "NULL"
        if ctype == "integer":
            return str(int(val))
        if ctype == "float":
            return repr(float(val))
        escaped = str(val).replace("'", "''")
        return f"'{escaped}'"
    if cell is None:
        return "NULL"
    if isinstance(cell, bool):
        return "1" if cell else "0"
    if isinstance(cell, (int, float)):
        return repr(cell)
    escaped = str(cell).replace("'", "''")
    return f"'{escaped}'"


def _validate_tables(tables: Optional[Sequence[str]]) -> Optional[List[str]]:
    if not tables:
        return None
    cleaned: List[str] = []
    for name in tables:
        t = name.strip()
        if not t:
            continue
        if not _SAFE_IDENT_RE.match(t):
            raise ValueError(f"Invalid SQL table identifier: {t!r}")
        cleaned.append(t)
    return cleaned or None


def _write_secure_atomic(target: Path, content: bytes, use_gzip: bool = False) -> Path:
    target.parent.mkdir(parents=True, exist_ok=True)
    if use_gzip and not str(target).endswith(".gz"):
        target = Path(str(target) + ".gz")
    fd, tmp_name = tempfile.mkstemp(prefix=".c7_bak_", dir=str(target.parent))
    try:
        os.close(fd)
        os.chmod(tmp_name, 0o600)
        if use_gzip:
            with gzip.open(tmp_name, "wb") as gz:
                gz.write(content)
        else:
            with open(tmp_name, "wb") as fh:
                fh.write(content)
        os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, target)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return target


def dump_sqlite_sql(db_path: Path, tables: Optional[Sequence[str]] = None) -> str:
    if not db_path.is_file():
        raise FileNotFoundError(f"SQLite database not found: {db_path}")
    valid_tables = _validate_tables(tables)
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10.0)
    try:
        if not valid_tables:
            return "\n".join(conn.iterdump()) + "\n"
        lines: List[str] = ["BEGIN TRANSACTION;"]
        for tbl in valid_tables:
            row = conn.execute(
                "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?",
                (tbl,),
            ).fetchone()
            if not row or not row[0]:
                continue
            lines.append(row[0].rstrip(";") + ";")
            cur = conn.execute(f'SELECT * FROM "{tbl}"')
            cols = [desc[0] for desc in (cur.description or [])]
            col_list = ", ".join(f'"{c}"' for c in cols)
            for r in cur.fetchall():
                vals = ", ".join(_sql_literal(v) for v in r)
                lines.append(f'INSERT INTO "{tbl}" ({col_list}) VALUES ({vals});')
        lines.append("COMMIT;")
        return "\n".join(lines) + "\n"
    finally:
        conn.close()


def backup_sqlite_binary(db_path: Path, target: Path) -> Path:
    if not db_path.is_file():
        raise FileNotFoundError(f"SQLite database not found: {db_path}")
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".c7_bak_", suffix=".db", dir=str(target.parent))
    os.close(fd)
    os.chmod(tmp_name, 0o600)
    src = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10.0)
    dst = sqlite3.connect(tmp_name, timeout=10.0)
    try:
        src.backup(dst)
        dst.commit()
    except Exception:
        dst.close()
        src.close()
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    else:
        dst.close()
        src.close()
    os.chmod(tmp_name, 0o600)
    os.replace(tmp_name, target)
    return target


def dump_turso_sql(turso_url: str, turso_token: str, tables: Optional[Sequence[str]] = None, timeout: float = 15.0) -> str:
    url = _validate_turso_url(turso_url)
    if not turso_token.strip():
        raise ValueError("TURSO_AUTH_TOKEN is required for Turso backups.")
    valid_tables = _validate_tables(tables)
    schema_res = _turso_exec(
        url,
        turso_token,
        "SELECT name, sql FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name ASC",
        timeout=timeout,
    )
    lines: List[str] = ["BEGIN TRANSACTION;"]
    for row in schema_res.get("rows", []):
        if len(row) < 2:
            continue
        tbl = str((row[0] or {}).get("value") or "")
        ddl = str((row[1] or {}).get("value") or "")
        if not tbl or not _SAFE_IDENT_RE.match(tbl):
            continue
        if valid_tables and tbl not in valid_tables:
            continue
        if ddl:
            lines.append(ddl.rstrip(";") + ";")
        data_res = _turso_exec(url, turso_token, f'SELECT * FROM "{tbl}"', timeout=timeout)
        cols = [str(c.get("name") or "") for c in data_res.get("cols", [])]
        if cols and all(_SAFE_IDENT_RE.match(c) for c in cols):
            col_list = ", ".join(f'"{c}"' for c in cols)
            for drow in data_res.get("rows", []):
                vals = ", ".join(_sql_literal(cell) for cell in drow)
                lines.append(f'INSERT INTO "{tbl}" ({col_list}) VALUES ({vals});')
    lines.append("COMMIT;")
    return "\n".join(lines) + "\n"


def _default_output_path(backup_dir: Path, backend: str, fmt: str) -> Path:
    stamp = time.strftime("%Y%m%d_%H%M%S", time.gmtime())
    ext = "db" if fmt == "sqlite" else "sql"
    return backup_dir / f"c7_{backend}_backup_{stamp}.{ext}"


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Back up C7 SQLite or Turso database.")
    parser.add_argument("--db-path", default=os.environ.get("C7_DB_PATH", "c7_users.db"), help="Local SQLite DB path.")
    parser.add_argument("--turso-url", default=os.environ.get("TURSO_DATABASE_URL", ""), help="Turso database URL.")
    parser.add_argument("--turso-token-env", default="TURSO_AUTH_TOKEN", help="Env var holding Turso auth token.")
    parser.add_argument("--backup-dir", default="backups", help="Directory for timestamped backups.")
    parser.add_argument("--output", default="", help="Explicit output file path.")
    parser.add_argument("--format", choices=("sql", "sqlite"), default="sql", help="Backup format.")
    parser.add_argument("--tables", default="", help="Optional comma-separated table filter.")
    parser.add_argument("--timeout", type=float, default=15.0, help="HTTP timeout in seconds for Turso.")
    parser.add_argument("--gzip", action="store_true", help="Compress SQL dump with gzip.")
    parser.add_argument("--dry-run", action="store_true", help="Validate configuration without writing files.")
    args = parser.parse_args(argv)

    tables = [t.strip() for t in args.tables.split(",") if t.strip()] if args.tables else None
    use_turso = bool(args.turso_url.strip())
    backend = "turso" if use_turso else "sqlite"

    if use_turso and args.format == "sqlite":
        print("ERROR: Turso backups support --format sql only.", file=sys.stderr)
        return 2

    target = Path(args.output) if args.output else _default_output_path(Path(args.backup_dir), backend, args.format)
    if args.dry_run:
        print(json.dumps({"ok": True, "dry_run": True, "backend": backend, "format": args.format, "target": str(target)}))
        return 0

    try:
        if use_turso:
            token = os.environ.get(args.turso_token_env, "").strip()
            sql_text = dump_turso_sql(args.turso_url, token, tables=tables, timeout=max(1.0, args.timeout))
            out_path = _write_secure_atomic(target, sql_text.encode("utf-8"), use_gzip=args.gzip)
        elif args.format == "sqlite":
            if args.gzip:
                print("ERROR: --gzip applies to --format sql dumps only.", file=sys.stderr)
                return 2
            out_path = backup_sqlite_binary(Path(args.db_path), target)
        else:
            sql_text = dump_sqlite_sql(Path(args.db_path), tables=tables)
            out_path = _write_secure_atomic(target, sql_text.encode("utf-8"), use_gzip=args.gzip)
    except Exception as exc:
        print(f"ERROR: Backup failed ({type(exc).__name__}): {exc}", file=sys.stderr)
        return 1

    size_bytes = out_path.stat().st_size
    print(json.dumps({"ok": True, "backend": backend, "format": args.format, "path": str(out_path), "bytes": size_bytes}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
