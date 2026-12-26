import ast
import gzip
import hashlib
import hmac
import importlib.util
import io
import json
import os
import sqlite3
import stat
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("AUTH_SECRET", "unit-test-secret-key-c7-v21-hardening-32chars")
os.environ.setdefault("APP_PIN", "998877")
os.environ.setdefault("C7_DB_PATH", os.path.join(tempfile.gettempdir(), "c7_hardening_test.db"))

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient

import main
import sandbox_service


def _load_backup_module():
    spec = importlib.util.spec_from_file_location("backup_db", str(ROOT / "scripts" / "backup_db.py"))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_otp(email: str, code: str = "123456") -> str:
    e_hash = main.blind_index(email)
    digest = hmac.new(main.ENC_MASTER_KEY, f"{e_hash}:{code}".encode("utf-8"), hashlib.sha256).hexdigest()
    with main._OTP_LOCK:
        main.OTP_STORE[e_hash] = {"digest": digest, "expires": time.time() + 300, "attempts": 0}
    return code


class TestC7HardeningIntegration(unittest.TestCase):
    def setUp(self):
        self._tmp_dir = tempfile.TemporaryDirectory(prefix="c7_hard_test_")
        self._orig_db_path = main.DB_PATH
        main.DB_PATH = os.path.join(self._tmp_dir.name, "test_users.db")
        main._AUTH_DB_READY_BACKENDS.clear()
        main._THREADS_TABLE_READY_BACKENDS.clear()
        main._SQLITE_WAL_READY_PATHS.clear()
        main._AUTH_DB_INIT_RETRY_AT.clear()
        main.RATE_BUCKET.clear()
        main.OTP_STORE.clear()
        main.PROVIDER_COOLDOWNS.clear()
        main.PROVIDER_CIRCUIT_STATE.clear()
        main.LATENCY_TRACKER.reset()
        main.init_auth_db()
        self.client = TestClient(main.app)

    def tearDown(self):
        main.DB_PATH = self._orig_db_path
        main.RATE_BUCKET.clear()
        main.OTP_STORE.clear()
        main.PROVIDER_COOLDOWNS.clear()
        main.PROVIDER_CIRCUIT_STATE.clear()
        main.LATENCY_TRACKER.reset()
        self._tmp_dir.cleanup()

    def _sign_in(self, email: str, name: str = "Tester") -> dict:
        code = _seed_otp(email)
        res = self.client.post("/auth/verify-otp", json={"email": email, "otp": code, "name": name})
        self.assertEqual(res.status_code, 200, res.text)
        return res.json()

    def test_run_without_confirmed_blocked_and_with_confirmed_succeeds(self):
        member_tok = main.make_token(101, main.blind_index("dev@example.com"), "member")
        headers = {"Authorization": f"Bearer {member_tok}"}
        marker_file = os.path.join(self._tmp_dir.name, "must_not_exist.txt")

        # (a) Missing confirmed, confirmed=False -> blocked by confirmation-guard
        for payload in (
            {"filename": "main.py", "files": {"main.py": f"open({marker_file!r}, 'w').write('x')\nprint('BAD')\n"}},
            {"filename": "main.py", "files": {"main.py": "print('BAD')\n"}, "confirmed": False},
        ):
            r = self.client.post("/run", json=payload, headers=headers)
            self.assertEqual(r.status_code, 200)
            body = r.json()
            self.assertFalse(body["ok"])
            self.assertEqual(body["isolation"], "confirmation-guard")
            self.assertTrue(body["confirmation_required"])
            self.assertNotIn("BAD", body["output"])
            self.assertFalse(os.path.exists(marker_file))

        # (b) confirmed=True -> executes and splits stdout/stderr + exit_code
        r_ok = self.client.post(
            "/run",
            json={
                "filename": "main.py",
                "files": {"main.py": "import sys\nprint('HELLO_STDOUT')\nprint('HELLO_STDERR', file=sys.stderr)\n"},
                "confirmed": True,
            },
            headers=headers,
        )
        self.assertEqual(r_ok.status_code, 200)
        ok_body = r_ok.json()
        self.assertTrue(ok_body["ok"])
        self.assertEqual(ok_body["exit_code"], 0)
        self.assertIn("HELLO_STDOUT", ok_body["stdout"])
        self.assertIn("HELLO_STDERR", ok_body["stderr"])

        # Non-zero exit code reported cleanly
        r_fail = self.client.post(
            "/run",
            json={
                "filename": "main.py",
                "files": {"main.py": "import sys\nprint('OUT')\nprint('ERR_MSG', file=sys.stderr)\nsys.exit(3)\n"},
                "confirmed": True,
            },
            headers=headers,
        )
        self.assertEqual(r_fail.status_code, 200)
        fail_body = r_fail.json()
        self.assertFalse(fail_body["ok"])
        self.assertEqual(fail_body["exit_code"], 3)
        self.assertIn("OUT", fail_body["stdout"])
        self.assertIn("ERR_MSG", fail_body["stderr"])

    def test_frontend_build_and_test_sends_confirmed_and_renders_streams(self):
        html = (ROOT / "index.html").read_text(encoding="utf-8")
        self.assertIn('body: JSON.stringify({ filename: activeFile, files, confirmed: true })', html)
        self.assertIn("data.exit_code", html)
        self.assertIn("--- stdout", html)
        self.assertIn("--- stderr", html)
        self.assertIn("CONFIRMATION REQUIRED", html)

    def test_argon2id_password_and_legacy_pbkdf2_compat(self):
        hashed, salt = main.hash_password("super-secret-pin-42")
        self.assertTrue(hashed.startswith("$argon2id$"))
        self.assertEqual(salt, "argon2id")
        self.assertTrue(main.verify_password("super-secret-pin-42", hashed, salt))
        self.assertFalse(main.verify_password("wrong-pin", hashed, salt))
        self.assertFalse(main.password_needs_rehash(hashed))

        # Backward-compatible legacy PBKDF2-SHA256 verification
        legacy_salt = os.urandom(16).hex()
        legacy_hash, _ = main.hash_password("legacy-pw-123", salt_hex=legacy_salt)
        self.assertFalse(legacy_hash.startswith("$argon2"))
        self.assertTrue(main.verify_password("legacy-pw-123", legacy_hash, legacy_salt))
        self.assertFalse(main.verify_password("bad-pw", legacy_hash, legacy_salt))
        self.assertTrue(main.password_needs_rehash(legacy_hash))

        # Malformed / empty hash fails closed
        self.assertFalse(main.verify_password("x", "", ""))
        self.assertFalse(main.verify_password("x", "$argon2id$bad", ""))

        # APP_PIN_HASH with Argon2id
        with mock.patch.dict(os.environ, {"APP_PIN_HASH": hashed, "APP_PIN": ""}, clear=False):
            self.assertTrue(main.verify_app_pin("super-secret-pin-42"))
            self.assertFalse(main.verify_app_pin("998877"))

    def test_rbac_owner_email_separation_and_stale_role_revocation(self):
        owner_email = "owner@gousu.lab"
        member_email = "member@example.com"

        with mock.patch.dict(os.environ, {"OWNER_EMAIL": owner_email, "APP_PIN": ""}, clear=False):
            # Seed a member row with a stale 'owner' role in DB to confirm downgrade
            stale_eh = main.blind_index(member_email)
            pw, salt = main.hash_password("rand")
            main.db_query(
                "INSERT INTO users (name, email, email_hash, pw_hash, salt, role, history_json, files_json, memory_text, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    main.encrypt_field("Stale"),
                    main.encrypt_field(member_email),
                    stale_eh,
                    pw,
                    salt,
                    "owner",
                    main.encrypt_field("[]"),
                    main.encrypt_field("{}"),
                    main.encrypt_field(""),
                    time.time(),
                ),
            )

            member_login = self._sign_in(member_email)
            self.assertEqual(member_login["user"]["role"], "member")
            member_hdr = {"Authorization": f"Bearer {member_login['token']}"}

            owner_login = self._sign_in(owner_email)
            self.assertEqual(owner_login["user"]["role"], "owner")
            owner_hdr = {"Authorization": f"Bearer {owner_login['token']}"}

            # Privileged owner endpoints reject guest & member with 403 and allow owner with 200
            guest_client = TestClient(main.app)
            for path in ("/nodes", "/debug/providers", "/metrics"):
                self.assertEqual(guest_client.get(path).status_code, 403, f"guest should get 403 on {path}")
                self.assertEqual(guest_client.get(path, headers=member_hdr).status_code, 403, f"member should get 403 on {path}")
                self.assertEqual(guest_client.get(path, headers=owner_hdr).status_code, 200, f"owner should get 200 on {path}")

            # Forged owner role token whose email_hash doesn't match OWNER_EMAIL is downgraded to member
            spoof_tok = main.make_token(999, main.blind_index("not-owner@example.com"), "owner")
            self.assertEqual(guest_client.get("/metrics", headers={"Authorization": f"Bearer {spoof_tok}"}).status_code, 403)

            # /github/push requires owner
            gh_payload = {"repo": "a/b", "branch": "main", "token": "t", "commit_message": "m", "files": {"a.py": "1"}}
            self.assertEqual(guest_client.post("/github/push", json=gh_payload, headers=member_hdr).status_code, 403)

            # Guest gets 401 on signed-in sandbox routes
            self.assertEqual(guest_client.post("/run", json={"filename": "a.py", "files": {"a.py": "x=1"}}).status_code, 401)

    def test_session_cookie_flags_prod_and_nonprod_and_logout(self):
        email = "cookie-user@example.com"
        code = _seed_otp(email)

        # Non-production: HttpOnly, SameSite=lax, no Secure flag
        with mock.patch.dict(os.environ, {"C7_ENV": "development", "RENDER": ""}, clear=False):
            r_dev = self.client.post("/auth/verify-otp", json={"email": email, "otp": code})
            self.assertEqual(r_dev.status_code, 200)
            sc_dev = r_dev.headers.get("set-cookie", "")
            self.assertIn("c7_session=", sc_dev)
            self.assertIn("HttpOnly", sc_dev)
            self.assertIn("samesite=lax", sc_dev.lower())
            self.assertNotIn("; Secure", sc_dev)

            # Cookie auth works on /auth/me without Authorization header
            cookie_client = TestClient(main.app)
            cookie_client.cookies.set("c7_session", r_dev.json()["token"])
            me_res = cookie_client.get("/auth/me")
            self.assertEqual(me_res.status_code, 200)
            self.assertEqual(me_res.json()["user"]["email"], email)

        # Production: Secure flag REQUIRED + HSTS header
        code2 = _seed_otp(email)
        with mock.patch.dict(os.environ, {"C7_ENV": "production"}, clear=False):
            r_prod = self.client.post("/auth/verify-otp", json={"email": email, "otp": code2})
            self.assertEqual(r_prod.status_code, 200)
            sc_prod = r_prod.headers.get("set-cookie", "")
            self.assertIn("HttpOnly", sc_prod)
            self.assertIn("samesite=lax", sc_prod.lower())
            self.assertIn("Secure", sc_prod)
            self.assertIn("strict-transport-security", {k.lower() for k in r_prod.headers.keys()})

            r_logout = self.client.post("/auth/logout")
            self.assertEqual(r_logout.status_code, 200)
            sc_out = r_logout.headers.get("set-cookie", "")
            self.assertIn("c7_session=", sc_out)
            self.assertIn("Max-Age=0", sc_out)

    def test_rate_limiting_auth_chat_and_sandbox(self):
        # Auth rate limit (verify_ip max=15/300s) -> hits 429 with Retry-After
        hit_429 = False
        for _ in range(18):
            r = self.client.post("/auth/verify-otp", json={"email": "rl@example.com", "otp": "000000"})
            if r.status_code == 429:
                hit_429 = True
                self.assertIn("retry-after", {k.lower() for k in r.headers.keys()})
                break
        self.assertTrue(hit_429, "Expected 429 on /auth/verify-otp")

        # Sandbox per-user rate limit (max=20/60s)
        main.RATE_BUCKET.clear()
        tok = main.make_token(77, main.blind_index("sb@example.com"), "member")
        headers = {"Authorization": f"Bearer {tok}"}
        sandbox_429 = False
        for idx in range(25):
            r = self.client.post(
                "/run",
                json={"filename": "a.py", "files": {"a.py": "print(1)\n"}, "confirmed": False},
                headers={**headers, "X-Forwarded-For": f"10.0.0.{idx + 1}"},
            )
            if r.status_code == 429:
                sandbox_429 = True
                self.assertIn("retry-after", {k.lower() for k in r.headers.keys()})
                break
        self.assertTrue(sandbox_429, "Expected per-user 429 on /run even across different IPs")

        # Guest chat rate limit (max=6/600s)
        main.RATE_BUCKET.clear()
        chat_429 = False
        with mock.patch.dict(os.environ, {"NVIDIA_API_KEY": "fake"}, clear=False):
            for _ in range(8):
                r = self.client.post("/chat", json={"messages": []})
                if r.status_code == 429:
                    chat_429 = True
                    self.assertIn("retry-after", {k.lower() for k in r.headers.keys()})
                    break
        self.assertTrue(chat_429, "Expected 429 on guest /chat")

    def test_parameterized_sql_audit(self):
        tree = ast.parse((ROOT / "main.py").read_text(encoding="utf-8"), filename="main.py")
        db_funcs = {"db_query", "async_db_query", "_sqlite_query", "_c7_threads_db_async"}
        checked = 0
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = node.func.id if isinstance(node.func, ast.Name) else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
            if name not in db_funcs or not node.args:
                continue
            sql_arg = node.args[0]
            # Allowed: string literal constant or module schema constant Name
            self.assertIsInstance(
                sql_arg,
                (ast.Constant, ast.Name),
                f"Non-parameterized SQL expression passed to {name}() at line {node.lineno}",
            )
            if isinstance(sql_arg, ast.Constant) and isinstance(sql_arg.value, str):
                self.assertNotIn("%s", sql_arg.value)
            checked += 1
        self.assertGreaterEqual(checked, 10)

    def test_health_metrics_p95_latency_and_json_logging(self):
        log_buf = io.StringIO()
        handler = main.logging.StreamHandler(log_buf)
        handler.setFormatter(main._JsonLogFormatter())
        main.C7_LOGGER.addHandler(handler)
        try:
            for _ in range(5):
                r = self.client.get("/health")
                self.assertEqual(r.status_code, 200)
                self.assertIn("x-response-time-ms", {k.lower() for k in r.headers.keys()})
            health_body = self.client.get("/health").json()
            self.assertIn("latency", health_body)
            self.assertGreaterEqual(health_body["latency"]["count"], 5)
            self.assertGreaterEqual(health_body["latency"]["p95_ms"], 0.0)

            owner_hdr = {"X-App-Pin": "998877"}
            metrics = self.client.get("/metrics", headers=owner_hdr)
            self.assertEqual(metrics.status_code, 200)
            m_body = metrics.json()
            self.assertIn("/health", m_body["latency"]["routes"])
            self.assertIn("circuit_breakers", m_body)

            lines = [ln for ln in log_buf.getvalue().splitlines() if ln.strip()]
            self.assertTrue(lines, "Expected structured JSON log entries")
            parsed = json.loads(lines[-1])
            self.assertIn("ts", parsed)
            self.assertIn("level", parsed)
            self.assertIn("event", parsed)
        finally:
            main.C7_LOGGER.removeHandler(handler)

    def test_circuit_breaker_cooldown_policy_and_healthy_reset(self):
        model = "nvidia/nemotron-3-ultra-550b-a55b"
        main.mark_provider_unhealthy(model, 50, reason="HTTP 503")
        self.assertFalse(main.is_provider_healthy(model))
        status = main.get_provider_circuit_status()
        self.assertEqual(status[model]["state"], "open")
        self.assertEqual(status[model]["provider"], "nvidia")
        self.assertEqual(status[model]["failures"], 1)
        self.assertGreater(status[model]["cooldown_remaining_sec"], 0)

        main.mark_provider_healthy(model)
        self.assertTrue(main.is_provider_healthy(model))
        status2 = main.get_provider_circuit_status()
        self.assertEqual(status2[model]["state"], "closed")
        self.assertEqual(status2[model]["failures"], 0)

        # Provider cooldown classification honors model_id
        self.assertEqual(main._provider_cooldown_for_error(TimeoutError("t"), "groq/compound-mini"), main.PROVIDER_COOLDOWN_POLICY["groq"]["timeout"])
        self.assertEqual(main._provider_cooldown_for_error(TimeoutError("t"), "nvidia/nemotron-3-ultra-550b-a55b"), main.PROVIDER_COOLDOWN_POLICY["nvidia"]["timeout"])
        self.assertEqual(main._provider_cooldown_for_error(TimeoutError("t"), "sonar"), main.PROVIDER_COOLDOWN_POLICY["perplexity"]["timeout"])
        self.assertEqual(main._infer_provider_name("sonar"), "perplexity")
        with mock.patch.dict(os.environ, {"PERPLEXITY_MODEL": "sonar-reasoning-pro"}, clear=False):
            self.assertEqual(main._infer_provider_name("sonar-reasoning-pro"), "perplexity")
        self.assertNotIn("pplx-SECRETKEYVALUE123456", main._sanitize_provider_error(RuntimeError("bad key pplx-SECRETKEYVALUE123456")))

    def test_backup_db_script_sqlite_and_turso_dump(self):
        backup_db = _load_backup_module()
        src_db = Path(self._tmp_dir.name) / "source.db"
        conn = sqlite3.connect(str(src_db))
        conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
        conn.execute("INSERT INTO users (id, name) VALUES (?, ?)", (1, "Alice's Lab"))
        conn.commit()
        conn.close()

        # SQL dump (gzipped) with 0600 permissions
        sql_out = Path(self._tmp_dir.name) / "dump.sql"
        rc = backup_db.main(["--db-path", str(src_db), "--output", str(sql_out), "--format", "sql", "--gzip"])
        self.assertEqual(rc, 0)
        gz_path = Path(str(sql_out) + ".gz")
        self.assertTrue(gz_path.is_file())
        self.assertEqual(stat.S_IMODE(gz_path.stat().st_mode), 0o600)
        decompressed = gzip.decompress(gz_path.read_bytes()).decode("utf-8")
        self.assertIn("CREATE TABLE users", decompressed)
        self.assertIn("Alice''s Lab", decompressed)

        # Binary SQLite online backup
        bin_out = Path(self._tmp_dir.name) / "backup.db"
        rc_bin = backup_db.main(["--db-path", str(src_db), "--output", str(bin_out), "--format", "sqlite"])
        self.assertEqual(rc_bin, 0)
        self.assertTrue(bin_out.is_file())
        self.assertEqual(stat.S_IMODE(bin_out.stat().st_mode), 0o600)
        chk = sqlite3.connect(str(bin_out))
        try:
            self.assertEqual(chk.execute("SELECT name FROM users WHERE id = 1").fetchone()[0], "Alice's Lab")
        finally:
            chk.close()

        # Turso dump with mocked HTTP response
        def _fake_turso(url, token, sql, params=(), timeout=15.0):
            if "sqlite_master" in sql:
                return {"rows": [[{"type": "text", "value": "users"}, {"type": "text", "value": "CREATE TABLE users (id INTEGER, name TEXT)"}]]}
            return {
                "cols": [{"name": "id"}, {"name": "name"}],
                "rows": [[{"type": "integer", "value": "7"}, {"type": "text", "value": "Bob"}]],
            }

        with mock.patch.object(backup_db, "_turso_exec", side_effect=_fake_turso):
            turso_sql = backup_db.dump_turso_sql("libsql://example.turso.io", "secret-tok")
        self.assertIn("CREATE TABLE users", turso_sql)
        self.assertIn("INSERT INTO \"users\" (\"id\", \"name\") VALUES (7, 'Bob');", turso_sql)


if __name__ == "__main__":
    unittest.main()
