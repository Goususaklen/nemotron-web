import os
import sys
import tempfile
import types
import unittest

os.environ.setdefault("AUTH_SECRET", "unit-test-secret-key-c7-v21")
os.environ.setdefault("APP_PIN", "998877")
os.environ.setdefault("C7_DB_PATH", os.path.join(tempfile.gettempdir(), "c7_v21_test.db"))

# Provide minimal stubs only when explicitly opted into (e.g., lightweight Termux shell)
_ALLOW_STUBS = os.environ.get("C7_ALLOW_STUBS", "").strip().lower() in ("1", "true", "yes")
for mod_name in ("fastapi", "fastapi.middleware", "fastapi.middleware.cors", "fastapi.middleware.gzip", "fastapi.responses", "openai", "pydantic"):
    if mod_name not in sys.modules:
        try:
            __import__(mod_name)
        except ImportError:
            if not _ALLOW_STUBS:
                raise ImportError(
                    f"Missing dependency '{mod_name}'. Install requirements.txt (or set C7_ALLOW_STUBS=1 for local Termux stub runs)."
                )
            stub = types.ModuleType(mod_name)
            if mod_name == "fastapi":
                class _FastAPI:
                    def __init__(self, *a, **kw): pass
                    def add_middleware(self, *a, **kw): pass
                    def middleware(self, *a, **kw): return lambda fn: fn
                    def get(self, *a, **kw): return lambda fn: fn
                    def post(self, *a, **kw): return lambda fn: fn
                    def delete(self, *a, **kw): return lambda fn: fn
                    def head(self, *a, **kw): return lambda fn: fn
                    def api_route(self, *a, **kw): return lambda fn: fn
                class _HTTPException(Exception):
                    def __init__(self, status_code=400, detail=""): self.status_code = status_code; self.detail = detail
                stub.BackgroundTasks = object
                stub.FastAPI = _FastAPI
                stub.File = lambda *a, **kw: None
                stub.Header = lambda *a, **kw: ""
                stub.HTTPException = _HTTPException
                stub.Request = object
                stub.UploadFile = object
            elif mod_name == "fastapi.middleware":
                stub.__path__ = []
            elif mod_name == "fastapi.middleware.cors":
                stub.CORSMiddleware = object
            elif mod_name == "fastapi.middleware.gzip":
                stub.GZipMiddleware = object
            elif mod_name == "fastapi.responses":
                stub.FileResponse = object
                stub.StreamingResponse = object
            elif mod_name == "openai":
                stub.AsyncOpenAI = object
                stub.OpenAI = object
            elif mod_name == "pydantic":
                stub.BaseModel = object
            sys.modules[mod_name] = stub

import main
import sandbox_service


class TestC7SecurityAndAuth(unittest.TestCase):
    def test_encryption_roundtrip_and_tamper_detection(self):
        secret_msg = "Gousu-Lab API Token 12345"
        cipher = main.encrypt_field(secret_msg)
        self.assertTrue(cipher.startswith("enc:v1:"))
        self.assertEqual(main.decrypt_field(cipher), secret_msg)
        tampered = cipher[:-4] + "AAAA"
        self.assertEqual(main.decrypt_field(tampered), "")

    def test_jwt_token_validation(self):
        tok = main.make_token(42, "abc123hash", "owner")
        claims = main.verify_token("Bearer " + tok)
        self.assertIsNotNone(claims)
        self.assertEqual(claims["uid"], 42)
        self.assertEqual(claims["role"], "owner")
        self.assertIsNone(main.verify_token("Bearer " + tok + "tamper"))

    def test_caller_tier_pin_and_guest_fallback(self):
        self.assertEqual(main.get_caller_tier("998877", "", "test_ip_1"), "owner")
        self.assertEqual(main.get_caller_tier("wrong", "", "test_ip_2"), "guest")


class TestC7SandboxIsolation(unittest.TestCase):
    def test_ast_blocks_direct_and_indirect_env_leaks(self):
        safe1, msgs1 = sandbox_service.static_security_scan({"a.py": "import os\nprint(os.environ)\n"})
        self.assertFalse(safe1)
        self.assertIn("os.environ", msgs1[0])

        safe2, msgs2 = sandbox_service.static_security_scan({"b.py": "from os import environ\nprint(environ)\n"})
        self.assertFalse(safe2)
        self.assertIn("environ", msgs2[0])

        safe3, msgs3 = sandbox_service.static_security_scan({"c.py": "open('../c7_users.db')\n"})
        self.assertFalse(safe3)
        self.assertIn("restricted path", msgs3[0])

    def test_isolated_execution_unit_tests_and_artifacts(self):
        files = {
            "calc.py": (
                "def add(a, b):\n"
                "    return a + b\n\n"
                "with open('summary.csv', 'w') as f:\n"
                "    f.write('a,b,sum\\n2,3,5\\n')\n"
                "print('SUM:', add(2, 3))\n"
            ),
            "test_calc.py": (
                "import unittest\n"
                "from calc import add\n"
                "class T(unittest.TestCase):\n"
                "    def test_add(self):\n"
                "        self.assertEqual(add(2, 3), 5)\n"
            ),
        }
        res = sandbox_service.execute_build_and_test("calc.py", files, run_tests=True)
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["tests"]["passed"], 1)
        self.assertEqual(res["tests"]["failed"], 0)
        self.assertIn("SUM: 5", res["output"])
        self.assertTrue(any(a["filename"] == "summary.csv" for a in res["artifacts"]))

    def test_structured_error_diagnosis(self):
        files = {"buggy.py": "x = 10 / 0\n"}
        res = sandbox_service.execute_build_and_test("buggy.py", files, run_tests=False)
        self.assertFalse(res["ok"])
        self.assertEqual(res["diagnosis"]["error_type"], "ZeroDivisionError")
        self.assertEqual(res["diagnosis"]["line"], 1)


class TestC7SmartRouterAndDiff(unittest.TestCase):
    def test_smart_router_intent_and_circuit_breaker(self):
        mode1, _ = main.classify_and_route("vibe", [{"role": "user", "content": "Create a 5-slide PPT on space"}], False, False, {})
        self.assertEqual(mode1, "builder")

        mode2, _ = main.classify_and_route("vibe", [{"role": "user", "content": "Derive the kinematics equation step by step"}], False, False, {})
        self.assertEqual(mode2, "think")

        mode3, _ = main.classify_and_route("builder", [{"role": "user", "content": "Build app"}], False, True, {})
        self.assertEqual(mode3, "lite")

        main.mark_provider_unhealthy("test-dead-model", 60)
        self.assertFalse(main.is_provider_healthy("test-dead-model"))

    def test_workspace_diff(self):
        diff = sandbox_service.compute_workspace_diff(
            {"app.py": "print('v1')\n"},
            {"app.py": "print('v2')\n", "new.py": "x = 1\n"},
        )
        self.assertEqual(diff["changed_files"], 2)
        self.assertEqual(diff["added"], 2)
        self.assertEqual(diff["removed"], 1)


class TestC7LatencyAndTimeoutHelpers(unittest.TestCase):
    def test_provider_timeout_and_http2_probe(self):
        from unittest import mock

        # Fallback path when no httpx/httpx2 module is loaded
        with mock.patch.object(main, "httpx", None):
            self.assertEqual(main.make_provider_timeout(12.0), 12.0)
            self.assertFalse(main._http2_supported())

        # Structured Timeout path when httpx/httpx2 is available
        class _FakeTimeout:
            def __init__(self, connect, read, write, pool):
                self.connect = connect
                self.read = read
                self.write = write
                self.pool = pool

        fake_httpx = types.SimpleNamespace(Timeout=_FakeTimeout)
        with mock.patch.object(main, "httpx", fake_httpx):
            t = main.make_provider_timeout(12.0, connect_timeout=4.0)
            self.assertEqual(t.read, 12.0)
            self.assertEqual(t.connect, 4.0)
            self.assertEqual(t.write, 8.0)
            self.assertEqual(t.pool, 3.0)
            with mock.patch.object(main.importlib.util, "find_spec", return_value=object()):
                self.assertTrue(main._http2_supported())
            with mock.patch.object(main.importlib.util, "find_spec", return_value=None):
                self.assertFalse(main._http2_supported())

        # Real installed httpx/httpx2 contract check (active in CI)
        if main.httpx is not None:
            real_t = main.make_provider_timeout(12.0)
            self.assertEqual(real_t.read, 12.0)
            self.assertEqual(real_t.connect, 3.5)
            self.assertEqual(real_t.write, 8.0)
            self.assertEqual(real_t.pool, 3.0)

        self.assertEqual(main._build_turso_payload("SELECT 1", (42,))["requests"][0]["stmt"]["args"][0]["type"], "integer")


class TestC7Mission002Hardening(unittest.TestCase):
    def test_cors_origins_never_returns_wildcard(self):
        from unittest import mock

        with mock.patch.dict(os.environ, {"CORS_ORIGINS": "*"}, clear=False):
            origins = main._parse_cors_origins()
            self.assertNotIn("*", origins)
            self.assertIn("https://nemotron-web.onrender.com", origins)

        with mock.patch.dict(os.environ, {"CORS_ORIGINS": "https://app.example.com, *"}, clear=False):
            self.assertEqual(main._parse_cors_origins(), ["https://app.example.com"])

    def test_ssrf_node_url_guard(self):
        for bad in (
            "http://127.0.0.1:8000",
            "http://localhost:8080",
            "http://169.254.169.254/latest/meta-data",
            "http://100.64.0.1:8080",
            "http://[::1]:8080",
            "ftp://example.com",
            "http://user:pass@192.168.1.10",
        ):
            with self.assertRaises(main.HTTPException):
                main._validate_node_url(bad, resolve_dns=False)

        self.assertEqual(main._validate_node_url("http://192.168.1.50:8080/", resolve_dns=False), "http://192.168.1.50:8080")
        self.assertEqual(main._validate_node_url("https://esp32.example.com/", resolve_dns=False), "https://esp32.example.com")

    def test_sandbox_hard_blocks_restricted_calls_and_host_pip(self):
        safe, msgs = sandbox_service.static_security_scan({"evil.py": "import os\nos.system('id')\n"})
        self.assertFalse(safe)
        self.assertIn("os.system", msgs[0])

        res = sandbox_service.execute_build_and_test(
            "app.py",
            {"app.py": "import fake_untrusted_pkg\n", "requirements.txt": "fake_untrusted_pkg\n"},
            run_tests=False,
        )
        self.assertFalse(res["ok"])
        self.assertIn("disabled on the host container", res["output"])

    def test_diagnose_traceback_reports_actual_failing_file(self):
        tb = (
            'Traceback (most recent call last):\n'
            '  File "/tmp/c7_iso_x/app.py", line 1, in <module>\n'
            '    import utils\n'
            '  File "/tmp/c7_iso_x/utils.py", line 2, in boom\n'
            '    return 1 / 0\n'
            'ZeroDivisionError: division by zero\n'
        )
        diag = sandbox_service.diagnose_traceback(
            tb,
            {"app.py": "import utils\n", "utils.py": "def boom():\n    return 1 / 0\n"},
        )
        self.assertEqual(diag["file"], "utils.py")
        self.assertEqual(diag["line"], 2)

    def test_verification_engine_rejects_path_traversal_keys(self):
        import verification_engine as ve

        engine = ve.IndependentVerificationEngine(timeout_sec=5.0)
        for bad_key in ("../escape.py", "/tmp/abs.py", "a/../../b.py"):
            report = engine.verify({bad_key: "print('x')\n"})
            self.assertEqual(report.verification_status, "UNVERIFIED")
            self.assertFalse(report.static_analysis_ok)


class TestC7AuthSecretMigration(unittest.TestCase):
    def test_prod_rejects_missing_auth_secret_without_app_pin_fallback(self):
        from unittest import mock

        with mock.patch.dict(
            os.environ,
            {"RENDER": "true", "APP_PIN": "998877", "NVIDIA_API_KEY": "nvapi-fake", "AUTH_SECRET": ""},
            clear=False,
        ):
            with self.assertRaises(RuntimeError):
                main._resolve_auth_secrets()

        with mock.patch.dict(
            os.environ,
            {"RENDER": "true", "AUTH_SECRET": "too-short"},
            clear=False,
        ):
            with self.assertRaises(RuntimeError):
                main._resolve_auth_secrets()

    def test_dual_read_decrypt_and_token_transition(self):
        from unittest import mock

        old_secret = "old-pin-or-secret-value"
        new_secret = "new-strong-random-auth-secret-32-plus-bytes!"
        dek = "test-dek"
        old_key = main.hashlib.sha256(dek.encode() + old_secret.encode()).digest()
        new_key = main.hashlib.sha256(dek.encode() + new_secret.encode()).digest()

        legacy_cipher = main._encrypt_with_key("legacy-user@example.com", old_key)
        with mock.patch.object(main, "AUTH_SECRET", new_secret.encode()), \
             mock.patch.object(main, "PREV_AUTH_SECRET", old_secret.encode()), \
             mock.patch.object(main, "ENC_MASTER_KEY", new_key), \
             mock.patch.object(main, "PREV_ENC_MASTER_KEY", old_key):
            self.assertEqual(main.decrypt_field(legacy_cipher), "legacy-user@example.com")
            self.assertEqual(len(main.blind_index_candidates("legacy-user@example.com")), 2)

            # Legacy token signed with PREV_AUTH_SECRET verifies during transition
            import base64, hashlib, hmac, json, time
            payload = json.dumps({"uid": 7, "eh": "h", "role": "member", "iat": int(time.time()), "exp": int(time.time()) + 300}).encode()
            b64 = base64.urlsafe_b64encode(payload).decode().rstrip("=")
            sig = hmac.new(old_secret.encode(), b64.encode(), hashlib.sha256).hexdigest()
            self.assertEqual(main.verify_token(f"Bearer {b64}.{sig}")["uid"], 7)

    def test_migration_dry_run_apply_and_rollback(self):
        import sqlite3
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))
        import migrate_auth_secret as mig

        old_secret = "legacy-app-pin-1234"
        new_secret = "dedicated-auth-secret-0123456789abcdef-strong"
        dek = "unit-dek"
        old_key = mig.derive_master_key(dek, old_secret)
        new_key = mig.derive_master_key(dek, new_secret)

        with tempfile.TemporaryDirectory() as td:
            db_path = os.path.join(td, "users.db")
            conn = sqlite3.connect(db_path)
            conn.execute(
                "CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, email TEXT, email_hash TEXT, history_json TEXT, files_json TEXT, memory_text TEXT)"
            )
            conn.execute(
                "INSERT INTO users (name, email, email_hash, history_json, files_json, memory_text) VALUES (?, ?, ?, ?, ?, ?)",
                (
                    mig.encrypt_v1("Alice", old_key),
                    mig.encrypt_v1("alice@example.com", old_key),
                    mig.blind_index("alice@example.com", old_key),
                    mig.encrypt_v1('[{"role":"user","content":"hi"}]', old_key),
                    mig.encrypt_v1('{"main.py":"print(1)"}', old_key),
                    mig.encrypt_v1("prefers concise answers", old_key),
                ),
            )
            conn.commit()
            conn.close()

            q, close = mig._open_sqlite_runner(mig.Path(db_path))
            try:
                dry = mig.run_migration(q, old_secret, new_secret, dek, mode="dry-run")
                self.assertEqual(dry["ready_to_migrate"], 1)
                self.assertEqual(dry["migrated"], 0)

                applied = mig.run_migration(q, old_secret, new_secret, dek, mode="apply")
                self.assertEqual(applied["migrated"], 1)
                row = q("SELECT email, email_hash FROM users WHERE id = 1", ())[0]
                self.assertEqual(mig.decrypt_v1(row[0], new_key), "alice@example.com")
                self.assertEqual(row[1], mig.blind_index("alice@example.com", new_key))
                self.assertIsNone(mig.decrypt_v1(row[0], old_key))

                # Rollback restores exact readability under old_secret
                rolled = mig.run_migration(q, old_secret, new_secret, dek, mode="rollback")
                self.assertEqual(rolled["migrated"], 1)
                row2 = q("SELECT email, email_hash FROM users WHERE id = 1", ())[0]
                self.assertEqual(mig.decrypt_v1(row2[0], old_key), "alice@example.com")
                self.assertEqual(row2[1], mig.blind_index("alice@example.com", old_key))
            finally:
                close()

    def test_frontend_auth_headers_wired_for_protected_routes(self):
        html_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "index.html")
        with open(html_path, encoding="utf-8") as fh:
            html = fh.read()
        self.assertIn("function buildAuthHeaders(", html)
        self.assertIn('fetch("/reverse-inspect", { method: "POST", headers: buildAuthHeaders(false)', html)
        self.assertIn('fetch("/nodes", { headers: buildAuthHeaders(false) })', html)
        self.assertIn('fetch("/github/pull", {\n          method: "POST",\n          headers: buildAuthHeaders(true)', html)
        self.assertIn('fetch("/verify", {\n          method: "POST",\n          headers: buildAuthHeaders(true)', html)


if __name__ == "__main__":
    unittest.main()
