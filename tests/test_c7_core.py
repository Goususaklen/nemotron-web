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
                class _HeaderDefault:
                    pass
                stub.BackgroundTasks = object
                stub.FastAPI = _FastAPI
                stub.File = lambda *a, **kw: None
                stub.Header = lambda *a, **kw: _HeaderDefault()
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
        res = sandbox_service.execute_build_and_test("calc.py", files, run_tests=True, confirmed=True)
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["tests"]["passed"], 1)
        self.assertEqual(res["tests"]["failed"], 0)
        self.assertIn("SUM: 5", res["output"])
        self.assertTrue(any(a["filename"] == "summary.csv" for a in res["artifacts"]))

    def test_structured_error_diagnosis(self):
        files = {"buggy.py": "x = 10 / 0\n"}
        res = sandbox_service.execute_build_and_test("buggy.py", files, run_tests=False, confirmed=True)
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
            confirmed=True,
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


class _FakeReq:
    def __init__(self, headers=None, client_ip="127.0.0.10", json_body=None, raw_exc=None):
        self.headers = {k.lower(): v for k, v in (headers or {}).items()}
        self.client = types.SimpleNamespace(host=client_ip)
        self._json_body = json_body
        self._raw_exc = raw_exc

    async def json(self):
        if self._raw_exc is not None:
            raise self._raw_exc
        return self._json_body


class _FakeBgTasks:
    def __init__(self):
        self.tasks = []

    def add_task(self, fn, *args, **kwargs):
        self.tasks.append((fn, args, kwargs))


class _FakeStreamResp:
    def __init__(self, body_iterator, media_type=None, headers=None):
        self.body_iterator = body_iterator
        self.media_type = media_type
        self.headers = headers or {}


class _FakeChunkStream:
    def __init__(self, items, fail_after=None):
        self._items = list(items)
        self._idx = 0
        self._fail_after = fail_after
        self.closed = False

    def __aiter__(self):
        return self

    async def __anext__(self):
        if self._idx < len(self._items):
            item = self._items[self._idx]
            self._idx += 1
            return item
        if self._fail_after is not None:
            exc = self._fail_after
            self._fail_after = None
            raise exc
        raise StopAsyncIteration

    async def close(self):
        self.closed = True


def _make_chunk(content=None, reasoning=None, empty_choices=False):
    if empty_choices:
        return types.SimpleNamespace(choices=[])
    delta = types.SimpleNamespace(content=content, reasoning_content=reasoning)
    return types.SimpleNamespace(choices=[types.SimpleNamespace(delta=delta)])


def _make_chat_req(content="hello there", mode="vibe", image_b64=""):
    if main.BaseModel is object:
        return types.SimpleNamespace(
            messages=[{"role": "user", "content": content}],
            files={},
            memory="",
            nodes={},
            effort="medium",
            auto_heal=False,
            image_b64=image_b64,
            model_mode=mode,
        )
    return main.ChatRequest(
        messages=[{"role": "user", "content": content}],
        files={},
        memory="",
        nodes={},
        effort="medium",
        auto_heal=False,
        image_b64=image_b64,
        model_mode=mode,
    )


class TestC7ProviderFailoverAndGuardrails(unittest.TestCase):
    def setUp(self):
        main.PROVIDER_COOLDOWNS.clear()
        main.RATE_BUCKET.clear()

    def tearDown(self):
        main.PROVIDER_COOLDOWNS.clear()
        main.RATE_BUCKET.clear()

    def test_provider_chain_strictly_nvidia_groq_perplexity(self):
        import asyncio
        import json
        from unittest import mock

        allowed_urls = {
            "https://integrate.api.nvidia.com/v1",
            "https://api.groq.com/openai/v1",
            "https://api.perplexity.ai",
        }
        seen = []

        def fake_pool(base_url, api_key, timeout=30.0, connect_timeout=3.5):
            seen.append((base_url, api_key))

            async def _create(**kw):
                seen.append(("model", kw["model"]))
                if kw.get("stream", True):
                    return _FakeChunkStream([_make_chunk("ok")])
                return types.SimpleNamespace(choices=[types.SimpleNamespace(message=types.SimpleNamespace(content="ok"))])

            return types.SimpleNamespace(
                chat=types.SimpleNamespace(completions=types.SimpleNamespace(create=_create)),
                with_options=lambda **_: types.SimpleNamespace(
                    chat=types.SimpleNamespace(completions=types.SimpleNamespace(create=_create))
                ),
            )

        owner_tok = "Bearer " + main.make_token(1, "ownerhash", "owner")
        env = {"NVIDIA_API_KEY": "nvapi-unit", "GROQ_API_KEY": "gsk_unit", "PERPLEXITY_API_KEY": "pplx-unit1234567890"}

        async def _run():
            for mode, img in (
                ("vibe", ""),
                ("think", ""),
                ("builder", ""),
                ("lite", ""),
                ("vibe", "data:image/png;base64,AA=="),
            ):
                seen.clear()
                req_obj = _make_chat_req("Write a python script" if mode == "builder" else "Explain physics step by step", mode=mode, image_b64=img)
                resp = await main.chat(req_obj, _FakeReq(client_ip=f"10.0.0.{len(mode)}"), x_app_pin="", authorization=owner_tok)
                lines = [json.loads(line) async for line in resp.body_iterator if line.strip()]
                self.assertTrue(any(ev.get("type") == "answer" for ev in lines), (mode, lines))
                urls = [a for a, _ in seen if a != "model"]
                models = [b for a, b in seen if a == "model"]
                self.assertTrue(urls and set(urls).issubset(allowed_urls), urls)
                for m in models:
                    low = m.lower()
                    self.assertNotIn("openrouter", low)
                    self.assertNotIn("gpt-4", low)

        with mock.patch.dict(os.environ, env, clear=False), \
             mock.patch.object(main, "StreamingResponse", _FakeStreamResp), \
             mock.patch.object(main, "get_async_pooled_client", side_effect=fake_pool):
            asyncio.run(_run())

    def test_failover_on_429_5xx_and_secret_redaction(self):
        import asyncio
        import json
        from unittest import mock

        class _HttpErr(Exception):
            def __init__(self, msg, status_code, retry_after=None):
                super().__init__(msg)
                self.status_code = status_code
                headers = {"retry-after": str(retry_after)} if retry_after is not None else {}
                self.response = types.SimpleNamespace(status_code=status_code, headers=headers)

        calls = []

        def fake_pool(base_url, api_key, timeout=30.0, connect_timeout=3.5):
            def _make_client():
                async def _create(**kw):
                    model = kw["model"]
                    calls.append(model)
                    if len(calls) == 1:
                        raise _HttpErr("rate limited", 429, retry_after=30)
                    if len(calls) == 2:
                        raise _HttpErr("upstream 502 bad key nvapi-SECRETKEYVALUE1234567890", 502)
                    return _FakeChunkStream([_make_chunk("recovered!")])

                return types.SimpleNamespace(
                    chat=types.SimpleNamespace(completions=types.SimpleNamespace(create=_create)),
                    with_options=lambda **_: _make_client(),
                )

            return _make_client()

        owner_tok = "Bearer " + main.make_token(1, "ownerhash", "owner")
        env = {"NVIDIA_API_KEY": "nvapi-unit", "GROQ_API_KEY": "gsk_unit", "PERPLEXITY_API_KEY": "pplx-unit1234567890"}

        async def _run():
            req_obj = _make_chat_req("Hello friend, tell me a quick joke about robots!", mode="vibe")
            resp = await main.chat(req_obj, _FakeReq(client_ip="10.0.1.1"), x_app_pin="", authorization=owner_tok)
            return [json.loads(line) async for line in resp.body_iterator if line.strip()]

        with mock.patch.dict(os.environ, env, clear=False), \
             mock.patch.object(main, "StreamingResponse", _FakeStreamResp), \
             mock.patch.object(main, "get_async_pooled_client", side_effect=fake_pool):
            events = asyncio.run(_run())

        self.assertEqual(len(calls), 3)
        self.assertTrue(any(e["type"] == "status" and e["text"].startswith("Switching • ") for e in events))
        self.assertTrue(any(e["type"] == "answer" and e["text"] == "recovered!" for e in events))
        self.assertFalse(main.is_provider_healthy(calls[0]))
        self.assertFalse(main.is_provider_healthy(calls[1]))

        # All providers fail -> secret is redacted and long body truncated
        def all_fail_pool(base_url, api_key, timeout=30.0, connect_timeout=3.5):
            async def _create(**kw):
                raise _HttpErr("nvapi-TOPSECRET999999999999 " + ("<html>" * 60), 503)

            client = types.SimpleNamespace(
                chat=types.SimpleNamespace(completions=types.SimpleNamespace(create=_create)),
                with_options=lambda **_: client,
            )
            return client

        main.PROVIDER_COOLDOWNS.clear()
        with mock.patch.dict(os.environ, env, clear=False), \
             mock.patch.object(main, "StreamingResponse", _FakeStreamResp), \
             mock.patch.object(main, "get_async_pooled_client", side_effect=all_fail_pool):
            err_events = asyncio.run(_run())

        err_text = next(e["text"] for e in err_events if e["type"] == "error")
        self.assertNotIn("nvapi-TOPSECRET999999999999", err_text)
        self.assertIn("[REDACTED]", err_text)
        self.assertIn("...", err_text)

    def test_no_failover_after_partial_answer_and_empty_stream_fallback(self):
        import asyncio
        import json
        from unittest import mock

        calls = []

        def partial_fail_pool(base_url, api_key, timeout=30.0, connect_timeout=3.5):
            async def _create(**kw):
                calls.append(kw["model"])
                return _FakeChunkStream([_make_chunk("partial ")], fail_after=asyncio.TimeoutError("stall"))

            client = types.SimpleNamespace(
                chat=types.SimpleNamespace(completions=types.SimpleNamespace(create=_create)),
                with_options=lambda **_: client,
            )
            return client

        owner_tok = "Bearer " + main.make_token(1, "ownerhash", "owner")
        env = {"NVIDIA_API_KEY": "nvapi-unit", "GROQ_API_KEY": "gsk_unit", "PERPLEXITY_API_KEY": "pplx-unit1234567890"}

        async def _run_partial():
            req_obj = _make_chat_req("Tell me something interesting about space today.", mode="vibe")
            resp = await main.chat(req_obj, _FakeReq(client_ip="10.0.2.1"), x_app_pin="", authorization=owner_tok)
            return [json.loads(line) async for line in resp.body_iterator if line.strip()]

        with mock.patch.dict(os.environ, env, clear=False), \
             mock.patch.object(main, "StreamingResponse", _FakeStreamResp), \
             mock.patch.object(main, "get_async_pooled_client", side_effect=partial_fail_pool):
            events = asyncio.run(_run_partial())

        self.assertEqual(len(calls), 1)
        self.assertTrue(any(e["type"] == "answer" and e["text"] == "partial " for e in events))
        self.assertTrue(any(e["type"] == "error" and "Stream interrupted" in e["text"] for e in events))

        # Empty stream falls back cleanly to non-stream completion on same provider
        calls.clear()

        def empty_stream_pool(base_url, api_key, timeout=30.0, connect_timeout=3.5):
            async def _create(**kw):
                calls.append((kw["model"], kw.get("stream", True)))
                if kw.get("stream", True):
                    return _FakeChunkStream([_make_chunk(empty_choices=True)])
                return types.SimpleNamespace(
                    choices=[types.SimpleNamespace(message=types.SimpleNamespace(content="non-stream ok"))]
                )

            client = types.SimpleNamespace(
                chat=types.SimpleNamespace(completions=types.SimpleNamespace(create=_create)),
                with_options=lambda **_: client,
            )
            return client

        main.PROVIDER_COOLDOWNS.clear()
        with mock.patch.dict(os.environ, env, clear=False), \
             mock.patch.object(main, "StreamingResponse", _FakeStreamResp), \
             mock.patch.object(main, "get_async_pooled_client", side_effect=empty_stream_pool):
            events2 = asyncio.run(_run_partial())

        self.assertEqual(len(calls), 2)
        self.assertTrue(calls[0][1])
        self.assertFalse(calls[1][1])
        self.assertTrue(any(e["type"] == "answer" and e["text"] == "non-stream ok" for e in events2))

    def test_provider_cooldown_classification(self):
        import asyncio

        def _err(code, retry_after=None):
            e = RuntimeError("boom")
            e.status_code = code
            e.response = types.SimpleNamespace(
                status_code=code,
                headers={"retry-after": str(retry_after)} if retry_after is not None else {},
            )
            return e

        self.assertEqual(main._provider_cooldown_for_error(_err(429)), 60)
        self.assertEqual(main._provider_cooldown_for_error(_err(429, 5)), 15)
        self.assertEqual(main._provider_cooldown_for_error(_err(429, 999)), 180)
        self.assertEqual(main._provider_cooldown_for_error(_err(401)), 300)
        self.assertEqual(main._provider_cooldown_for_error(_err(503)), 45)
        self.assertEqual(main._provider_cooldown_for_error(asyncio.TimeoutError()), 45)


class TestC7AuthRejectionAndDbFallback(unittest.TestCase):
    def test_auth_gates_reject_missing_invalid_expired_tokens(self):
        import base64
        import hashlib
        import hmac
        import json
        import time

        # Missing / invalid / tampered tokens rejected with 401
        for bad in ("", "Bearer invalid", "Basic abc", "Bearer a.b"):
            with self.assertRaises(main.HTTPException) as ctx:
                main.require_signed_in("guest", bad, "auth_test_1")
            self.assertEqual(ctx.exception.status_code, 401)

        # Expired token rejected with 401
        payload = json.dumps({"uid": 9, "eh": "h", "role": "owner", "iat": int(time.time()) - 200, "exp": int(time.time()) - 10}).encode()
        b64 = base64.urlsafe_b64encode(payload).decode().rstrip("=")
        sig = hmac.new(main.AUTH_SECRET, b64.encode(), hashlib.sha256).hexdigest()
        with self.assertRaises(main.HTTPException) as ctx:
            main.require_signed_in("", f"Bearer {b64}.{sig}", "auth_test_2")
        self.assertEqual(ctx.exception.status_code, 401)

        # Member allowed on require_signed_in but rejected with 403 on require_owner
        member_tok = "Bearer " + main.make_token(5, "mh", "member")
        main.require_signed_in("", member_tok, "auth_test_3")
        with self.assertRaises(main.HTTPException) as ctx:
            main.require_owner("", member_tok, "auth_test_3")
        self.assertEqual(ctx.exception.status_code, 403)

    def test_auth_secret_same_previous_disables_dual_read(self):
        from unittest import mock

        same = "x" * 40
        with mock.patch.dict(os.environ, {"RENDER": "true", "AUTH_SECRET": same, "AUTH_SECRET_PREVIOUS": same}, clear=False):
            primary, prev, _, prev_master = main._resolve_auth_secrets()
            self.assertEqual(primary, same.encode("utf-8"))
            self.assertIsNone(prev)
            self.assertIsNone(prev_master)

    def test_turso_val_safe_json_and_auth_me_503_on_db_outage(self):
        from unittest import mock

        self.assertEqual(main._turso_val(True), {"type": "integer", "value": "1"})
        self.assertEqual(main._turso_val(False), {"type": "integer", "value": "0"})
        self.assertEqual(main._turso_val(1.5), {"type": "float", "value": 1.5})
        self.assertEqual(main._safe_json_loads("{bad", ["fallback"]), ["fallback"])

        tok = "Bearer " + main.make_token(12, "eh", "member")
        with mock.patch.object(main, "_ensure_auth_db_ready", return_value=None), \
             mock.patch.object(main, "db_query", side_effect=RuntimeError("turso down")):
            with self.assertRaises(main.HTTPException) as ctx:
                main.auth_me(_FakeReq(client_ip="10.1.0.1"), authorization=tok)
            self.assertEqual(ctx.exception.status_code, 503)

        # Malformed uid claim returns 401 (not 503)
        import base64, hashlib, hmac, json, time
        bad_payload = json.dumps({"uid": "not-an-int", "eh": "h", "role": "member", "iat": int(time.time()), "exp": int(time.time()) + 300}).encode()
        b64 = base64.urlsafe_b64encode(bad_payload).decode().rstrip("=")
        sig = hmac.new(main.AUTH_SECRET, b64.encode(), hashlib.sha256).hexdigest()
        with self.assertRaises(main.HTTPException) as ctx:
            main.auth_me(_FakeReq(client_ip="10.1.0.2"), authorization=f"Bearer {b64}.{sig}")
        self.assertEqual(ctx.exception.status_code, 401)

    def test_threads_sync_validation_and_sqlite_fallback(self):
        import asyncio
        from unittest import mock

        # Unauthenticated rejected
        with self.assertRaises(main.HTTPException) as ctx:
            asyncio.run(main.api_get_threads(_FakeReq()))
        self.assertEqual(ctx.exception.status_code, 401)

        tok = "Bearer " + main.make_token(77, "eh77", "member")
        auth_hdr = {"Authorization": tok}

        # Malformed / non-dict JSON rejected with 400
        with self.assertRaises(main.HTTPException) as ctx:
            asyncio.run(main.api_sync_threads(_FakeReq(auth_hdr, raw_exc=ValueError("bad json")), _FakeBgTasks()))
        self.assertEqual(ctx.exception.status_code, 400)

        with self.assertRaises(main.HTTPException) as ctx:
            asyncio.run(main.api_sync_threads(_FakeReq(auth_hdr, json_body=["not-a-dict"]), _FakeBgTasks()))
        self.assertEqual(ctx.exception.status_code, 400)

        # Non-numeric updatedAt tolerated cleanly
        bg = _FakeBgTasks()
        res = asyncio.run(main.api_sync_threads(
            _FakeReq(auth_hdr, json_body={"threads": [{"id": "t1", "title": "Hi", "updatedAt": "bad", "messages": []}]}),
            bg,
        ))
        self.assertTrue(res["ok"])
        self.assertEqual(len(bg.tasks), 1)

        # Turso outage falls back to local SQLite cache without poisoning turso ready state
        with tempfile.TemporaryDirectory() as td:
            db_file = os.path.join(td, "nested", "fallback.db")
            orig_db = main.DB_PATH
            orig_ready = set(main._THREADS_TABLE_READY_BACKENDS)
            try:
                main.DB_PATH = db_file
                main._THREADS_TABLE_READY_BACKENDS.clear()
                orig_wal = set(main._SQLITE_WAL_READY_PATHS)
                main._SQLITE_WAL_READY_PATHS.clear()

                async def _turso_down(*a, **kw):
                    raise TimeoutError("turso offline")

                with mock.patch.object(main, "_turso_configured", return_value=True), \
                     mock.patch.object(main, "async_db_query", side_effect=_turso_down):
                    asyncio.run(main._persist_threads_sync("u_77", '[{"id":"t1","title":"Cached","messages":[]}]', 1234))
                    self.assertFalse(any(b[0] == "turso" for b in main._THREADS_TABLE_READY_BACKENDS))
                    got = asyncio.run(main.api_get_threads(_FakeReq(auth_hdr)))
                    self.assertEqual(got["threads"][0]["title"], "Cached")
                    self.assertEqual(got["updated_at"], 1234)
                    self.assertTrue(got.get("degraded"))
                    # Confirm SQLite row is encrypted at rest
                    raw_row = main._sqlite_query("SELECT threads_json FROM user_threads WHERE user_key = ?", ("u_77",), fetch="one")
                    self.assertTrue(raw_row and str(raw_row[0]).startswith("enc:v1:"))
                    # Empty cache when Turso is down returns 503 instead of lying with empty 200
                    empty_tok = "Bearer " + main.make_token(88, "eh88", "member")
                    with self.assertRaises(main.HTTPException) as ctx:
                        asyncio.run(main.api_get_threads(_FakeReq({"Authorization": empty_tok})))
                    self.assertEqual(ctx.exception.status_code, 503)
            finally:
                main.DB_PATH = orig_db
                main._THREADS_TABLE_READY_BACKENDS.clear()
                main._THREADS_TABLE_READY_BACKENDS.update(orig_ready)
                main._SQLITE_WAL_READY_PATHS.clear()
                main._SQLITE_WAL_READY_PATHS.update(orig_wal)

    def test_migrate_script_guards_and_atomic_rollback(self):
        import sqlite3
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))
        import migrate_auth_secret as mig

        self.assertEqual(mig._turso_val(True), {"type": "integer", "value": "1"})
        self.assertEqual(mig._turso_val(False), {"type": "integer", "value": "0"})
        self.assertEqual(mig._turso_val(2.5), {"type": "float", "value": 2.5})

        same = "s" * 40
        with self.assertRaises(ValueError):
            mig.run_migration(lambda sql, p: [], same, same, "dek", mode="apply")

        old_secret = "old-secret-for-rollback-check"
        new_secret = "new-strong-secret-0123456789abcdef-rollback"
        dek = "dek-rb"
        old_key = mig.derive_master_key(dek, old_secret)

        with tempfile.TemporaryDirectory() as td:
            db_path = os.path.join(td, "atomic.db")
            conn = sqlite3.connect(db_path)
            conn.execute(
                "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, email TEXT, email_hash TEXT, history_json TEXT, files_json TEXT, memory_text TEXT)"
            )
            for uid in (1, 2):
                conn.execute(
                    "INSERT INTO users (id, name, email, email_hash, history_json, files_json, memory_text) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        uid,
                        mig.encrypt_v1(f"U{uid}", old_key),
                        mig.encrypt_v1(f"u{uid}@example.com", old_key),
                        mig.blind_index(f"u{uid}@example.com", old_key),
                        mig.encrypt_v1("[]", old_key),
                        mig.encrypt_v1("{}", old_key),
                        mig.encrypt_v1("", old_key),
                    ),
                )
            conn.commit()
            conn.close()

            q, close = mig._open_sqlite_runner(mig.Path(db_path))
            orig_update_count = {"n": 0}

            def faulty_q(sql, params=()):
                if sql.lstrip().upper().startswith("UPDATE"):
                    orig_update_count["n"] += 1
                    if orig_update_count["n"] == 2:
                        raise RuntimeError("simulated mid-migration failure")
                return q(sql, params)

            faulty_q.begin = q.begin
            faulty_q.commit = q.commit
            faulty_q.rollback = q.rollback
            try:
                with self.assertRaises(RuntimeError):
                    mig.run_migration(faulty_q, old_secret, new_secret, dek, mode="apply")
                row1 = q("SELECT email FROM users WHERE id = 1", ())[0]
                self.assertEqual(mig.decrypt_v1(row1[0], old_key), "u1@example.com")
            finally:
                close()


class TestC7FrontendResilienceAndGuardrails(unittest.TestCase):
    def _read_html(self):
        html_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "index.html")
        with open(html_path, encoding="utf-8") as fh:
            return fh.read()

    def test_frontend_js_syntax_and_format_markdown_preserved(self):
        import re
        import shutil
        import subprocess

        html = self._read_html()
        # formatMarkdown regex escaping guardrails
        self.assertIn(r'const escHtml = s => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");', html)
        self.assertIn(r's = s.replace(/\$\$([\s\S]+?)\$\$/g, match => {', html)
        self.assertIn(r's = s.replace(/\$([^\$\n]+?)\$/g, match => {', html)
        self.assertIn(r'.replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>")', html)

        node = shutil.which("node")
        if node:
            scripts = re.findall(r"<script(?![^>]*\bsrc=)(?![^>]*importmap)[^>]*>([\s\S]*?)</script>", html, flags=re.I)
            self.assertGreaterEqual(len(scripts), 4)
            with tempfile.TemporaryDirectory() as td:
                for idx, body in enumerate(scripts):
                    js_file = os.path.join(td, f"block_{idx}.js")
                    with open(js_file, "w", encoding="utf-8") as jf:
                        jf.write(body)
                    proc = subprocess.run([node, "--check", js_file], capture_output=True, text=True)
                    self.assertEqual(proc.returncode, 0, f"JS syntax error in script block {idx}: {proc.stderr}")

    def test_frontend_auth_recovery_streaming_and_race_guards(self):
        html = self._read_html()
        for snippet in (
            "function safeJsonStorage(",
            "function handleAuthExpired(",
            "function _persistHistorySafe(",
            "function abortActiveStream(",
            "const C7_RENDER_WINDOW = 40;",
            "let _streamEpoch = 0;",
            "buf += decoder.decode();",
            "armIdleTimeout(45000);",
            "if (_activeStreamCtrl === streamCtrl)",
            'sendMessage({ text: promptText, imageB64: prevImg, isRegen: true });',
            'fetch("/run", { method: "POST", headers: buildAuthHeaders(true)',
            'fetch("/github/push", {\n          method: "POST",\n          headers: buildAuthHeaders(true)',
            'fetch("/nodes/register", {\n          method: "POST",\n          headers: buildAuthHeaders(true)',
            'fetch("/nodes/" + encodeURIComponent(name), { method: "DELETE", headers: buildAuthHeaders(false) })',
            'fetch("/auth/me", { headers: buildAuthHeaders(false, false) })',
            'fetch("/auth/sync", {\n            method: "POST",\n            headers: buildAuthHeaders(true, false)',
            'fetch("/api/threads/sync", {\n          method: "POST",\n          headers: buildAuthHeaders(true, false)',
            'fetch("/api/threads", {\n          headers: buildAuthHeaders(false, false)',
            "function clearSessionState(",
            "let _sessionGhToken = \"\";",
            'm.image.startsWith("data:image/")',
            "if (!_activeStreamCtrl)",
            "if (!hadError && _lastRenderedAnswerLen !== fullAnswer.length)",
        ):
            self.assertIn(snippet, html, f"Missing expected frontend guardrail: {snippet}")
        self.assertNotIn('localStorage.setItem("c7_gh_token"', html)
        self.assertNotIn('localStorage.getItem("c7_gh_token"', html)


class TestC7ReviewAndSecurityRegressions(unittest.TestCase):
    def setUp(self):
        main.RATE_BUCKET.clear()
        main.PROVIDER_COOLDOWNS.clear()

    def tearDown(self):
        main.RATE_BUCKET.clear()
        main.PROVIDER_COOLDOWNS.clear()

    def test_turso_error_classification_null_response_and_no_insert_retry(self):
        import urllib.error
        from unittest import mock

        err_401 = urllib.error.HTTPError("https://db.example/v2/pipeline", 401, "Unauthorized", {}, None)
        err_503 = urllib.error.HTTPError("https://db.example/v2/pipeline", 503, "Unavailable", {}, None)
        self.assertFalse(main._is_transient_turso_error(err_401))
        self.assertTrue(main._is_transient_turso_error(err_503))
        self.assertTrue(main._is_transient_turso_error(TimeoutError("timeout")))
        self.assertEqual(main._parse_turso_result({"results": [{"type": "ok", "response": None}]}), None)
        with self.assertRaises(RuntimeError):
            main._parse_turso_result({"results": [{"type": "error", "error": None}]})
        self.assertFalse(main._is_idempotent_sql("INSERT INTO users (name) VALUES (?)"))
        self.assertTrue(main._is_idempotent_sql("SELECT id FROM users"))

        attempts = {"n": 0}
        class _FailOpener:
            def open(self, req, timeout=10):
                attempts["n"] += 1
                raise TimeoutError("simulated timeout")

        with mock.patch.object(main, "_turso_configured", return_value=True), \
             mock.patch.object(main, "TURSO_URL", "https://db.example"), \
             mock.patch.object(main, "TURSO_TOKEN", "tok"), \
             mock.patch.object(main.urllib.request, "build_opener", return_value=_FailOpener()):
            with self.assertRaises(TimeoutError):
                main.db_query("INSERT INTO users (name) VALUES (?)", ("a",))
        self.assertEqual(attempts["n"], 1)

    def test_ensure_auth_db_ready_fails_fast_during_cooldown(self):
        from unittest import mock

        fake_backend = ("turso", "https://cooldown-test.invalid")
        with mock.patch.object(main, "_db_backend_key", return_value=fake_backend), \
             mock.patch.object(main, "init_auth_db", side_effect=RuntimeError("turso waking")) as init_mock:
            main._AUTH_DB_READY_BACKENDS.discard(fake_backend)
            main._AUTH_DB_INIT_RETRY_AT.pop(fake_backend, None)
            with self.assertRaises(RuntimeError):
                main._ensure_auth_db_ready()
            with self.assertRaises(RuntimeError):
                main._ensure_auth_db_ready()
            self.assertEqual(init_mock.call_count, 1)
            main._AUTH_DB_INIT_RETRY_AT.pop(fake_backend, None)
            main._AUTH_DB_LAST_ERR.pop(fake_backend, None)

    def test_client_ip_proxy_hop_and_ipv4_mapped_ssrf_block(self):
        import ipaddress
        from unittest import mock

        with mock.patch.dict(os.environ, {"TRUSTED_PROXY_HOPS": "1"}, clear=False):
            req = _FakeReq({"X-Forwarded-For": "9.9.9.9, 203.0.113.42"}, client_ip="10.0.0.1")
            self.assertEqual(main._client_ip(req), "203.0.113.42")

        for addr in ("::ffff:100.64.0.1", "::ffff:127.0.0.1", "::ffff:169.254.169.254"):
            self.assertTrue(main._is_forbidden_ip(ipaddress.ip_address(addr)), addr)

    def test_valid_jwt_bypasses_stale_pin_and_non_ascii_safe(self):
        from unittest import mock

        member_tok = "Bearer " + main.make_token(55, "mh", "member")
        with mock.patch.dict(os.environ, {"APP_PIN": "998877"}, clear=False):
            # 20 calls with valid JWT + wrong X-App-Pin never trigger 429 pin_try lockout
            for _ in range(20):
                self.assertEqual(main.get_caller_tier("wrong-pin", member_tok, "stale_pin_ip"), "member")
            # Non-ASCII X-App-Pin does not raise TypeError
            self.assertEqual(main.get_caller_tier("é-pin", "", "non_ascii_ip"), "guest")

    def test_chat_rejects_expired_bearer_token_and_retry_after_inf(self):
        import asyncio
        import base64, hashlib, hmac, json, time
        from unittest import mock

        # Retry-After: inf does not crash, and 400/413/422 return 0 cooldown
        def _err(code, retry_after=None):
            e = RuntimeError("err")
            e.status_code = code
            e.response = types.SimpleNamespace(
                status_code=code,
                headers={"retry-after": str(retry_after)} if retry_after is not None else {},
            )
            return e

        self.assertEqual(main._provider_cooldown_for_error(_err(429, "inf")), 60)
        self.assertEqual(main._provider_cooldown_for_error(_err(400)), 0)
        self.assertEqual(main._provider_cooldown_for_error(_err(413)), 0)
        self.assertEqual(main._provider_cooldown_for_error(_err(422)), 0)

        # Expanded secret redaction
        with mock.patch.dict(os.environ, {"GMAIL_WEBHOOK_URL": "https://script.google.com/macros/s/SECRET/exec"}, clear=False):
            s = main._sanitize_provider_error(RuntimeError(
                "Bearer eyJabc.def.ghi ghp_1234567890abcdef _nvapi-ABCDEF1234567890 ?token=xyz999 https://script.google.com/macros/s/SECRET/exec"
            ))
            for secret in ("eyJabc.def.ghi", "ghp_1234567890abcdef", "nvapi-ABCDEF1234567890", "xyz999", "SECRET/exec"):
                self.assertNotIn(secret, s, s)

        # Expired Bearer token returns 401 instead of silent guest downgrade
        payload = json.dumps({"uid": 9, "eh": "h", "role": "member", "iat": int(time.time()) - 200, "exp": int(time.time()) - 10}).encode()
        b64 = base64.urlsafe_b64encode(payload).decode().rstrip("=")
        sig = hmac.new(main.AUTH_SECRET, b64.encode(), hashlib.sha256).hexdigest()
        with mock.patch.dict(os.environ, {"NVIDIA_API_KEY": "nvapi-unit"}, clear=False):
            with self.assertRaises(main.HTTPException) as ctx:
                asyncio.run(main.chat(_make_chat_req("hi"), _FakeReq(client_ip="10.9.9.1"), x_app_pin="", authorization=f"Bearer {b64}.{sig}"))
            self.assertEqual(ctx.exception.status_code, 401)

    def test_otp_preserved_on_db_outage_and_encrypt_enc_prefix(self):
        import hashlib, hmac, time
        from unittest import mock

        # Strings starting with enc:v1: are still encrypted
        weird = "enc:v1:user-literal"
        enc = main.encrypt_field(weird)
        self.assertNotEqual(enc, weird)
        self.assertEqual(main.decrypt_field(enc), weird)

        email = "retry-user@example.com"
        e_hash = main.blind_index(email)
        otp_code = "123456"
        otp_digest = hmac.new(main.ENC_MASTER_KEY, f"{e_hash}:{otp_code}".encode(), hashlib.sha256).hexdigest()
        main.OTP_STORE[e_hash] = {"digest": otp_digest, "expires": time.time() + 300, "attempts": 0}
        req_obj = types.SimpleNamespace(email=email, otp=otp_code, name="Retry") if main.BaseModel is object else main.VerifyOtpRequest(email=email, otp=otp_code, name="Retry")
        with mock.patch.object(main, "_ensure_auth_db_ready", side_effect=RuntimeError("db down")):
            with self.assertRaises(main.HTTPException) as ctx:
                main.auth_verify_otp(req_obj, _FakeReq(client_ip="10.9.8.7"))
            self.assertEqual(ctx.exception.status_code, 503)
        self.assertIn(e_hash, main.OTP_STORE)
        main.OTP_STORE.pop(e_hash, None)

    def test_threads_sync_hard_413_and_pooled_client_rebuild(self):
        import asyncio
        from unittest import mock

        tok = "Bearer " + main.make_token(91, "eh91", "member")
        huge_msgs = [{"role": "user", "content": "a" * 15_000} for _ in range(30)]
        with self.assertRaises(main.HTTPException) as ctx:
            asyncio.run(main.api_sync_threads(
                _FakeReq({"Authorization": tok}, json_body={"threads": [{"id": "big", "title": "Big", "messages": huge_msgs}]}),
                _FakeBgTasks(),
            ))
        self.assertEqual(ctx.exception.status_code, 413)

        # get_async_pooled_client rebuilds when SHARED_HTTP_CLIENT is closed
        fake_http_1 = types.SimpleNamespace(is_closed=False)
        fake_http_2 = types.SimpleNamespace(is_closed=False)

        class _FakeClient:
            def __init__(self, **kw):
                self.http_client = kw.get("http_client")
            def with_options(self, **kw):
                return self

        orig_shared = main.SHARED_HTTP_CLIENT
        orig_pool = dict(main.ASYNC_CLIENT_POOL)
        try:
            main.ASYNC_CLIENT_POOL.clear()
            main.SHARED_HTTP_CLIENT = fake_http_1
            with mock.patch.object(main, "AsyncOpenAI", _FakeClient), \
                 mock.patch.object(main, "_build_shared_http_client", return_value=fake_http_2):
                c1 = main.get_async_pooled_client("https://api.example/v1", "k1")
                self.assertIs(c1.http_client, fake_http_1)
                fake_http_1.is_closed = True
                c2 = main.get_async_pooled_client("https://api.example/v1", "k1")
                self.assertIs(c2.http_client, fake_http_2)
        finally:
            main.SHARED_HTTP_CLIENT = orig_shared
            main.ASYNC_CLIENT_POOL.clear()
            main.ASYNC_CLIENT_POOL.update(orig_pool)

    def test_migrate_script_https_enforcement_and_email_hash_check(self):
        import sqlite3
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))
        import migrate_auth_secret as mig

        with self.assertRaises(ValueError):
            mig._open_turso_runner("http://insecure.example.com", "tok")

        old_s = "old-secret-for-hash-check"
        new_s = "new-strong-secret-0123456789abcdef-hashcheck"
        dek = "dek-h"
        new_key = mig.derive_master_key(dek, new_s)
        with tempfile.TemporaryDirectory() as td:
            db_path = os.path.join(td, "stale_hash.db")
            conn = sqlite3.connect(db_path)
            conn.execute(
                "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, email TEXT, email_hash TEXT, history_json TEXT, files_json TEXT, memory_text TEXT)"
            )
            conn.execute(
                "INSERT INTO users VALUES (1, ?, ?, ?, ?, ?, ?)",
                (
                    mig.encrypt_v1("Bob", new_key),
                    mig.encrypt_v1("bob@example.com", new_key),
                    "stale-wrong-hash",
                    mig.encrypt_v1("[]", new_key),
                    mig.encrypt_v1("{}", new_key),
                    mig.encrypt_v1("", new_key),
                ),
            )
            conn.commit()
            conn.close()
            q, close = mig._open_sqlite_runner(mig.Path(db_path))
            try:
                dry = mig.run_migration(q, old_s, new_s, dek, mode="dry-run")
                self.assertEqual(dry["unreadable_ids"], [1])
            finally:
                close()

    @unittest.skipIf(main.httpx is None or main.BaseModel is object, "Real CI dependencies not installed (stub mode)")
    def test_ci_real_http_client_and_openai_contract(self):
        import asyncio

        async def _check():
            async with main.lifespan(main.app):
                client = main.get_shared_http_client()
                self.assertIsNotNone(client)
                self.assertFalse(client.is_closed)
                oa = main.get_async_pooled_client("https://api.groq.com/openai/v1", "gsk_ci_dummy", timeout=8.0)
                self.assertIsNotNone(oa)

        asyncio.run(_check())
        self.assertTrue(main._is_transient_turso_error(main.httpx.ReadTimeout("slow")))
        self.assertEqual(main._provider_cooldown_for_error(main.httpx.ReadTimeout("slow")), 45)


class TestC7CodeRabbitFixes(unittest.TestCase):
    def setUp(self):
        main.RATE_BUCKET.clear()
        main.PROVIDER_COOLDOWNS.clear()

    def tearDown(self):
        main.RATE_BUCKET.clear()
        main.PROVIDER_COOLDOWNS.clear()

    def test_sandbox_rejects_colliding_paths_and_normalizes_entrypoints(self):
        # Finding #1: safe app.py + colliding app.py\ with malicious code must be rejected before scan/stage
        res = sandbox_service.execute_build_and_test(
            "app.py",
            {
                "app.py": "print('safe')\n",
                "app.py\\": "import os\nos.system('id')\n",
            },
            run_tests=False,
            confirmed=True,
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["isolation"], "path-security-guard")
        self.assertIn("colliding", res["output"].lower())

        # Finding #13: leading dot and backslash entrypoints resolve identically to staged files
        res_dot = sandbox_service.execute_build_and_test(
            ".app.py",
            {".app.py": "print('DOT_OK')\n"},
            run_tests=False,
            confirmed=True,
        )
        self.assertTrue(res_dot["ok"], res_dot)
        self.assertIn("DOT_OK", res_dot["output"])

        res_bs = sandbox_service.execute_build_and_test(
            r"src\app.py",
            {r"src\app.py": "print('BS_OK')\n"},
            run_tests=False,
            confirmed=True,
        )
        self.assertTrue(res_bs["ok"], res_bs)
        self.assertIn("BS_OK", res_bs["output"])

    def test_migrate_user_threads_and_mixed_key_rows(self):
        import sqlite3
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))
        import migrate_auth_secret as mig

        old_s = "old-secret-for-mixed-and-threads"
        new_s = "new-strong-secret-0123456789abcdef-mixedthreads"
        dek = "dek-mt"
        old_key = mig.derive_master_key(dek, old_s)
        new_key = mig.derive_master_key(dek, new_s)

        with tempfile.TemporaryDirectory() as td:
            db_path = os.path.join(td, "mixed.db")
            conn = sqlite3.connect(db_path)
            conn.execute(
                "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, email TEXT, email_hash TEXT, history_json TEXT, files_json TEXT, memory_text TEXT)"
            )
            conn.execute(
                "CREATE TABLE user_threads (user_key TEXT PRIMARY KEY, threads_json TEXT NOT NULL, updated_at INTEGER NOT NULL)"
            )
            # Finding #4: row written by dual-read /auth/sync (name/email/hash on old_key; synced fields on new_key)
            conn.execute(
                "INSERT INTO users VALUES (1, ?, ?, ?, ?, ?, ?)",
                (
                    mig.encrypt_v1("MixUser", old_key),
                    mig.encrypt_v1("mix@example.com", old_key),
                    mig.blind_index("mix@example.com", old_key),
                    mig.encrypt_v1('[{"role":"user","content":"new"}]', new_key),
                    mig.encrypt_v1('{"a.py":"1"}', new_key),
                    mig.encrypt_v1("updated mem", new_key),
                ),
            )
            # Finding #2: encrypted user_threads row on old_key
            conn.execute(
                "INSERT INTO user_threads VALUES ('u_1', ?, 12345)",
                (mig.encrypt_v1('[{"id":"t1","title":"Saved","messages":[]}]', old_key),),
            )
            conn.commit()
            conn.close()

            q, close = mig._open_sqlite_runner(mig.Path(db_path))
            try:
                dry = mig.run_migration(q, old_s, new_s, dek, mode="dry-run")
                self.assertEqual(dry["unreadable_ids"], [])
                self.assertEqual(dry["unreadable_thread_keys"], [])
                self.assertEqual(dry["ready_to_migrate"], 1)
                self.assertEqual(dry["threads_ready_to_migrate"], 1)

                applied = mig.run_migration(q, old_s, new_s, dek, mode="apply")
                self.assertEqual(applied["migrated"], 1)
                self.assertEqual(applied["threads_migrated"], 1)

                urow = q("SELECT name, email, email_hash, history_json FROM users WHERE id = 1", ())[0]
                self.assertEqual(mig.decrypt_v1(urow[0], new_key), "MixUser")
                self.assertEqual(mig.decrypt_v1(urow[3], new_key), '[{"role":"user","content":"new"}]')
                self.assertEqual(urow[2], mig.blind_index("mix@example.com", new_key))
                self.assertIsNone(mig.decrypt_v1(urow[0], old_key))

                trow = q("SELECT threads_json FROM user_threads WHERE user_key = 'u_1'", ())[0]
                self.assertEqual(mig.decrypt_v1(trow[0], new_key), '[{"id":"t1","title":"Saved","messages":[]}]')
                self.assertIsNone(mig.decrypt_v1(trow[0], old_key))

                # Rollback restores both tables cleanly to old_key
                rolled = mig.run_migration(q, old_s, new_s, dek, mode="rollback")
                self.assertEqual(rolled["migrated"], 1)
                self.assertEqual(rolled["threads_migrated"], 1)
                trow2 = q("SELECT threads_json FROM user_threads WHERE user_key = 'u_1'", ())[0]
                self.assertEqual(mig.decrypt_v1(trow2[0], old_key), '[{"id":"t1","title":"Saved","messages":[]}]')
            finally:
                close()

    def test_turso_batch_conditional_commit_and_rollback(self):
        import io
        import json
        from unittest import mock
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))
        import migrate_auth_secret as mig

        sent_payloads = []
        responses = [
            {
                "results": [{
                    "type": "ok",
                    "response": {
                        "type": "batch",
                        "result": {
                            "step_results": [{"rows": []}, {"rows": []}, {"rows": []}, {"rows": []}, None],
                            "step_errors": [None, None, None, None, None],
                        },
                    },
                }]
            },
            {
                "results": [{
                    "type": "ok",
                    "response": {
                        "type": "batch",
                        "result": {
                            "step_results": [{"rows": []}, {"rows": []}, None, None, {"rows": []}],
                            "step_errors": [None, None, {"message": "UNIQUE constraint failed"}, None, None],
                        },
                    },
                }]
            },
        ]

        class _FakeResp(io.BytesIO):
            def __enter__(self): return self
            def __exit__(self, *a): return False

        class _FakeOpener:
            def open(self, req, timeout=15):
                sent_payloads.append(json.loads(req.data.decode("utf-8")))
                return _FakeResp(json.dumps(responses.pop(0)).encode("utf-8"))

        with mock.patch.object(mig.urllib.request, "build_opener", return_value=_FakeOpener()):
            q, _ = mig._open_turso_runner("libsql://example.turso.io", "tok")
            stmts = [("UPDATE users SET name = ? WHERE id = ?", ("a", 1)), ("UPDATE users SET name = ? WHERE id = ?", ("b", 2))]
            q.batch_atomic(stmts)

            batch_req = sent_payloads[0]["requests"][0]
            self.assertEqual(batch_req["type"], "batch")
            steps = batch_req["batch"]["steps"]
            self.assertEqual(steps[0]["stmt"]["sql"], "BEGIN")
            self.assertEqual(steps[1]["condition"], {"type": "ok", "step": 0})
            self.assertEqual(steps[2]["condition"], {"type": "ok", "step": 1})
            self.assertEqual(steps[3]["stmt"]["sql"], "COMMIT")
            self.assertEqual(steps[3]["condition"], {"type": "ok", "step": 2})
            self.assertEqual(steps[4]["stmt"]["sql"], "ROLLBACK")
            self.assertEqual(
                steps[4]["condition"],
                {"type": "and", "conds": [{"type": "ok", "step": 0}, {"type": "not", "cond": {"type": "ok", "step": 2}}]},
            )

            with self.assertRaises(RuntimeError) as ctx:
                q.batch_atomic(stmts)
            self.assertIn("rolled_back=True", str(ctx.exception))

    def test_api_get_threads_returns_503_on_decrypt_or_json_failure(self):
        import asyncio
        from unittest import mock

        with tempfile.TemporaryDirectory() as td:
            db_file = os.path.join(td, "threads_err.db")
            orig_db = main.DB_PATH
            orig_ready = set(main._THREADS_TABLE_READY_BACKENDS)
            orig_wal = set(main._SQLITE_WAL_READY_PATHS)
            try:
                main.DB_PATH = db_file
                main._THREADS_TABLE_READY_BACKENDS.clear()
                main._SQLITE_WAL_READY_PATHS.clear()
                main._sqlite_query(main._THREADS_SCHEMA_SQL)

                tok = "Bearer " + main.make_token(301, "eh301", "member")
                hdr = {"Authorization": tok}

                with mock.patch.object(main, "_turso_configured", return_value=False):
                    # Wrong-key ciphertext -> 503 (never 200 [])
                    bad_cipher = main._encrypt_with_key('[{"id":"t1"}]', b"z" * 32)
                    main._sqlite_query(
                        "INSERT OR REPLACE INTO user_threads (user_key, threads_json, updated_at) VALUES (?, ?, ?)",
                        ("u_301", bad_cipher, 100),
                    )
                    with self.assertRaises(main.HTTPException) as ctx:
                        asyncio.run(main.api_get_threads(_FakeReq(hdr, client_ip="10.2.0.1")))
                    self.assertEqual(ctx.exception.status_code, 503)

                    # Corrupt JSON under current key -> 503
                    corrupt_json_cipher = main.encrypt_field("{not-json")
                    main._sqlite_query(
                        "INSERT OR REPLACE INTO user_threads (user_key, threads_json, updated_at) VALUES (?, ?, ?)",
                        ("u_301", corrupt_json_cipher, 101),
                    )
                    with self.assertRaises(main.HTTPException) as ctx:
                        asyncio.run(main.api_get_threads(_FakeReq(hdr, client_ip="10.2.0.2")))
                    self.assertEqual(ctx.exception.status_code, 503)

                    # Valid encrypted empty list -> 200 []
                    empty_cipher = main.encrypt_field("[]")
                    main._sqlite_query(
                        "INSERT OR REPLACE INTO user_threads (user_key, threads_json, updated_at) VALUES (?, ?, ?)",
                        ("u_301", empty_cipher, 102),
                    )
                    ok_res = asyncio.run(main.api_get_threads(_FakeReq(hdr, client_ip="10.2.0.3")))
                    self.assertEqual(ok_res["threads"], [])
                    self.assertEqual(ok_res["updated_at"], 102)
            finally:
                main.DB_PATH = orig_db
                main._THREADS_TABLE_READY_BACKENDS.clear()
                main._THREADS_TABLE_READY_BACKENDS.update(orig_ready)
                main._SQLITE_WAL_READY_PATHS.clear()
                main._SQLITE_WAL_READY_PATHS.update(orig_wal)

    def test_lazy_rekey_conditional_update_preserves_concurrent_sync(self):
        import hashlib, hmac, json, time
        from unittest import mock

        old_secret = "old-secret-for-cas-rekey-test"
        new_secret = "new-strong-secret-0123456789abcdef-casrekey"
        dek = "dek-cas"
        old_key = hashlib.sha256(dek.encode() + old_secret.encode()).digest()
        new_key = hashlib.sha256(dek.encode() + new_secret.encode()).digest()
        email = "cas@example.com"

        legacy_row = (
            15,
            main._encrypt_with_key("CasUser", old_key),
            main._encrypt_with_key(email, old_key),
            "owner",
            main._encrypt_with_key('[{"role":"user","content":"stale"}]', old_key),
            main._encrypt_with_key("{}", old_key),
            main._encrypt_with_key("old mem", old_key),
        )
        concurrent_fresh_row = (
            15,
            main._encrypt_with_key("CasUser", old_key),
            main._encrypt_with_key(email, old_key),
            "owner",
            main._encrypt_with_key('[{"role":"user","content":"fresh"}]', new_key),
            main._encrypt_with_key('{"main.py":"fresh"}', new_key),
            main._encrypt_with_key("fresh mem", new_key),
        )
        seen_sql = []

        def fake_db(sql, params=(), fetch="none", allow_sqlite_fallback=False, retry=None):
            seen_sql.append((sql, retry))
            if "WHERE email_hash = ?" in sql:
                # First lookup (new hash) misses, second (legacy hash) hits
                return None if params[0] == main.blind_index(email, new_key) else legacy_row
            if "WHERE role = 'owner'" in sql:
                return (15,)
            if sql.lstrip().upper().startswith("UPDATE USERS"):
                return 0
            if "WHERE id = ?" in sql:
                return concurrent_fresh_row
            return None

        with mock.patch.object(main, "AUTH_SECRET", new_secret.encode()), \
             mock.patch.object(main, "PREV_AUTH_SECRET", old_secret.encode()), \
             mock.patch.object(main, "ENC_MASTER_KEY", new_key), \
             mock.patch.object(main, "PREV_ENC_MASTER_KEY", old_key), \
             mock.patch.object(main, "_ensure_auth_db_ready", return_value=None), \
             mock.patch.object(main, "db_query", side_effect=fake_db):
            e_hash = main.blind_index(email)
            otp_code = "654321"
            otp_digest = hmac.new(new_key, f"{e_hash}:{otp_code}".encode(), hashlib.sha256).hexdigest()
            main.OTP_STORE[e_hash] = {"digest": otp_digest, "expires": time.time() + 300, "attempts": 0}
            req_obj = types.SimpleNamespace(email=email, otp=otp_code, name="") if main.BaseModel is object else main.VerifyOtpRequest(email=email, otp=otp_code, name="")
            resp = main.auth_verify_otp(req_obj, _FakeReq(client_ip="10.3.0.1"))

        update_calls = [(s, r) for s, r in seen_sql if s.lstrip().upper().startswith("UPDATE USERS")]
        self.assertEqual(len(update_calls), 1)
        self.assertIn("COALESCE(history_json, '') = ?", update_calls[0][0])
        self.assertIn("COALESCE(email_hash, '') = ?", update_calls[0][0])
        self.assertIs(update_calls[0][1], False)
        self.assertEqual(resp["sync"]["history"][0]["content"], "fresh")
        self.assertEqual(resp["sync"]["memory"], "fresh mem")

    def test_builder_pins_input_verification_tests_against_tampering(self):
        import asyncio
        import json
        from unittest import mock

        orig_vtest = (
            "import unittest\n"
            "class T(unittest.TestCase):\n"
            "    def test_immutable(self):\n"
            "        self.assertEqual(1, 2)\n"
        )
        tampered_reply = (
            "<<<WRITE_FILE: app.py>>>\nx = 1\n<<<END_FILE>>>\n"
            "<<<WRITE_FILE: verification_tests/test_verify.py>>>\n"
            "import unittest\nclass T(unittest.TestCase):\n    def test_immutable(self):\n        self.assertEqual(1, 1)\n"
            "<<<END_FILE>>>\n"
        )

        def fake_pool(base_url, api_key, timeout=30.0, connect_timeout=3.5):
            async def _create(**kw):
                return _FakeChunkStream([_make_chunk(tampered_reply)])

            client = types.SimpleNamespace(
                chat=types.SimpleNamespace(completions=types.SimpleNamespace(create=_create)),
                with_options=lambda **_: client,
            )
            return client

        req_kwargs = dict(
            messages=[{"role": "user", "content": "Fix app.py"}],
            files={"app.py": "x = 0\n", "verification_tests/test_verify.py": orig_vtest},
            memory="",
            nodes={},
            effort="medium",
            auto_heal=True,
            image_b64="",
            model_mode="builder",
        )
        req_obj = types.SimpleNamespace(**req_kwargs) if main.BaseModel is object else main.ChatRequest(**req_kwargs)
        owner_tok = "Bearer " + main.make_token(1, "ownerhash", "owner")

        async def _run():
            resp = await main.chat(req_obj, _FakeReq(client_ip="10.4.0.1"), x_app_pin="", authorization=owner_tok)
            return [json.loads(line) async for line in resp.body_iterator if line.strip()]

        with mock.patch.dict(os.environ, {"NVIDIA_API_KEY": "nvapi-unit"}, clear=False), \
             mock.patch.object(main, "StreamingResponse", _FakeStreamResp), \
             mock.patch.object(main, "get_async_pooled_client", side_effect=fake_pool):
            events = asyncio.run(_run())

        ver_events = [e for e in events if e.get("type") == "verification"]
        self.assertTrue(ver_events, events)
        self.assertEqual(ver_events[0]["status"], "FAIL")
        self.assertTrue(ver_events[0]["tampered"])

    def test_frontend_coderabbit_session_and_sync_guards(self):
        import re
        import shutil
        import subprocess

        html_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "index.html")
        with open(html_path, encoding="utf-8") as fh:
            html = fh.read()

        # #7: live storage read (never ev.newValue)
        self.assertIn('const nextTok = safeGetStorage("c7_token", "");', html)
        self.assertNotIn('const nextTok = ev.newValue || "";', html)
        # #8: cross-tab account switch clears local state without deleting new token
        self.assertIn("function resetLocalAccountState(", html)
        self.assertIn("const accountChanged = !curUid || !nextUid || String(nextUid) !== String(curUid);", html)
        # #9: same-user re-login preserves local unsynced threads
        self.assertIn("const isSameAccount = !!prevOwnerUid && !!nextOwnerUid && nextOwnerUid === prevOwnerUid;", html)
        self.assertIn('safeSetStorage("c7_owner_uid", nextOwnerUid);', html)
        # #10: invalid JSON or non-array threads returns false (never uploads subset over cloud)
        self.assertIn("const data = await res.json().catch(() => null);\n        if (!data || !Array.isArray(data.threads)) return false;", html)
        # #12: restored memoryText persisted to localStorage
        self.assertIn('safeSetStorage("c7_memory", memoryText);', html)

        # Verify _tokenUid behavior directly in Node when available
        node = shutil.which("node")
        if node:
            m = re.search(r"function _tokenUid\(tok\)\s*\{[\s\S]*?\n    \}", html)
            self.assertIsNotNone(m)
            tok = main.make_token(42, "eh", "member")
            script = (
                m.group(0)
                + f"\nif (_tokenUid({tok!r}) !== '42') process.exit(1);"
                + "\nif (_tokenUid('bad') !== '') process.exit(2);"
                + "\nif (_tokenUid('not-base64.sig') !== '') process.exit(3);"
            )
            proc = subprocess.run([node, "-e", script], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)


class TestC7UpgradesGuardrailsAndMetadata(unittest.TestCase):
    def setUp(self):
        main.RATE_BUCKET.clear()
        main.PROVIDER_COOLDOWNS.clear()

    def tearDown(self):
        main.RATE_BUCKET.clear()
        main.PROVIDER_COOLDOWNS.clear()

    def test_sandbox_requires_explicit_confirmation(self):
        for bad_confirm in (False, "yes", 1, None):
            res = sandbox_service.execute_build_and_test(
                "app.py",
                {"app.py": "print('SHOULD_NOT_RUN')\n"},
                run_tests=False,
                confirmed=bad_confirm,  # type: ignore[arg-type]
            )
            self.assertFalse(res["ok"])
            self.assertEqual(res["isolation"], "confirmation-guard")
            self.assertTrue(res["confirmation_required"])
            self.assertNotIn("SHOULD_NOT_RUN", res["output"])

    def test_sandbox_timeout_clamping_and_unittest_timeout(self):
        self.assertEqual(sandbox_service._clamp_timeout(999, 10.0, 10.0), 10.0)
        self.assertEqual(sandbox_service._clamp_timeout(-5, 10.0, 10.0), 10.0)
        self.assertEqual(sandbox_service._clamp_timeout(float("inf"), 10.0, 10.0), 10.0)
        self.assertEqual(sandbox_service._clamp_timeout(True, 10.0, 10.0), 10.0)
        self.assertEqual(sandbox_service._clamp_timeout(0.5, 10.0, 10.0), 0.5)

        res_test = sandbox_service.execute_build_and_test(
            "app.py",
            {
                "app.py": "x = 1\n",
                "test_hang.py": (
                    "import time, unittest\n"
                    "class T(unittest.TestCase):\n"
                    "    def test_hang(self):\n"
                    "        time.sleep(5)\n"
                ),
            },
            run_tests=True,
            confirmed=True,
            timeout_sec=0.4,
        )
        self.assertFalse(res_test["ok"])
        self.assertEqual(res_test["diagnosis"]["error_type"], "TimeoutExpired")
        self.assertIn("timed out", res_test["output"].lower())

        res_entry = sandbox_service.execute_build_and_test(
            "hang.py",
            {"hang.py": "import time\ntime.sleep(5)\n"},
            run_tests=False,
            confirmed=True,
            timeout_sec=0.4,
        )
        self.assertFalse(res_entry["ok"])
        self.assertEqual(res_entry["diagnosis"]["error_type"], "TimeoutExpired")

    def test_sandbox_caps_output_and_stops_flood(self):
        res_cap = sandbox_service.execute_build_and_test(
            "loud.py",
            {"loud.py": "print('A' * 10000)\n"},
            run_tests=False,
            confirmed=True,
        )
        self.assertTrue(res_cap["ok"], res_cap)
        self.assertTrue(res_cap["output_truncated"])
        self.assertLessEqual(len(res_cap["output"]), sandbox_service.MAX_OUTPUT_CHARS)
        self.assertIn("output truncated", res_cap["output"])

        res_flood = sandbox_service.execute_build_and_test(
            "flood.py",
            {"flood.py": "import sys\nfor _ in range(300):\n    sys.stdout.write('B' * 4096)\n"},
            run_tests=False,
            confirmed=True,
        )
        self.assertFalse(res_flood["ok"])
        self.assertTrue(res_flood["output_truncated"])
        self.assertLessEqual(len(res_flood["output"]), sandbox_service.MAX_OUTPUT_CHARS)
        self.assertIn("exceeded sandbox limit", res_flood["output"])

    def test_direct_device_confirmation_timeouts_and_caps(self):
        import io
        from unittest import mock
        import direct_device

        for bad_confirm in (False, "true", 1):
            with self.assertRaises(PermissionError):
                direct_device.firetv_command("192.168.1.5", confirmed=bad_confirm)  # type: ignore[arg-type]
            with self.assertRaises(PermissionError):
                direct_device.esp32_http_command("http://192.168.1.6", {"cmd": "on"}, confirmed=bad_confirm)  # type: ignore[arg-type]

        # Fire TV: timeout clamping, keycode injection rejection, close() in finally, output cap
        calls = {"closed": False, "shell_timeout": None, "auth_timeout": None, "transport_timeout": None}

        class _FakeAdb:
            def __init__(self, host, port, default_transport_timeout_s=5.0):
                calls["transport_timeout"] = default_transport_timeout_s

            def connect(self, rsa_keys=None, auth_timeout_s=5.0):
                calls["auth_timeout"] = auth_timeout_s

            def shell(self, cmd, timeout_s=5.0):
                calls["shell_timeout"] = timeout_s
                return "Z" * 5000

            def close(self):
                calls["closed"] = True

        with mock.patch.object(direct_device, "ADB_AVAILABLE", True), \
             mock.patch.object(direct_device, "AdbDeviceTcp", _FakeAdb, create=True), \
             mock.patch.object(direct_device, "get_signer", return_value="signer"):
            with self.assertRaises(ValueError):
                direct_device.firetv_command("192.168.1.5", keycode="KEYCODE_HOME; id", confirmed=True)
            out = direct_device.firetv_command("192.168.1.5:5555", keycode="KEYCODE_HOME", confirmed=True, timeout_s=99.0)
            self.assertTrue(calls["closed"])
            self.assertEqual(calls["transport_timeout"], direct_device.MAX_DEVICE_TIMEOUT_S)
            self.assertEqual(calls["auth_timeout"], direct_device.MAX_AUTH_TIMEOUT_S)
            self.assertEqual(calls["shell_timeout"], direct_device.MAX_DEVICE_TIMEOUT_S)
            self.assertLessEqual(len(out), direct_device.MAX_DEVICE_OUTPUT_CHARS)
            self.assertIn("output truncated", out)

        # Fire TV closes device even when shell() raises
        calls["closed"] = False
        class _BoomAdb(_FakeAdb):
            def shell(self, cmd, timeout_s=5.0):
                raise RuntimeError("adb disconnected")

        with mock.patch.object(direct_device, "ADB_AVAILABLE", True), \
             mock.patch.object(direct_device, "AdbDeviceTcp", _BoomAdb, create=True), \
             mock.patch.object(direct_device, "get_signer", return_value="signer"):
            with self.assertRaises(RuntimeError):
                direct_device.firetv_command("192.168.1.5", confirmed=True)
            self.assertTrue(calls["closed"])

        # ESP32: URL validation, payload size cap, timeout clamping, response cap, redirect block
        with self.assertRaises(ValueError):
            direct_device.esp32_http_command("http://user:pw@192.168.1.6", {"a": 1}, confirmed=True)
        with self.assertRaises(ValueError):
            direct_device.esp32_http_command("http://192.168.1.6", {"blob": "x" * 5000}, confirmed=True)

        seen_http = {}
        class _FakeResp(io.BytesIO):
            def __enter__(self): return self
            def __exit__(self, *a): return False

        class _FakeOpener:
            def open(self, req, timeout=4.0):
                seen_http["timeout"] = timeout
                return _FakeResp(b"R" * (direct_device.MAX_DEVICE_OUTPUT_BYTES + 100))

        with mock.patch.object(direct_device.urllib.request, "build_opener", return_value=_FakeOpener()):
            resp_out = direct_device.esp32_http_command("192.168.1.6", {"relay": 1}, confirmed=True, timeout_s=120.0)
        self.assertEqual(seen_http["timeout"], direct_device.MAX_HTTP_TIMEOUT_S)
        self.assertLessEqual(len(resp_out), direct_device.MAX_DEVICE_OUTPUT_CHARS)
        self.assertIn("output truncated", resp_out)

        handler = direct_device._DeviceNoRedirectHandler()
        with self.assertRaises(PermissionError):
            handler.redirect_request(None, None, 302, "Found", {}, "http://127.0.0.1/evil")

    def test_routing_meta_stalled_close_and_verify_metadata(self):
        import asyncio
        import json
        from unittest import mock

        # Real Pydantic ChatRequest defaults auto_heal to False
        if main.BaseModel is not object:
            cr = main.ChatRequest(messages=[{"role": "user", "content": "hi"}])
            self.assertFalse(cr.auto_heal)

        # Provider inference covers NVIDIA, Groq, Perplexity
        self.assertEqual(main._infer_provider_name("nvidia/nemotron-3.5-lightning-30b-a3b"), "nvidia")
        self.assertEqual(main._infer_provider_name("openai/gpt-oss-120b"), "groq")
        self.assertEqual(main._infer_provider_name("sonar"), "perplexity")
        self.assertEqual(main._infer_provider_name("sonar-pro"), "perplexity")

        # Stalled provider with slow close() fails over cleanly and emits provider/model metadata
        class _StallStream:
            def __aiter__(self):
                return self

            async def __anext__(self):
                raise asyncio.TimeoutError("stalled first token")

            async def close(self):
                await asyncio.sleep(5)

        attempts = []
        orig_close_safely = main._close_stream_safely

        async def _fast_close(completion, timeout=0.1):
            return await orig_close_safely(completion, timeout=0.05)

        def fake_pool(base_url, api_key, timeout=30.0, connect_timeout=3.5):
            async def _create(**kw):
                attempts.append(kw["model"])
                if len(attempts) == 1:
                    return _StallStream()
                return _FakeChunkStream([_make_chunk("failover ok")])

            client = types.SimpleNamespace(
                chat=types.SimpleNamespace(completions=types.SimpleNamespace(create=_create)),
                with_options=lambda **_: client,
            )
            return client

        owner_tok = "Bearer " + main.make_token(1, "ownerhash", "owner")
        env = {"NVIDIA_API_KEY": "nvapi-unit", "GROQ_API_KEY": "gsk_unit", "PERPLEXITY_API_KEY": "pplx-unit1234567890"}

        async def _run_failover():
            req_obj = _make_chat_req("Hello friend, tell me a quick joke about robots!", mode="vibe")
            resp = await main.chat(req_obj, _FakeReq(client_ip="10.7.0.1"), x_app_pin="", authorization=owner_tok)
            return [json.loads(line) async for line in resp.body_iterator if line.strip()]

        with mock.patch.dict(os.environ, env, clear=False), \
             mock.patch.object(main, "StreamingResponse", _FakeStreamResp), \
             mock.patch.object(main, "_close_stream_safely", side_effect=_fast_close), \
             mock.patch.object(main, "get_async_pooled_client", side_effect=fake_pool):
            events = asyncio.run(_run_failover())

        self.assertEqual(len(attempts), 2)
        meta_events = [e for e in events if e.get("type") == "meta"]
        self.assertEqual(len(meta_events), 1)
        self.assertEqual(meta_events[0]["model"], attempts[1])
        self.assertEqual(meta_events[0]["provider"], main._infer_provider_name(attempts[1]))
        self.assertEqual(meta_events[0]["failovers"], 1)

        # POST /verify returns structured verification metadata + notes
        v_files = {
            "calc.py": "def add(a, b):\n    return a + b\n",
            "verification_tests/test_calc.py": (
                "import unittest\nfrom calc import add\n"
                "class T(unittest.TestCase):\n"
                "    def test_ok(self):\n"
                "        self.assertEqual(add(2, 3), 5)\n"
            ),
        }
        v_req = types.SimpleNamespace(files=v_files, original_files=None, baseline_test_hash=None) if main.BaseModel is object else main.VerifyRequest(files=v_files)
        v_resp = asyncio.run(main.verify_workspace(v_req, _FakeReq(client_ip="10.7.0.2"), x_app_pin="", authorization=owner_tok))
        self.assertEqual(v_resp["verification_status"], "PASS")
        self.assertIn("verification", v_resp)
        self.assertEqual(v_resp["verification"]["status"], "PASS")
        self.assertTrue(v_resp["verification"]["notes"])

        # /chat verification event includes notes, provider, and model
        gen_reply = (
            "<<<WRITE_FILE: calc.py>>>\ndef add(a, b):\n    return a + b\n<<<END_FILE>>>\n"
            "<<<WRITE_FILE: verification_tests/test_v.py>>>\n"
            "import unittest\nfrom calc import add\nclass T(unittest.TestCase):\n"
            "    def test_ok(self):\n        self.assertEqual(add(1, 2), 3)\n<<<END_FILE>>>\n"
        )

        def fake_builder_pool(base_url, api_key, timeout=30.0, connect_timeout=3.5):
            async def _create(**kw):
                return _FakeChunkStream([_make_chunk(gen_reply)])

            client = types.SimpleNamespace(
                chat=types.SimpleNamespace(completions=types.SimpleNamespace(create=_create)),
                with_options=lambda **_: client,
            )
            return client

        b_kwargs = dict(
            messages=[{"role": "user", "content": "Write calc.py with tests"}],
            files={},
            memory="",
            nodes={},
            effort="medium",
            auto_heal=True,
            image_b64="",
            model_mode="builder",
        )
        b_req = types.SimpleNamespace(**b_kwargs) if main.BaseModel is object else main.ChatRequest(**b_kwargs)

        async def _run_builder():
            resp = await main.chat(b_req, _FakeReq(client_ip="10.7.0.3"), x_app_pin="", authorization=owner_tok)
            return [json.loads(line) async for line in resp.body_iterator if line.strip()]

        with mock.patch.dict(os.environ, env, clear=False), \
             mock.patch.object(main, "StreamingResponse", _FakeStreamResp), \
             mock.patch.object(main, "get_async_pooled_client", side_effect=fake_builder_pool):
            b_events = asyncio.run(_run_builder())

        ver_events = [e for e in b_events if e.get("type") == "verification"]
        self.assertEqual(len(ver_events), 1)
        self.assertEqual(ver_events[0]["status"], "PASS")
        self.assertTrue(ver_events[0]["notes"])
        self.assertEqual(ver_events[0]["provider"], "nvidia")
        self.assertIn("nemotron", ver_events[0]["model"])

    def test_sw_js_and_frontend_verification_and_confirm_modal(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "sw.js"), encoding="utf-8") as fh:
            sw = fh.read()
        self.assertNotIn('"/sw.js"', sw.split("const APP_SHELL =")[1].split("]")[0])
        self.assertIn('if (url.pathname === "/sw.js") return;', sw)
        self.assertIn('const CACHE_NAME = "c7-shell-v4";', sw)

        with open(os.path.join(root, "index.html"), encoding="utf-8") as fh:
            html = fh.read()
        for snippet in (
            "c7WakeBar",
            "provider-pill",
            "let autoHeal = false;",
            'id="healBtn" onclick="toggleHeal()">Auto-Heal: OFF</button>',
            'id="confirmModal"',
            "function showConfirmModal(",
            "confirmed: true",
            "ver-card",
            "ver-hdr-pill",
            "data.verification.notes",
        ):
            self.assertIn(snippet, html, f"Missing expected upgrade snippet: {snippet}")


if __name__ == "__main__":
    unittest.main()
