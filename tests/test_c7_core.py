import os
import sys
import tempfile
import types
import unittest

os.environ.setdefault("AUTH_SECRET", "unit-test-secret-key-c7-v21")
os.environ.setdefault("APP_PIN", "998877")
os.environ.setdefault("C7_DB_PATH", os.path.join(tempfile.gettempdir(), "c7_v21_test.db"))

# Provide minimal stubs only when running in a lightweight local shell (e.g., Termux) without web deps
for mod_name in ("fastapi", "fastapi.middleware", "fastapi.middleware.cors", "fastapi.middleware.gzip", "fastapi.responses", "openai", "pydantic"):
    if mod_name not in sys.modules:
        try:
            __import__(mod_name)
        except ImportError:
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
        self.assertEqual(main.make_provider_timeout(12.0), 12.0)
        self.assertIsInstance(main._http2_supported(), bool)
        self.assertEqual(main._build_turso_payload("SELECT 1", (42,))["requests"][0]["stmt"]["args"][0]["type"], "integer")


if __name__ == "__main__":
    unittest.main()
