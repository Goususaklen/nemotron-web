# Pick user-friendly primary filename
import ast
import base64
import difflib
import hashlib
import io
import json
import math
import os
import re
import resource
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SANDBOX_RUNNER_URL = os.environ.get("SANDBOX_RUNNER_URL", "").strip().rstrip("/")
SANDBOX_RUNNER_KEY = os.environ.get("SANDBOX_RUNNER_KEY", "").strip()
VENV_CACHE_DIR = os.environ.get("C7_VENV_CACHE", "/tmp/c7_venvs")

DEFAULT_EXEC_TIMEOUT_SEC = 10.0
MAX_EXEC_TIMEOUT_SEC = 10.0
DEFAULT_TEST_TIMEOUT_SEC = 10.0
MAX_REMOTE_TIMEOUT_SEC = 25.0
MAX_CAPTURE_BYTES = 64 * 1024
MAX_DRAIN_BYTES = MAX_CAPTURE_BYTES * 8
MAX_REMOTE_RESPONSE_BYTES = 25 * 1024 * 1024
MAX_OUTPUT_CHARS = 4000
MAX_TEST_OUTPUT_CHARS = 2500
MAX_LOG_LINES = 80
MAX_LOG_LINE_CHARS = 400


def _clamp_timeout(value: Optional[float], default: float, maximum: float) -> float:
    if value is None or isinstance(value, bool):
        return default
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(parsed) or parsed <= 0.0:
        return default
    return min(parsed, maximum)


def _cap_text(text: str, limit: int) -> Tuple[str, bool]:
    if len(text) <= limit:
        return text, False
    marker = "\n... [output truncated]"
    if limit <= len(marker):
        return text[:limit], True
    return text[: limit - len(marker)] + marker, True


def _cap_logs(logs: List[str]) -> List[str]:
    capped: List[str] = []
    for entry in logs[:MAX_LOG_LINES]:
        line = str(entry)
        if len(line) > MAX_LOG_LINE_CHARS:
            line = line[: MAX_LOG_LINE_CHARS - 3] + "..."
        capped.append(line)
    if len(logs) > MAX_LOG_LINES:
        capped.append(f"[logs] ... ({len(logs) - MAX_LOG_LINES} more log line(s) truncated)")
    return capped


def _kill_process_tree(proc: subprocess.Popen) -> None:
    try:
        if hasattr(os, "killpg") and proc.pid > 0:
            os.killpg(proc.pid, signal.SIGKILL)
            return
    except (ProcessLookupError, PermissionError, OSError):
        pass
    try:
        proc.kill()
    except (ProcessLookupError, OSError):
        pass


def _run_bounded_subprocess(
    cmd: List[str],
    cwd: str,
    env: Dict[str, str],
    timeout_sec: float,
    max_capture_bytes: int = MAX_CAPTURE_BYTES,
) -> Tuple[int, str, str, bool, bool, bool]:
    """Runs a subprocess with strict wall timeout and byte-capped stdout/stderr capture."""
    popen_kwargs: Dict[str, Any] = {
        "cwd": cwd,
        "env": env,
        "preexec_fn": _apply_posix_limits,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "start_new_session": True,
    }
    try:
        proc = subprocess.Popen(cmd, **popen_kwargs)
    except TypeError:
        popen_kwargs.pop("start_new_session", None)
        proc = subprocess.Popen(cmd, **popen_kwargs)

    state = {"truncated": False, "flooded": False}
    state_lock = threading.Lock()
    buffers: Dict[str, bytearray] = {"stdout": bytearray(), "stderr": bytearray()}

    def _drain(pipe: Any, key: str) -> None:
        total_read = 0
        try:
            while True:
                chunk = pipe.read(4096)
                if not chunk:
                    break
                total_read += len(chunk)
                remaining = max_capture_bytes - len(buffers[key])
                if remaining > 0:
                    buffers[key].extend(chunk[:remaining])
                if len(chunk) > remaining:
                    with state_lock:
                        state["truncated"] = True
                if total_read > MAX_DRAIN_BYTES:
                    with state_lock:
                        state["truncated"] = True
                        state["flooded"] = True
                    _kill_process_tree(proc)
                    break
        except Exception:
            pass
        finally:
            try:
                pipe.close()
            except Exception:
                pass

    threads = [
        threading.Thread(target=_drain, args=(proc.stdout, "stdout"), daemon=True),
        threading.Thread(target=_drain, args=(proc.stderr, "stderr"), daemon=True),
    ]
    for t in threads:
        t.start()

    timed_out = False
    try:
        returncode = proc.wait(timeout=timeout_sec)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill_process_tree(proc)
        try:
            proc.wait(timeout=1.5)
        except Exception:
            pass
        returncode = 124

    for t in threads:
        t.join(timeout=1.0)

    with state_lock:
        truncated = bool(state["truncated"])
        flooded = bool(state["flooded"])

    out_text = buffers["stdout"].decode("utf-8", errors="replace")
    err_text = buffers["stderr"].decode("utf-8", errors="replace")
    if flooded and not timed_out:
        returncode = 137 if returncode == 0 else returncode
    return returncode, out_text, err_text, timed_out, truncated, flooded


class _SandboxNoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise RuntimeError("Remote sandbox redirect blocked")


def _host_pip_allowed() -> bool:
    return os.environ.get("C7_ALLOW_HOST_SANDBOX", "").strip().lower() in ("1", "true", "yes")

STDLIB_MODULES = getattr(sys, "stdlib_module_names", set()) | {
    "os", "sys", "json", "re", "math", "time", "datetime", "random", "hashlib",
    "hmac", "base64", "io", "subprocess", "tempfile", "zipfile", "sqlite3",
    "urllib", "http", "pathlib", "typing", "collections", "itertools", "functools",
    "unittest", "asyncio", "dataclasses", "enum", "csv", "statistics", "string",
}

BLOCKED_CALLS = {
    ("os", "system"), ("os", "popen"), ("os", "execv"), ("os", "execl"),
    ("os", "execve"), ("os", "spawnl"), ("os", "spawnve"),
    ("subprocess", "Popen"), ("subprocess", "run"), ("subprocess", "call"),
    ("subprocess", "check_output"), ("subprocess", "check_call"),
    ("ctypes", "CDLL"), ("shutil", "rmtree"),
}

SENSITIVE_PATH_TOKENS = ("c7_users.db", "/etc/passwd", "/etc/shadow", "/proc/", ".env")

ERROR_HINTS = {
    "ModuleNotFoundError": "Add the missing package to requirements.txt so the dependency manager installs it before execution.",
    "ImportError": "Verify the symbol name exists in the imported module or check for circular imports.",
    "SyntaxError": "Check for missing colons, unclosed brackets/quotes, or invalid indentation at the reported line.",
    "IndentationError": "Ensure consistent 4-space indentation across the block.",
    "NameError": "Variable or function is referenced before assignment or misspelled.",
    "TypeError": "Check argument counts and data types passed into the function or operator.",
    "KeyError": "Use dict.get(key) or verify the dictionary contains the expected key.",
    "AttributeError": "Confirm the object is not None and exposes the requested method/attribute.",
    "ZeroDivisionError": "Guard the denominator against 0 before dividing.",
    "AssertionError": "A unit test assertion failed; compare expected vs actual values in the test traceback.",
}

ARTIFACT_MIMES = {
    ".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    ".pdf": "application/pdf",
    ".stl": "model/stl",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".svg": "image/svg+xml",
    ".csv": "text/csv",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".html": "text/html",
    ".zip": "application/zip",
}


def analyze_python_project(files: Dict[str, str]) -> Tuple[bool, List[str], List[str]]:
    """Single-pass AST security scan + third-party dependency extractor."""
    warnings: List[str] = []
    inferred_deps = set()
    explicit_deps: List[str] = []
    has_req_txt = False

    if "requirements.txt" in files and files["requirements.txt"].strip():
        has_req_txt = True
        for raw_line in files["requirements.txt"].splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if re.match(r"^[A-Za-z0-9_.\-\[\]]+([<>=!~]=?[A-Za-z0-9_.*+\-]+)?$", line):
                explicit_deps.append(line)

    for fname, content in files.items():
        if not fname.endswith(".py"):
            continue
        try:
            tree = ast.parse(content, filename=fname)
        except SyntaxError as se:
            return False, [f"SyntaxError in {fname} line {se.lineno}: {se.msg}"], []

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0]
                    if not has_req_txt and root and root not in STDLIB_MODULES and f"{root}.py" not in files:
                        inferred_deps.add(root)
            elif isinstance(node, ast.ImportFrom):
                if node.module == "os":
                    for alias in node.names:
                        if alias.name in ("environ", "environb"):
                            return False, [f"Blocked in {fname} line {node.lineno}: importing os.{alias.name} is forbidden in sandbox."], []
                if not has_req_txt and node.module and node.level == 0:
                    root = node.module.split(".")[0]
                    if root and root not in STDLIB_MODULES and f"{root}.py" not in files:
                        inferred_deps.add(root)
            elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                if node.value.id == "os" and node.attr in ("environ", "environb"):
                    return False, [f"Blocked in {fname} line {node.lineno}: reading os.{node.attr} is forbidden in sandbox."], []
                if (node.value.id, node.attr) in BLOCKED_CALLS:
                    return False, [f"Blocked in {fname} line {node.lineno}: restricted call {node.value.id}.{node.attr} is forbidden in sandbox."], []
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "getattr":
                if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant) and node.args[1].value in ("environ", "environb"):
                    return False, [f"Blocked in {fname} line {node.lineno}: dynamic access to environ is forbidden in sandbox."], []
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                val = node.value
                if "../" in val or "..\\" in val or any(tok in val for tok in SENSITIVE_PATH_TOKENS):
                    return False, [f"Blocked in {fname} line {node.lineno}: access to restricted path '{val[:40]}' is forbidden."], []

    deps = sorted(set(explicit_deps)) if has_req_txt else sorted(inferred_deps)
    return True, warnings, deps


def extract_dependencies(files: Dict[str, str]) -> List[str]:
    _, _, deps = analyze_python_project(files)
    return deps


def static_security_scan(files: Dict[str, str]) -> Tuple[bool, List[str]]:
    safe, msgs, _ = analyze_python_project(files)
    return safe, msgs


def diagnose_traceback(stderr_text: str, files: Dict[str, str]) -> Optional[Dict[str, Any]]:
    """Extracts structured root-cause diagnostics from Python tracebacks."""
    if not stderr_text.strip():
        return None
    tb_matches = re.findall(r'File "([^"]+)", line (\d+), in ([^\n]+)', stderr_text)
    err_match = re.search(r"^([A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception)):\s*(.*)$", stderr_text, re.M)

    err_type = err_match.group(1) if err_match else "RuntimeError"
    err_msg = (err_match.group(2).strip() if err_match else "") or stderr_text.splitlines()[-1][:240]

    target_file = ""
    line_no = 0
    func_name = ""
    code_line = ""

    for fpath, lnum, fn in reversed(tb_matches):
        base = os.path.basename(fpath)
        if base in files:
            target_file = base
            line_no = int(lnum)
            func_name = fn.strip()
            src_lines = files[base].splitlines()
            if 1 <= line_no <= len(src_lines):
                code_line = src_lines[line_no - 1].strip()
            break

    return {
        "error_type": err_type,
        "message": err_msg,
        "file": target_file or next((k for k in files if not k.endswith("__init__.py") and not k.startswith(("generated_tests/", "verification_tests/"))), ""),
        "line": line_no,
        "function": func_name,
        "code_line": code_line,
        "hint": ERROR_HINTS.get(err_type, "Inspect the stack frame and variable state at the reported line."),
    }


def _apply_posix_limits():
    """Applies CPU, heap memory, and file-size ceilings compatible with Linux and Android Bionic."""
    try:
        resource.setrlimit(resource.RLIMIT_CPU, (8, 8))
        resource.setrlimit(resource.RLIMIT_FSIZE, (5 * 1024 * 1024, 5 * 1024 * 1024))
        heap_bytes = 256 * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_DATA, (heap_bytes, heap_bytes))
        if "ANDROID_ROOT" not in os.environ:
            pass  # RLIMIT_NPROC managed by container cgroup to prevent BlockingIOError on nested test runners
    except Exception:
        pass


def _ensure_cached_venv(deps: List[str], logs: List[str]) -> str:
    """Creates or reuses a hash-keyed virtualenv for project dependencies."""
    if not deps:
        return sys.executable
    if not _host_pip_allowed():
        raise RuntimeError(
            "Third-party pip installs are disabled on the host container for security. "
            "Configure SANDBOX_RUNNER_URL or explicitly set C7_ALLOW_HOST_SANDBOX=true in an isolated environment."
        )
    os.makedirs(VENV_CACHE_DIR, exist_ok=True)
    dep_hash = hashlib.sha256("\n".join(deps).encode("utf-8")).hexdigest()[:16]
    venv_dir = os.path.join(VENV_CACHE_DIR, dep_hash)
    py_bin = os.path.join(venv_dir, "bin", "python")

    if os.path.exists(py_bin):
        logs.append(f"[deps] Cache hit ({dep_hash}): {', '.join(deps)}")
        return py_bin

    t0 = time.time()
    logs.append(f"[deps] Creating isolated venv {dep_hash} & installing: {', '.join(deps)}")
    subprocess.run([sys.executable, "-m", "venv", venv_dir], check=True, capture_output=True, timeout=25)
    pip_proc = subprocess.run(
        [py_bin, "-m", "pip", "install", "--disable-pip-version-check", "--no-input", *deps],
        capture_output=True,
        text=True,
        timeout=60,
    )
    elapsed = round((time.time() - t0) * 1000)
    if pip_proc.returncode != 0:
        raise RuntimeError(f"Dependency install failed ({elapsed}ms):\n{pip_proc.stderr[-1200:]}")
    logs.append(f"[deps] Installed {len(deps)} package(s) in {elapsed}ms")
    try:
        entries = sorted(
            [os.path.join(VENV_CACHE_DIR, d) for d in os.listdir(VENV_CACHE_DIR)],
            key=os.path.getmtime,
            reverse=True,
        )
        for stale in entries[4:]:
            shutil.rmtree(stale, ignore_errors=True)
    except Exception:
        pass
    return py_bin


def _collect_artifacts(tmpdir: str, input_files: Dict[str, str]) -> List[Dict[str, Any]]:
    """Captures generated PPTX, PDF, STL, image, or HTML files before sandbox cleanup."""
    artifacts: List[Dict[str, Any]] = []
    for root, _, filenames in os.walk(tmpdir):
        for fn in filenames:
            ext = os.path.splitext(fn)[1].lower()
            if ext not in ARTIFACT_MIMES:
                continue
            full = os.path.join(root, fn)
            rel = os.path.relpath(full, tmpdir)
            if rel in input_files and ext == ".html":
                continue
            size = os.path.getsize(full)
            if size == 0 or size > 4_500_000:
                continue
            with open(full, "rb") as bf:
                raw = bf.read()
            artifacts.append({
                "filename": os.path.basename(rel),
                "mime": ARTIFACT_MIMES[ext],
                "size_kb": round(len(raw) / 1024, 1),
                "b64": base64.b64encode(raw).decode("ascii"),
            })
            if len(artifacts) >= 4:
                return artifacts
    return artifacts


def _run_remote_sandbox(
    entrypoint: str,
    files: Dict[str, str],
    deps: List[str],
    run_tests: bool,
    timeout_sec: float = DEFAULT_EXEC_TIMEOUT_SEC,
) -> Dict[str, Any]:
    """Dispatches execution to an isolated external container/microVM runner service."""
    eff_timeout = _clamp_timeout(timeout_sec, DEFAULT_EXEC_TIMEOUT_SEC, MAX_EXEC_TIMEOUT_SEC)
    payload = json.dumps({
        "language": "python",
        "entrypoint": entrypoint,
        "files": files,
        "dependencies": deps,
        "run_tests": run_tests,
        "timeout_sec": eff_timeout,
        "max_output_chars": MAX_OUTPUT_CHARS,
    }).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if SANDBOX_RUNNER_KEY:
        headers["Authorization"] = f"Bearer {SANDBOX_RUNNER_KEY}"
    req = urllib.request.Request(f"{SANDBOX_RUNNER_URL}/execute", data=payload, headers=headers, method="POST")
    opener = urllib.request.build_opener(_SandboxNoRedirectHandler())
    http_timeout = min(eff_timeout + 10.0, MAX_REMOTE_TIMEOUT_SEC)
    with opener.open(req, timeout=http_timeout) as resp:
        raw = resp.read(MAX_REMOTE_RESPONSE_BYTES + 1)
        if len(raw) > MAX_REMOTE_RESPONSE_BYTES:
            raise RuntimeError("Remote sandbox response exceeded maximum size cap.")
        return json.loads(raw.decode("utf-8"))


def _canonicalize_relpath(raw_path: str) -> Optional[str]:
    if not isinstance(raw_path, str):
        return None
    normalized = raw_path.replace("\\", "/")
    if "\x00" in normalized or normalized.startswith("/") or re.match(r"^[A-Za-z]:", normalized):
        return None
    rel_parts = [p for p in normalized.split("/") if p not in ("", ".")]
    if not rel_parts or ".." in rel_parts:
        return None
    return "/".join(rel_parts)


def _canonicalize_workspace_files(files: Dict[str, str]) -> Tuple[Optional[Dict[str, str]], List[str]]:
    canonical: Dict[str, str] = {}
    errors: List[str] = []
    for raw_fn, content in (files or {}).items():
        canon = _canonicalize_relpath(raw_fn)
        if canon is None:
            errors.append(f"Rejected unsafe or invalid workspace path: {raw_fn!r}")
            continue
        if canon in canonical:
            errors.append(f"Rejected colliding workspace path mapping to '{canon}': {raw_fn!r}")
            continue
        canonical[canon] = content
    if errors:
        return None, errors
    return canonical, []


def execute_build_and_test(
    entrypoint: str,
    files: Dict[str, str],
    run_tests: bool = True,
    confirmed: bool = False,
    timeout_sec: Optional[float] = None,
) -> Dict[str, Any]:
    """Full isolated build, dependency sync, test runner, artifact capture, and diagnostic pipeline."""
    t_start = time.time()
    build_id = f"bld_{int(t_start)}_{os.urandom(3).hex()}"
    eff_timeout = _clamp_timeout(timeout_sec, DEFAULT_EXEC_TIMEOUT_SEC, MAX_EXEC_TIMEOUT_SEC)
    logs: List[str] = [f"[build] Starting {build_id} (entrypoint={entrypoint}, timeout={eff_timeout}s)"]

    # Stage -1: Explicit confirmation check before any code/command execution
    if confirmed is not True:
        msg = "Explicit confirmation required before executing sandbox commands (pass confirmed=True)."
        logs.append(f"[confirm] {msg}")
        return {
            "build_id": build_id,
            "ok": False,
            "exit_code": -1,
            "isolation": "confirmation-guard",
            "confirmation_required": True,
            "duration_ms": round((time.time() - t_start) * 1000),
            "dependencies": [],
            "logs": _cap_logs(logs),
            "tests": {"passed": 0, "failed": 0, "total": 0, "output": ""},
            "artifacts": [],
            "stdout": "",
            "stderr": msg,
            "output": msg,
            "output_truncated": False,
            "diagnosis": None,
        }

    # Stage 0: Canonicalize workspace paths & entrypoint before any scanning or staging
    canonical_files, path_errors = _canonicalize_workspace_files(files)
    canon_entry = _canonicalize_relpath(entrypoint) if entrypoint else None
    if not path_errors and entrypoint and canon_entry is None:
        path_errors.append(f"Rejected unsafe or invalid entrypoint path: {entrypoint!r}")
    if path_errors or canonical_files is None:
        err_out, out_trunc = _cap_text("\n".join(path_errors) or "Invalid workspace paths.", MAX_OUTPUT_CHARS)
        logs.extend([f"[path] {m}" for m in path_errors])
        return {
            "build_id": build_id,
            "ok": False,
            "exit_code": -2,
            "isolation": "path-security-guard",
            "duration_ms": round((time.time() - t_start) * 1000),
            "dependencies": [],
            "logs": _cap_logs(logs),
            "tests": {"passed": 0, "failed": 0, "total": 0, "output": ""},
            "artifacts": [],
            "stdout": "",
            "stderr": err_out,
            "output": err_out,
            "output_truncated": out_trunc,
            "diagnosis": None,
        }
    files = canonical_files
    entrypoint = canon_entry or ""

    # Stage 1: Single-pass AST Security Pre-flight + Dependency Extraction
    safe, scan_msgs, deps = analyze_python_project(files)
    logs.extend([f"[scan] {m}" for m in scan_msgs])
    if not safe:
        diag = diagnose_traceback(scan_msgs[0], files)
        scan_out, out_trunc = _cap_text("\n".join(scan_msgs), MAX_OUTPUT_CHARS)
        return {
            "build_id": build_id,
            "ok": False,
            "exit_code": -2,
            "isolation": "ast-security-guard",
            "duration_ms": round((time.time() - t_start) * 1000),
            "dependencies": deps,
            "logs": _cap_logs(logs),
            "tests": {"passed": 0, "failed": 0, "total": 0, "output": ""},
            "artifacts": [],
            "stdout": "",
            "stderr": scan_out,
            "output": scan_out,
            "output_truncated": out_trunc,
            "diagnosis": diag,
        }

    # Stage 2: Remote Container / MicroVM Runner (if configured)
    if SANDBOX_RUNNER_URL:
        logs.append(f"[sandbox] Dispatching to remote isolated runner: {SANDBOX_RUNNER_URL}")
        try:
            remote = _run_remote_sandbox(entrypoint, files, deps, run_tests, timeout_sec=eff_timeout)
            ok_flag = bool(remote.get("ok"))
            out_str, out_trunc = _cap_text(str(remote.get("output", "")), MAX_OUTPUT_CHARS)
            r_stdout, r_stdout_trunc = _cap_text(str(remote.get("stdout", "")), MAX_OUTPUT_CHARS)
            r_stderr, r_stderr_trunc = _cap_text(str(remote.get("stderr", "")), MAX_OUTPUT_CHARS)
            remote_tests = dict(remote.get("tests") or {"passed": 0, "failed": 0, "total": 0, "output": ""})
            t_out_capped, t_trunc = _cap_text(str(remote_tests.get("output", "")), MAX_TEST_OUTPUT_CHARS)
            remote_tests["output"] = t_out_capped
            r_exit = remote.get("exit_code")
            if not isinstance(r_exit, int) or isinstance(r_exit, bool):
                r_exit = 0 if ok_flag else 1
            return {
                "build_id": remote.get("build_id") or build_id,
                "ok": ok_flag,
                "exit_code": r_exit,
                "isolation": remote.get("isolation") or "remote-container-sandbox",
                "duration_ms": remote.get("duration_ms") or round((time.time() - t_start) * 1000),
                "dependencies": remote.get("dependencies") or deps,
                "logs": _cap_logs(logs + list(remote.get("logs") or [])),
                "tests": remote_tests,
                "artifacts": remote.get("artifacts") or [],
                "stdout": r_stdout,
                "stderr": r_stderr,
                "output": out_str,
                "output_truncated": bool(out_trunc or t_trunc or r_stdout_trunc or r_stderr_trunc or remote.get("output_truncated")),
                "diagnosis": None if ok_flag else (remote.get("diagnosis") or diagnose_traceback(out_str, files)),
            }
        except Exception as re_err:
            logs.append(f"[sandbox] Remote runner unreachable ({re_err}); falling back to hardened local sandbox.")

    # Stage 3: Dependency Resolution
    try:
        py_exec = _ensure_cached_venv(deps, logs)
    except Exception as dep_err:
        err_str, out_trunc = _cap_text(str(dep_err), MAX_OUTPUT_CHARS)
        logs.append(f"[error] {err_str}")
        return {
            "build_id": build_id,
            "ok": False,
            "exit_code": 1,
            "isolation": "hardened-local-rlimit",
            "duration_ms": round((time.time() - t_start) * 1000),
            "dependencies": deps,
            "logs": _cap_logs(logs),
            "tests": {"passed": 0, "failed": 0, "total": 0, "output": ""},
            "artifacts": [],
            "stdout": "",
            "stderr": err_str,
            "output": err_str,
            "output_truncated": out_trunc,
            "diagnosis": diagnose_traceback(err_str, files),
        }

    with tempfile.TemporaryDirectory(prefix="c7_iso_") as tmpdir:
        tmp_root = Path(tmpdir).resolve()
        for fn, content in files.items():
            dest = (tmp_root / fn).resolve()
            if not dest.is_relative_to(tmp_root):
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content, encoding="utf-8")

        scrubbed_env = {
            "PATH": os.path.dirname(py_exec) + ":/usr/local/bin:/usr/bin:/bin",
            "HOME": tmpdir,
            "TMPDIR": tmpdir,
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONUNBUFFERED": "1",
        }

        # Ensure any subdirectory containing test_*.py is an importable Python package before discovery
        for _root, _dirs, _fnames in os.walk(tmpdir):
            if _root != tmpdir and any(fn.startswith("test_") and fn.endswith(".py") for fn in _fnames):
                _init_p = os.path.join(_root, "__init__.py")
                if not os.path.exists(_init_p):
                    open(_init_p, "a", encoding="utf-8").close()

        # Stage 4: Automated Unit Tests
        test_summary = {"passed": 0, "failed": 0, "total": 0, "output": ""}
        test_files = [f for f in files if os.path.basename(f).startswith("test_") and f.endswith(".py")]
        if run_tests and test_files:
            test_timeout = _clamp_timeout(eff_timeout, DEFAULT_TEST_TIMEOUT_SEC, MAX_EXEC_TIMEOUT_SEC)
            logs.append(f"[test] Running unittest discovery across {len(test_files)} test file(s)...")
            t_rc, t_stdout, t_stderr, t_timed_out, t_raw_trunc, t_flooded = _run_bounded_subprocess(
                [py_exec, "-m", "unittest", "discover", "-s", ".", "-p", "test_*.py", "-v"],
                cwd=tmpdir,
                env=scrubbed_env,
                timeout_sec=test_timeout,
            )
            if t_timed_out:
                msg = f"Unit tests timed out ({test_timeout}s CPU/wall limit)."
                logs.append(f"[error] {msg}")
                test_summary = {"passed": 0, "failed": 1, "total": 1, "output": msg}
                return {
                    "build_id": build_id,
                    "ok": False,
                    "exit_code": t_rc,
                    "isolation": "hardened-local-rlimit",
                    "duration_ms": round((time.time() - t_start) * 1000),
                    "dependencies": deps,
                    "logs": _cap_logs(logs),
                    "tests": test_summary,
                    "artifacts": [],
                    "stdout": _cap_text(t_stdout, MAX_OUTPUT_CHARS)[0],
                    "stderr": msg,
                    "output": msg,
                    "output_truncated": bool(t_raw_trunc),
                    "diagnosis": {
                        "error_type": "TimeoutExpired",
                        "message": msg,
                        "file": test_files[0],
                        "line": 0,
                        "hint": "Check for infinite loops or blocking calls in unit tests.",
                    },
                }

            t_out_raw = (t_stdout + "\n" + t_stderr).strip()
            if t_flooded:
                t_out_raw = f"Process terminated: output exceeded sandbox limit.\n{t_out_raw}".strip()
            t_stdout_capped, t_stdout_trunc = _cap_text(t_stdout.strip(), MAX_OUTPUT_CHARS)
            t_stderr_capped, t_stderr_trunc = _cap_text(t_stderr.strip(), MAX_OUTPUT_CHARS)
            t_out_capped, t_out_trunc = _cap_text(t_out_raw, MAX_TEST_OUTPUT_CHARS)
            out_capped, out_trunc = _cap_text(t_out_raw, MAX_OUTPUT_CHARS)
            ran_m = re.search(r"Ran (\d+) test", t_out_raw)
            fail_m = re.search(r"FAILED \((?:failures=(\d+))?(?:,\s*)?(?:errors=(\d+))?\)", t_out_raw)
            total_t = int(ran_m.group(1)) if ran_m else 0
            failed_t = (int(fail_m.group(1) or 0) + int(fail_m.group(2) or 0)) if fail_m else (0 if t_rc == 0 else max(1, total_t))
            passed_t = max(0, total_t - failed_t)
            test_summary = {"passed": passed_t, "failed": failed_t, "total": total_t, "output": t_out_capped}
            logs.append(f"[test] Passed: {passed_t}/{total_t}, Failed: {failed_t}")
            if t_rc != 0:
                return {
                    "build_id": build_id,
                    "ok": False,
                    "exit_code": t_rc,
                    "isolation": "hardened-local-rlimit",
                    "duration_ms": round((time.time() - t_start) * 1000),
                    "dependencies": deps,
                    "logs": _cap_logs(logs),
                    "tests": test_summary,
                    "artifacts": [],
                    "stdout": t_stdout_capped,
                    "stderr": t_stderr_capped,
                    "output": out_capped,
                    "output_truncated": bool(t_raw_trunc or out_trunc or t_out_trunc or t_stdout_trunc or t_stderr_trunc),
                    "diagnosis": diagnose_traceback(t_out_raw, files),
                }

        # If entrypoint itself is a test_*.py file and tests just passed, skip duplicate execution
        if entrypoint and os.path.basename(entrypoint).startswith("test_") and test_summary["total"] > 0:
            out_capped, out_trunc = _cap_text(test_summary["output"], MAX_OUTPUT_CHARS)
            return {
                "build_id": build_id,
                "ok": True,
                "exit_code": 0,
                "isolation": "hardened-local-rlimit",
                "duration_ms": round((time.time() - t_start) * 1000),
                "dependencies": deps,
                "logs": _cap_logs(logs),
                "tests": test_summary,
                "artifacts": [],
                "stdout": _cap_text(t_stdout.strip(), MAX_OUTPUT_CHARS)[0] if test_files else "",
                "stderr": _cap_text(t_stderr.strip(), MAX_OUTPUT_CHARS)[0] if test_files else "",
                "output": out_capped,
                "output_truncated": bool(out_trunc),
                "diagnosis": None,
            }

        # Stage 5: Execute Entrypoint
        target_path = (tmp_root / entrypoint).resolve() if entrypoint else None
        if target_path is None or not target_path.is_relative_to(tmp_root) or not target_path.exists():
            msg = f"Entrypoint {entrypoint} not found in workspace."
            logs.append(f"[error] {msg}")
            return {
                "build_id": build_id,
                "ok": False,
                "exit_code": 1,
                "isolation": "hardened-local-rlimit",
                "duration_ms": round((time.time() - t_start) * 1000),
                "dependencies": deps,
                "logs": _cap_logs(logs),
                "tests": test_summary,
                "artifacts": [],
                "stdout": "",
                "stderr": msg,
                "output": msg,
                "output_truncated": False,
                "diagnosis": None,
            }
        target = str(target_path)

        logs.append(f"[run] Executing {entrypoint} in scrubbed sandbox...")
        rc, p_stdout, p_stderr, timed_out, raw_trunc, flooded = _run_bounded_subprocess(
            [py_exec, target],
            cwd=tmpdir,
            env=scrubbed_env,
            timeout_sec=eff_timeout,
        )
        if timed_out:
            msg = f"Execution timed out ({eff_timeout}s CPU/wall limit)."
            logs.append(f"[error] {msg}")
            return {
                "build_id": build_id,
                "ok": False,
                "exit_code": rc,
                "isolation": "hardened-local-rlimit",
                "duration_ms": round((time.time() - t_start) * 1000),
                "dependencies": deps,
                "logs": _cap_logs(logs),
                "tests": test_summary,
                "artifacts": [],
                "stdout": _cap_text(p_stdout, MAX_OUTPUT_CHARS)[0],
                "stderr": msg,
                "output": msg,
                "output_truncated": bool(raw_trunc),
                "diagnosis": {"error_type": "TimeoutExpired", "message": msg, "file": entrypoint, "line": 0, "hint": "Check for infinite loops or blocking network calls."},
            }

        combined_raw = (p_stdout + ("\n" + p_stderr if p_stderr else "")).strip() or "(No output)"
        if flooded:
            combined_raw = f"Process terminated: output exceeded sandbox limit.\n{combined_raw}"
            logs.append("[error] Process terminated: output exceeded sandbox limit.")
        p_stdout_capped, stdout_trunc = _cap_text(p_stdout.strip(), MAX_OUTPUT_CHARS)
        p_stderr_capped, stderr_trunc = _cap_text(p_stderr.strip(), MAX_OUTPUT_CHARS)
        combined_capped, out_trunc = _cap_text(combined_raw, MAX_OUTPUT_CHARS)
        ok = rc == 0
        logs.append(f"[run] Exited with code {rc}")
        if raw_trunc or out_trunc:
            logs.append(f"[run] Output capped at {MAX_OUTPUT_CHARS} chars / {MAX_CAPTURE_BYTES} bytes per stream.")
        artifacts = _collect_artifacts(tmpdir, files) if ok else []
        if artifacts:
            logs.append(f"[artifact] Captured {len(artifacts)} output file(s): {', '.join(a['filename'] for a in artifacts)}")
        return {
            "build_id": build_id,
            "ok": ok,
            "exit_code": rc,
            "isolation": "hardened-local-rlimit",
            "duration_ms": round((time.time() - t_start) * 1000),
            "dependencies": deps,
            "logs": _cap_logs(logs),
            "tests": test_summary,
            "artifacts": artifacts,
            "stdout": p_stdout_capped,
            "stderr": p_stderr_capped,
            "output": combined_capped,
            "output_truncated": bool(raw_trunc or out_trunc or stdout_trunc or stderr_trunc),
            "diagnosis": None if ok else diagnose_traceback(p_stderr or combined_raw, files),
        }


def build_export_archive(files: Dict[str, str], last_report: Optional[Dict[str, Any]] = None) -> io.BytesIO:
    """Packages workspace files + auto-generated requirements.txt, Dockerfile, .env.example & BUILD_REPORT.md."""
    deps = extract_dependencies(files)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for fn, content in files.items():
            zf.writestr(fn.lstrip("/"), content)

        if "requirements.txt" not in files:
            zf.writestr("requirements.txt", ("\n".join(deps) + "\n") if deps else "# Standard library only\n")

        if "Dockerfile" not in files:
            entry = "main.py" if "main.py" in files else next((f for f in files if f.endswith(".py")), "main.py")
            dockerfile = (
                "FROM python:3.11-slim\n"
                "WORKDIR /app\n"
                "COPY requirements.txt .\n"
                "RUN pip install --no-cache-dir -r requirements.txt\n"
                "COPY . .\n"
                "RUN useradd -m runner && chown -R runner:runner /app\n"
                "USER runner\n"
                f'CMD ["python", "{entry}"]\n'
            )
            zf.writestr("Dockerfile", dockerfile)

        if ".env.example" not in files:
            zf.writestr(".env.example", "# Add required environment variables here\nAPP_ENV=production\n")

        if last_report:
            report_md = (
                f"# C7 Build & Test Report (`{last_report.get('build_id', 'n/a')}`)\n\n"
                f"- **Status:** {'PASSED' if last_report.get('ok') else 'FAILED'}\n"
                f"- **Isolation:** `{last_report.get('isolation', 'sandbox')}`\n"
                f"- **Duration:** {last_report.get('duration_ms', 0)} ms\n"
                f"- **Dependencies:** {', '.join(last_report.get('dependencies', [])) or 'None'}\n"
                f"- **Tests:** {last_report.get('tests', {}).get('passed', 0)} passed / {last_report.get('tests', {}).get('total', 0)} total\n\n"
                "## Build Logs\n```text\n" + "\n".join(last_report.get("logs", [])) + "\n```\n\n"
                "## Output\n```text\n" + str(last_report.get("output", "")) + "\n```\n"
            )
            zf.writestr("BUILD_REPORT.md", report_md)

    buf.seek(0)
    return buf


def compute_workspace_diff(base_files: Dict[str, str], current_files: Dict[str, str]) -> Dict[str, Any]:
    """Generates unified git-style diffs and line stats across all workspace files."""
    all_paths = sorted(set(base_files.keys()) | set(current_files.keys()))
    file_diffs: List[Dict[str, Any]] = []
    total_added = 0
    total_removed = 0

    for path in all_paths:
        old_txt = base_files.get(path)
        new_txt = current_files.get(path)
        if old_txt == new_txt:
            continue

        status = "modified"
        if old_txt is None:
            status = "added"
        elif new_txt is None:
            status = "deleted"

        old_lines = (old_txt or "").splitlines(keepends=True)
        new_lines = (new_txt or "").splitlines(keepends=True)
        diff_lines = list(
            difflib.unified_diff(
                old_lines,
                new_lines,
                fromfile=f"a/{path}",
                tofile=f"b/{path}",
                n=3,
            )
        )
        added = sum(1 for l in diff_lines if l.startswith("+") and not l.startswith("+++"))
        removed = sum(1 for l in diff_lines if l.startswith("-") and not l.startswith("---"))
        total_added += added
        total_removed += removed
        file_diffs.append({
            "path": path,
            "status": status,
            "added": added,
            "removed": removed,
            "patch": "".join(diff_lines),
        })

    return {
        "changed_files": len(file_diffs),
        "added": total_added,
        "removed": total_removed,
        "files": file_diffs,
    }


def _gh_api(method: str, url: str, token: str = "", payload: Optional[dict] = None) -> dict:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "C7-GousuLab-Workspace",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token.strip()}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=18) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as he:
        detail = he.read().decode("utf-8", errors="ignore")
        try:
            msg = json.loads(detail).get("message", detail)
        except Exception:
            msg = detail or str(he)
        raise RuntimeError(f"GitHub API {he.code}: {msg}")


def parse_github_repo(repo_input: str) -> Tuple[str, str]:
    clean = repo_input.strip().rstrip("/")
    clean = re.sub(r"\.git$", "", clean)
    m = re.search(r"github\.com[:/]([^/]+)/([^/]+)$", clean)
    if m:
        return m.group(1), m.group(2)
    if "/" in clean and " " not in clean and len(clean.split("/")) == 2:
        owner, repo = clean.split("/", 1)
        return owner, repo
    raise ValueError("Enter a valid GitHub repo (e.g. owner/repo or https://github.com/owner/repo).")


def github_pull_repo(repo_input: str, branch: str = "main", token: str = "") -> Dict[str, Any]:
    """Pulls text/code files from a GitHub repository branch into the workspace."""
    owner, repo = parse_github_repo(repo_input)
    ref_data = _gh_api("GET", f"https://api.github.com/repos/{owner}/{repo}/git/ref/heads/{branch}", token)
    commit_sha = ref_data["object"]["sha"]
    commit_data = _gh_api("GET", f"https://api.github.com/repos/{owner}/{repo}/git/commits/{commit_sha}", token)
    tree_sha = commit_data["tree"]["sha"]
    tree_data = _gh_api("GET", f"https://api.github.com/repos/{owner}/{repo}/git/trees/{tree_sha}?recursive=1", token)

    pulled: Dict[str, str] = {}
    for item in tree_data.get("tree", []):
        if item.get("type") != "blob" or len(pulled) >= 35:
            continue
        if item.get("size", 0) > 90_000:
            continue
        path = item["path"]
        blob = _gh_api("GET", f"https://api.github.com/repos/{owner}/{repo}/git/blobs/{item['sha']}", token)
        if blob.get("encoding") == "base64":
            try:
                pulled[path] = base64.b64decode(blob["content"]).decode("utf-8")
            except UnicodeDecodeError:
                continue

    return {
        "owner": owner,
        "repo": repo,
        "branch": branch,
        "commit_sha": commit_sha[:8],
        "files": pulled,
    }


def github_push_repo(
    repo_input: str,
    branch: str,
    token: str,
    commit_message: str,
    files: Dict[str, str],
) -> Dict[str, Any]:
    """Creates an atomic multi-file commit on GitHub using the Git Data API."""
    if not token.strip():
        raise ValueError("A GitHub Personal Access Token (repo scope) is required to push commits.")
    owner, repo = parse_github_repo(repo_input)
    ref_url = f"https://api.github.com/repos/{owner}/{repo}/git/ref/heads/{branch}"
    ref_data = _gh_api("GET", ref_url, token)
    parent_sha = ref_data["object"]["sha"]
    parent_commit = _gh_api("GET", f"https://api.github.com/repos/{owner}/{repo}/git/commits/{parent_sha}", token)
    base_tree_sha = parent_commit["tree"]["sha"]

    tree_entries = []
    for path, content in files.items():
        clean_path = path.lstrip("/")
        if not clean_path:
            continue
        blob_res = _gh_api(
            "POST",
            f"https://api.github.com/repos/{owner}/{repo}/git/blobs",
            token,
            {"content": content, "encoding": "utf-8"},
        )
        tree_entries.append({
            "path": clean_path,
            "mode": "100644",
            "type": "blob",
            "sha": blob_res["sha"],
        })

    new_tree = _gh_api(
        "POST",
        f"https://api.github.com/repos/{owner}/{repo}/git/trees",
        token,
        {"base_tree": base_tree_sha, "tree": tree_entries},
    )
    new_commit = _gh_api(
        "POST",
        f"https://api.github.com/repos/{owner}/{repo}/git/commits",
        token,
        {
            "message": commit_message.strip() or "Sync workspace from C7 • Gousu-Lab",
            "tree": new_tree["sha"],
            "parents": [parent_sha],
        },
    )
    _gh_api("PATCH", ref_url, token, {"sha": new_commit["sha"], "force": False})
    return {
        "owner": owner,
        "repo": repo,
        "branch": branch,
        "commit_sha": new_commit["sha"][:8],
        "files_pushed": len(tree_entries),
    }
