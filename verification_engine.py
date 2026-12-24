import ast
import difflib
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple


FORBIDDEN_CALLS = {
    ("os", "system"),
    ("os", "popen"),
    ("os", "spawnl"),
    ("os", "spawnle"),
    ("os", "execl"),
    ("os", "execle"),
    ("subprocess", "Popen"),
    ("subprocess", "run"),
    ("subprocess", "call"),
    ("subprocess", "check_output"),
    ("shutil", "rmtree"),
}
FORBIDDEN_BUILTINS = {"eval", "exec", "compile", "__import__"}
SENSITIVE_TOKENS = ("/etc/passwd", "/etc/shadow", ".env", "id_rsa", "RENDER_", "API_KEY")
MAX_VERIFY_OUTPUT_CHARS = 32_000
MAX_VERIFY_NOTES = 12


def _cap_verify_output(text: str, limit: int = MAX_VERIFY_OUTPUT_CHARS) -> str:
    if len(text) <= limit:
        return text
    marker = "\n... [output truncated]"
    return text[: max(0, limit - len(marker))] + marker


def _build_verification_notes(
    status: str,
    reason: str,
    static_analysis_issues: List[str],
    tests_tampered: bool,
    extra_notes: Optional[List[str]] = None,
) -> List[str]:
    notes: List[str] = []

    def _add(raw: str) -> None:
        cleaned = str(raw or "").strip()
        if not cleaned:
            return
        if len(cleaned) > 240:
            cleaned = cleaned[:237] + "..."
        if cleaned not in notes and len(notes) < MAX_VERIFY_NOTES:
            notes.append(cleaned)

    if reason:
        _add(reason)
    if tests_tampered:
        _add("Verification tests were modified after sealing; integrity check failed.")
    for issue in static_analysis_issues[:10]:
        _add(issue)
    if extra_notes:
        for note in extra_notes:
            _add(note)
    if not notes and status:
        _add(f"Verification status: {status}")
    return notes


def _canonical_hash(file_map: Dict[str, str]) -> str:
    """Deterministic SHA-256 hash over sorted relative file paths and contents."""
    h = hashlib.sha256()
    for path in sorted(file_map.keys()):
        h.update(path.encode("utf-8"))
        h.update(b"\x00")
        h.update(file_map[path].encode("utf-8"))
        h.update(b"\x00")
    return h.hexdigest()


def is_verification_test_path(path: str) -> bool:
    norm = path.replace("\\", "/").lstrip("./")
    return norm.startswith("verification_tests/") or norm.startswith("verify_")


def is_generated_test_path(path: str) -> bool:
    norm = path.replace("\\", "/").lstrip("./")
    if is_verification_test_path(norm):
        return False
    base = os.path.basename(norm)
    return norm.startswith("generated_tests/") or (base.startswith("test_") and base.endswith(".py"))


def _is_safe_rel_path(path: str) -> bool:
    if not path or "\x00" in path:
        return False
    norm = path.replace("\\", "/")
    if norm.startswith("/") or re.match(r"^[A-Za-z]:", norm):
        return False
    parts = [p for p in norm.split("/") if p not in ("", ".")]
    return bool(parts) and ".." not in parts


def partition_workspace(files: Dict[str, str]) -> Tuple[Dict[str, str], Dict[str, str], Dict[str, str]]:
    """Separates workspace files into (source_files, generated_tests, verification_tests)."""
    source_files: Dict[str, str] = {}
    generated_tests: Dict[str, str] = {}
    verification_tests: Dict[str, str] = {}

    for path, content in files.items():
        if not _is_safe_rel_path(path):
            raise ValueError(f"Unsafe workspace file path rejected: {path!r}")
        norm = path.replace("\\", "/").lstrip("./")
        if norm == "verification_report.json":
            continue
        if is_verification_test_path(norm):
            verification_tests[norm] = content
        elif is_generated_test_path(norm):
            generated_tests[norm] = content
        else:
            source_files[norm] = content

    return source_files, generated_tests, verification_tests


def run_static_analysis(files: Dict[str, str]) -> Tuple[bool, List[str]]:
    """AST static analysis executed strictly before any code execution."""
    issues: List[str] = []
    for fname, content in sorted(files.items()):
        if not fname.endswith(".py"):
            continue
        try:
            tree = ast.parse(content, filename=fname)
        except SyntaxError as exc:
            issues.append(f"SyntaxError in {fname}:{exc.lineno}: {exc.msg}")
            continue

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in ("ctypes", "pty", "socket"):
                        issues.append(f"Blocked import '{alias.name}' in {fname}:{node.lineno}")
            elif isinstance(node, ast.ImportFrom):
                if node.module in ("ctypes", "pty", "socket"):
                    issues.append(f"Blocked import from '{node.module}' in {fname}:{node.lineno}")
                if node.module == "os":
                    for alias in node.names:
                        if alias.name in ("environ", "environb", "system", "popen"):
                            issues.append(f"Blocked os.{alias.name} import in {fname}:{node.lineno}")
            elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                if node.value.id == "os" and node.attr in ("environ", "environb"):
                    issues.append(f"Blocked os.{node.attr} access in {fname}:{node.lineno}")
                if (node.value.id, node.attr) in FORBIDDEN_CALLS:
                    issues.append(f"Blocked call {node.value.id}.{node.attr} in {fname}:{node.lineno}")
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                if node.func.id in FORBIDDEN_BUILTINS:
                    issues.append(f"Blocked builtin '{node.func.id}' in {fname}:{node.lineno}")
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                if "../" in node.value or "..\\" in node.value or any(t in node.value for t in SENSITIVE_TOKENS):
                    issues.append(f"Blocked sensitive path/token in {fname}:{node.lineno}")

    return (len(issues) == 0), issues


def compare_source_versions(
    original_sources: Dict[str, str],
    repaired_sources: Dict[str, str],
) -> Dict[str, object]:
    """Computes hashes, unified diffs, and line delta metrics between original and repaired source."""
    all_paths = sorted(set(original_sources.keys()) | set(repaired_sources.keys()))
    diffs: Dict[str, str] = {}
    added_lines = 0
    removed_lines = 0
    changed_files: List[str] = []

    for path in all_paths:
        orig_lines = original_sources.get(path, "").splitlines(keepends=True)
        rep_lines = repaired_sources.get(path, "").splitlines(keepends=True)
        if orig_lines == rep_lines:
            continue
        changed_files.append(path)
        patch_lines = list(
            difflib.unified_diff(
                orig_lines,
                rep_lines,
                fromfile=f"a/{path}",
                tofile=f"b/{path}",
            )
        )
        for line in patch_lines:
            if line.startswith("+") and not line.startswith("+++"):
                added_lines += 1
            elif line.startswith("-") and not line.startswith("---"):
                removed_lines += 1
        diffs[path] = "".join(patch_lines)

    return {
        "original_source_hash": _canonical_hash(original_sources),
        "repaired_source_hash": _canonical_hash(repaired_sources),
        "source_changed": len(changed_files) > 0,
        "changed_files": changed_files,
        "added_lines": added_lines,
        "removed_lines": removed_lines,
        "diffs": diffs,
    }


def _parse_unittest_counts(stdout: str, stderr: str) -> Tuple[int, int, int]:
    """Extracts (passed, failed, skipped) from Python unittest verbose output."""
    combined = f"{stdout}\n{stderr}"
    ran_match = re.search(r"Ran (\d+) tests? in ", combined)
    total_ran = int(ran_match.group(1)) if ran_match else 0

    failures = 0
    errors = 0
    skipped = 0

    fail_m = re.search(r"failures=(\d+)", combined)
    if fail_m:
        failures = int(fail_m.group(1))
    err_m = re.search(r"errors=(\d+)", combined)
    if err_m:
        errors = int(err_m.group(1))
    skip_m = re.search(r"skipped=(\d+)", combined)
    if skip_m:
        skipped = int(skip_m.group(1))

    failed = failures + errors
    passed = max(0, total_ran - failed - skipped)
    return passed, failed, skipped


@dataclass
class VerificationReport:
    source_hash: str
    test_hash: str
    execution_exit_code: int
    passed: int
    failed: int
    skipped: int
    execution_time: float
    verification_status: str  # "PASS" | "FAIL" | "UNVERIFIED"
    original_source_hash: str = ""
    baseline_test_hash: str = ""
    tests_tampered: bool = False
    static_analysis_ok: bool = False
    static_analysis_issues: List[str] = field(default_factory=list)
    source_comparison: Dict[str, object] = field(default_factory=dict)
    stdout: str = ""
    stderr: str = ""
    reason: str = ""
    notes: List[str] = field(default_factory=list)

    def to_metadata(
        self,
        tampered_override: Optional[bool] = None,
        extra_notes: Optional[List[str]] = None,
    ) -> Dict[str, object]:
        tampered = self.tests_tampered if tampered_override is None else bool(tampered_override)
        return {
            "status": self.verification_status,
            "passed": self.passed,
            "failed": self.failed,
            "skipped": self.skipped,
            "exit_code": self.execution_exit_code,
            "execution_time": self.execution_time,
            "source_hash": self.source_hash[:12],
            "test_hash": self.test_hash[:12],
            "tampered": tampered,
            "static_analysis_ok": self.static_analysis_ok,
            "static_analysis_issues": list(self.static_analysis_issues[:10]),
            "reason": self.reason,
            "notes": _build_verification_notes(
                self.verification_status,
                self.reason,
                self.static_analysis_issues,
                tampered,
                extra_notes=extra_notes,
            ),
        }

    def to_json(self) -> str:
        payload = asdict(self)
        return json.dumps(payload, indent=2, sort_keys=False)


class IndependentVerificationEngine:
    """
    Isolated, tamper-evident verification engine that separates generated tests
    from immutable verification tests and requires real execution evidence for PASS.
    """

    def __init__(self, timeout_sec: float = 15.0):
        self.timeout_sec = timeout_sec

    def seal_verification_tests(self, files: Dict[str, str]) -> Tuple[Dict[str, str], str]:
        """Captures an immutable snapshot and SHA-256 baseline hash of verification tests."""
        _, _, verification_tests = partition_workspace(files)
        sealed_copy = dict(verification_tests)
        return sealed_copy, _canonical_hash(sealed_copy)

    def apply_auto_heal_patch(
        self,
        current_files: Dict[str, str],
        proposed_edits: Dict[str, str],
        sealed_verification_tests: Dict[str, str],
    ) -> Tuple[Dict[str, str], List[str]]:
        """
        Applies auto-healing edits ONLY to source files and generated tests.
        Any attempt to modify, add, or delete verification tests is blocked and logged.
        """
        updated = dict(current_files)
        blocked_attempts: List[str] = []

        for path, new_content in proposed_edits.items():
            norm = path.replace("\\", "/").lstrip("./")
            if is_verification_test_path(norm):
                blocked_attempts.append(norm)
                continue
            updated[norm] = new_content

        # Enforce immutability: purge any verification test paths and restore sealed oracle verbatim
        for existing in list(updated.keys()):
            if is_verification_test_path(existing):
                del updated[existing]
        for vpath, vcontent in sealed_verification_tests.items():
            updated[vpath] = vcontent

        return updated, blocked_attempts

    def verify(
        self,
        files: Dict[str, str],
        original_files: Optional[Dict[str, str]] = None,
        baseline_test_hash: Optional[str] = None,
        write_report_path: Optional[str] = None,
    ) -> VerificationReport:
        try:
            source_files, _generated_tests, verification_tests = partition_workspace(files)
            orig_sources, _, _ = partition_workspace(original_files if original_files is not None else files)
        except ValueError as path_err:
            reason = "Unsafe workspace file path rejected before execution."
            issues = [str(path_err)]
            report = VerificationReport(
                source_hash="",
                test_hash="",
                execution_exit_code=-2,
                passed=0,
                failed=0,
                skipped=0,
                execution_time=0.0,
                verification_status="UNVERIFIED",
                baseline_test_hash=baseline_test_hash or "",
                tests_tampered=False,
                static_analysis_ok=False,
                static_analysis_issues=issues,
                reason=reason,
                notes=_build_verification_notes("UNVERIFIED", reason, issues, False),
            )
            self._persist_report(report, write_report_path)
            return report

        source_hash = _canonical_hash(source_files)
        test_hash = _canonical_hash(verification_tests)
        comparison = compare_source_versions(orig_sources, source_files)

        # Check 1: Must have verification tests separated from generated tests
        if not verification_tests:
            reason = "No verification_tests found; generated tests alone cannot grant PASS."
            report = VerificationReport(
                source_hash=source_hash,
                test_hash=test_hash,
                execution_exit_code=-1,
                passed=0,
                failed=0,
                skipped=0,
                execution_time=0.0,
                verification_status="UNVERIFIED",
                original_source_hash=comparison["original_source_hash"],
                baseline_test_hash=baseline_test_hash or "",
                tests_tampered=False,
                static_analysis_ok=False,
                source_comparison=comparison,
                reason=reason,
                notes=_build_verification_notes("UNVERIFIED", reason, [], False),
            )
            self._persist_report(report, write_report_path)
            return report

        # Check 2: Detect post-generation tampering of verification tests
        if baseline_test_hash is not None and test_hash != baseline_test_hash:
            reason = "Verification test tampering detected: test_hash does not match baseline_test_hash."
            report = VerificationReport(
                source_hash=source_hash,
                test_hash=test_hash,
                execution_exit_code=-1,
                passed=0,
                failed=0,
                skipped=0,
                execution_time=0.0,
                verification_status="UNVERIFIED",
                original_source_hash=comparison["original_source_hash"],
                baseline_test_hash=baseline_test_hash,
                tests_tampered=True,
                static_analysis_ok=False,
                source_comparison=comparison,
                reason=reason,
                notes=_build_verification_notes("UNVERIFIED", reason, [], True),
            )
            self._persist_report(report, write_report_path)
            return report

        # Check 3: Run static analysis BEFORE execution
        analysis_targets = {**source_files, **verification_tests}
        static_ok, static_issues = run_static_analysis(analysis_targets)
        if not static_ok:
            reason = "Static analysis failed; execution aborted."
            report = VerificationReport(
                source_hash=source_hash,
                test_hash=test_hash,
                execution_exit_code=-2,
                passed=0,
                failed=0,
                skipped=0,
                execution_time=0.0,
                verification_status="UNVERIFIED",
                original_source_hash=comparison["original_source_hash"],
                baseline_test_hash=baseline_test_hash or test_hash,
                tests_tampered=False,
                static_analysis_ok=False,
                static_analysis_issues=static_issues,
                source_comparison=comparison,
                reason=reason,
                notes=_build_verification_notes("UNVERIFIED", reason, static_issues, False),
            )
            self._persist_report(report, write_report_path)
            return report

        # Check 4: Execute verification tests inside a fresh isolated environment
        stdout = ""
        stderr = ""
        exit_code = -1
        start_time = time.monotonic()

        with tempfile.TemporaryDirectory(prefix="c7_verify_") as iso_dir:
            iso_root = Path(iso_dir).resolve()
            for rel_path, content in {**source_files, **verification_tests}.items():
                dest = (iso_root / rel_path).resolve()
                if not dest.is_relative_to(iso_root):
                    raise ValueError(f"Path traversal blocked: {rel_path!r}")
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(content, encoding="utf-8")

            verify_dir = os.path.join(iso_dir, "verification_tests")
            if os.path.isdir(verify_dir):
                open(os.path.join(verify_dir, "__init__.py"), "a", encoding="utf-8").close()
            start_dir = verify_dir if os.path.isdir(verify_dir) else iso_dir
            pattern = "test_*.py" if os.path.isdir(verify_dir) else "verify_*.py"

            isolated_env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": iso_dir,
                "TMPDIR": iso_dir,
                "PYTHONPATH": iso_dir,
                "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHONSAFEPATH": "1",
            }

            try:
                proc = subprocess.run(
                    [sys.executable, "-m", "unittest", "discover", "-s", start_dir, "-t", iso_dir, "-p", pattern, "-v"],
                    cwd=iso_dir,
                    env=isolated_env,
                    capture_output=True,
                    text=True,
                    timeout=self.timeout_sec,
                )
                stdout = proc.stdout or ""
                stderr = proc.stderr or ""
                exit_code = proc.returncode
            except subprocess.TimeoutExpired as exc:
                stdout = (exc.stdout or "") if isinstance(exc.stdout, str) else ""
                stderr = f"Verification execution timed out after {self.timeout_sec}s"
                exit_code = 124

        exec_time = round(time.monotonic() - start_time, 6)
        passed, failed, skipped = _parse_unittest_counts(stdout, stderr)

        # Check 5: Never report PASS without concrete execution evidence
        has_execution_evidence = (passed + failed) > 0 and exec_time > 0.0
        if exit_code == 124 or not has_execution_evidence:
            status = "UNVERIFIED"
            reason = "No verifiable test execution evidence produced (0 tests ran or timeout)."
        elif exit_code == 0 and passed > 0 and failed == 0:
            status = "PASS"
            reason = f"All {passed} verification test(s) passed in isolated execution."
        else:
            status = "FAIL"
            reason = f"Verification failed ({failed} failed, {passed} passed, exit code {exit_code})."

        report = VerificationReport(
            source_hash=source_hash,
            test_hash=test_hash,
            execution_exit_code=exit_code,
            passed=passed,
            failed=failed,
            skipped=skipped,
            execution_time=exec_time,
            verification_status=status,
            original_source_hash=comparison["original_source_hash"],
            baseline_test_hash=baseline_test_hash or test_hash,
            tests_tampered=False,
            static_analysis_ok=True,
            static_analysis_issues=[],
            source_comparison=comparison,
            stdout=_cap_verify_output(stdout),
            stderr=_cap_verify_output(stderr),
            reason=reason,
            notes=_build_verification_notes(status, reason, [], False),
        )
        self._persist_report(report, write_report_path)
        return report

    @staticmethod
    def _persist_report(report: VerificationReport, path: Optional[str]) -> None:
        if not path:
            return
        parent = os.path.dirname(os.path.abspath(path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(report.to_json())
