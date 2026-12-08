

import base64
import difflib
import urllib.error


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
