"""``gh_commit_files``: several file changes on one branch in one commit, one approval.

The commit is built with the Git Data API on top of ``base_sha``, the branch tip the agent read
(and the approver saw the diff against). The branch then moves only as a fast-forward from that
commit: if it moved in the meantime GitHub refuses the update and nothing changes on the branch.

``parse_files`` is shared by the executor and the approval preview, so both read the same
changes. Every failure is an ``ExecutionError`` with fixed, public text: it never carries a
GitHub response body.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from agentpass.executor import ExecutionError

MAX_FILES = 300
MAX_PATH = 1024
MAX_CONTENT_CHARS = 1_400_000  # base64 per file, as gh_put_contents
BLOB_CONCURRENCY = 4
FILE_MODE = "100644"
_FILE_KEYS = {"path", "content", "delete"}
_UNWRITABLE_MODES = {"120000": "symlink", "160000": "submodule"}

# (method, path, json body, query) -> (HTTP status, parsed JSON)
GitHubCall = Callable[..., Awaitable[tuple[int, Any]]]


@dataclass(frozen=True)
class FileChange:
    path: str
    data: bytes | None  # None: delete
    content: str = ""  # the base64 as sent, for the blob upload

    @property
    def delete(self) -> bool:
        return self.data is None


def blob_sha(data: bytes) -> str:
    """The git blob id of *data*: what GitHub would store for it."""
    return hashlib.sha1(b"blob %d\x00" % len(data) + data, usedforsecurity=False).hexdigest()


def _check_path(i: int, path: Any) -> str:
    if not isinstance(path, str) or not path:
        raise ValueError(f"files[{i}]: path must be a non-empty string")
    bad = (
        len(path) > MAX_PATH
        or path.startswith("/")
        or "\\" in path
        or any(ord(c) < 0x20 or ord(c) == 0x7F for c in path)
        or any(seg in ("", ".", "..") or seg.lower() == ".git" for seg in path.split("/"))
    )
    if bad:
        raise ValueError(
            f"files[{i}]: path {path!r} must be relative, without empty, '.', '..' or .git "
            "segments, backslashes or control characters"
        )
    return path


def parse_files(files: Any) -> list[FileChange]:
    """The changes in a ``files`` arg, in order. Raises ``ValueError`` with a fixed message."""
    if not isinstance(files, list):
        raise ValueError("files must be a list")
    if not files:
        raise ValueError("files needs at least one file")
    if len(files) > MAX_FILES:
        raise ValueError(f"files holds at most {MAX_FILES} files; split the change into commits")
    out: list[FileChange] = []
    seen: set[str] = set()
    for i, entry in enumerate(files):
        if not isinstance(entry, dict):
            raise ValueError(f"files[{i}] must be an object with path and content or delete")
        unknown = set(entry) - _FILE_KEYS
        if unknown:
            raise ValueError(f"files[{i}]: unknown key(s) {', '.join(sorted(map(str, unknown)))}")
        path = _check_path(i, entry.get("path"))
        if path in seen:
            raise ValueError(f"files[{i}]: {path} appears twice")
        seen.add(path)
        has_content, delete = "content" in entry, entry.get("delete")
        if has_content == (delete is True) or ("delete" in entry and delete is not True):
            raise ValueError(f"files[{i}] ({path}): give content or delete: true, not both")
        if delete is True:
            out.append(FileChange(path, None))
            continue
        content = entry["content"]
        if not isinstance(content, str) or len(content) > MAX_CONTENT_CHARS:
            raise ValueError(f"files[{i}] ({path}): content must be base64, at most "
                             f"{MAX_CONTENT_CHARS:,} characters")  # fmt: skip
        try:
            data = base64.b64decode("".join(content.split()), validate=True)
        except (binascii.Error, ValueError):
            raise ValueError(f"files[{i}] ({path}): content is not valid base64") from None
        out.append(FileChange(path, data, content))
    return out


def _fail(message: str) -> ExecutionError:
    return ExecutionError(message, public=True)


def _plan(changes: list[FileChange], entries: dict[str, dict[str, Any]]):
    """Check every path against the base tree. Returns (tree entries without shas, counts)."""
    planned: list[tuple[FileChange, str, bool]] = []  # change, mode, exists
    counts = {"added": 0, "changed": 0, "deleted": 0, "unchanged": 0}
    for change in changes:
        existing = entries.get(change.path)
        parts = change.path.split("/")
        for depth in range(1, len(parts)):
            parent = entries.get("/".join(parts[:depth]))
            if parent is not None and parent.get("type") != "tree":
                raise _fail(f"{change.path}: {'/'.join(parts[:depth])} is a file, not a folder")
        if existing is not None and existing.get("type") == "tree":
            raise _fail(f"{change.path} is a directory; name the files in it one by one")
        mode = str(existing.get("mode", FILE_MODE)) if existing is not None else FILE_MODE
        if mode in _UNWRITABLE_MODES:
            raise _fail(f"{change.path} is a submodule or symlink; this tool does not change those")
        if change.delete:
            if existing is None:
                raise _fail(f"cannot delete {change.path}: it is not in the base commit")
            counts["deleted"] += 1
        elif existing is not None and existing.get("sha") == blob_sha(change.data or b""):
            counts["unchanged"] += 1
            continue
        else:
            counts["changed" if existing is not None else "added"] += 1
        planned.append((change, mode, existing is not None))
    return planned, counts


async def commit_files(call: GitHubCall, args: dict[str, Any]) -> dict[str, Any]:
    """Make the commit and move the branch to it. ``call`` talks to the GitHub API."""
    try:
        changes = parse_files(args.get("files"))
    except ValueError as e:
        raise _fail(str(e)) from None
    owner, repo, branch = args["owner"], args["repo"], args["branch"]
    base, message = args["base_sha"], args["message"]
    root = f"/repos/{owner}/{repo}/git"

    # The branch must point at base now. The ref update below refuses only a non-fast-forward,
    # so a base that descends from the tip would otherwise bring in commits nobody approved.
    status, ref = await call("GET", f"{root}/ref/heads/{branch}")
    tip = (ref.get("object") or {}).get("sha") if status == 200 and isinstance(ref, dict) else None
    if tip != base:
        raise _fail("branch moved since approval (or does not exist); read the tip again and retry")

    status, commit = await call("GET", f"{root}/commits/{base}")
    if status == 404:
        raise _fail("base commit not found; read the branch tip with gh_get_branch and retry")
    if status != 200 or not isinstance(commit, dict):
        raise _fail(f"could not read the base commit (HTTP {status})")
    tree_sha = (commit.get("tree") or {}).get("sha")
    status, tree = await call("GET", f"{root}/trees/{tree_sha}", query={"recursive": "1"})
    if status != 200 or not isinstance(tree, dict):
        raise _fail(f"could not read the base tree (HTTP {status})")
    if tree.get("truncated"):
        raise _fail("repository tree is too large for gh_commit_files; use gh_put_contents")
    entries = {e["path"]: e for e in tree.get("tree", []) if isinstance(e, dict) and "path" in e}

    planned, counts = _plan(changes, entries)
    if not planned:
        raise _fail("no changes: every file already matches the base commit")

    limit = asyncio.Semaphore(BLOB_CONCURRENCY)

    async def upload(change: FileChange) -> str:
        async with limit:
            status, blob = await call(
                "POST", f"{root}/blobs", {"content": change.content, "encoding": "base64"}
            )
        if status != 201 or not isinstance(blob, dict) or not blob.get("sha"):
            raise _fail(f"could not upload {change.path} (HTTP {status})")
        return str(blob["sha"])

    shas = await asyncio.gather(*(upload(c) for c, _, _ in planned if not c.delete))
    it = iter(shas)
    new_entries = [
        {"path": c.path, "mode": mode, "type": "blob", "sha": None if c.delete else next(it)}
        for c, mode, _ in planned
    ]
    status, new_tree = await call(
        "POST", f"{root}/trees", {"base_tree": tree_sha, "tree": new_entries}
    )
    if status != 201 or not isinstance(new_tree, dict):
        raise _fail(f"could not create the tree (HTTP {status})")
    status, new_commit = await call(
        "POST", f"{root}/commits", {"message": message, "tree": new_tree["sha"], "parents": [base]}
    )
    if status != 201 or not isinstance(new_commit, dict):
        raise _fail(f"could not create the commit (HTTP {status})")
    sha = new_commit["sha"]
    status, _ = await call("PATCH", f"{root}/refs/heads/{branch}", {"sha": sha, "force": False})
    if status == 422:
        raise _fail("branch moved since approval (or does not exist); read the tip again and retry")
    if status == 404:
        raise _fail("branch not found")
    if status != 200:
        raise _fail(f"could not move the branch (HTTP {status})")
    return {
        "commit_sha": sha,
        "branch": branch,
        "html_url": new_commit.get("html_url", ""),
        **counts,
    }
