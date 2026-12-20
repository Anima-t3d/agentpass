"""The ``commit_files`` renderer: ``gh_commit_files`` (docs/APPROVAL-PREVIEWS.md section 4.3a).

The new content of every file is in the signed ``files`` arg. What it replaces comes from
read-only lookups of the commit the agent named (``base_sha``) and its tree, so the diffs are
against exactly the commit the change is built on: if the branch moved, the gateway's commit is
refused and nothing changes. Every file is listed; diffs are shown for the first ``max_diffs``
files that have one, within the preview's time and size budget, and the rest are labelled.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

from agentpass.github_commit import FileChange, blob_sha, parse_files
from agentpass.preview.diff_render import (
    _decode,
    _diff_lines,
    _is_text,
    _path_warnings,
    formatted_section,
)
from agentpass.preview.model import LookupNote, Preview, Section
from agentpass.preview.renderers import _cap, _text
from agentpass.services.base import ServiceHandler

DEFAULT_MAX_DIFFS = 20
DEFAULT_MAX_BYTES = 256 * 1024  # a larger current file is not fetched
DEFAULT_MAX_LINES = 200  # per file
DEFAULT_MAX_DIFF_CHARS = 20_000  # per file
FORMATTED_MAX_CHARS = 6000
MESSAGE_LIMIT = 5000
TREE_MAX_BYTES = 8 * 1024 * 1024
BLOB_CONCURRENCY = 6
LOOKUP_TIMEOUT = 2.0
_DEFAULT_BRANCHES = ("main", "master")

COMMIT = "/repos/{owner}/{repo}/git/commits/{base_sha}"
BRANCH = "/repos/{owner}/{repo}/branches/{branch:path}"
REPO = "/repos/{owner}/{repo}"
TREES = "/repos/{owner}/{repo}/git/trees/{tree_sha}"
BLOB = "/repos/{owner}/{repo}/git/blobs/{blob_sha}"


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _reason(exc: BaseException) -> str:
    if isinstance(exc, TimeoutError):
        return "timeout"
    text = str(exc)
    return text[:80] if text.startswith(("HTTP ", "response")) else "error"


class _Lookups:
    """Read-only lookups through the tool's own service, each noted for the approver."""

    def __init__(self, service: ServiceHandler, values: dict[str, Any], deadline: float) -> None:
        self._service = service
        self._values = values
        self.deadline = deadline
        self.notes: list[LookupNote] = []

    def left(self) -> float:
        return self.deadline - time.monotonic()

    async def get(self, lid: str, path: str, extra=None, query=None, max_bytes=262144, note=True):
        """The parsed answer, or the exception (never raised)."""
        timeout = max(0.1, min(LOOKUP_TIMEOUT, self.left()))
        try:
            result = await asyncio.wait_for(
                self._service.lookup(
                    path,
                    {**self._values, **(extra or {})},
                    query=query,
                    timeout=timeout,
                    max_bytes=max_bytes,
                ),
                timeout + 0.5,
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            if note:
                self.notes.append(LookupNote(lid, "failed", _reason(exc), _now()))
            return exc
        if note:
            self.notes.append(LookupNote(lid, "ok", "", _now()))
        return result


def _lines(text: str) -> int:
    return len(text.split("\n")) - (1 if text.endswith("\n") else 0) if text else 0


class _File:
    def __init__(self, change: FileChange) -> None:
        self.change = change
        self.state = "unknown"  # new changed deleted unchanged missing refused unknown
        self.existing: dict[str, Any] | None = None
        self.old: bytes | None = None
        self.lines = ""
        self.diff: tuple[str, str] | None = None  # (label, text)
        self.formatted: Section | None = None


def _state(f: _File, entries: dict[str, dict[str, Any]], warnings: list[str]) -> None:
    path = f.change.path
    existing = entries.get(path)
    parts = path.split("/")
    for depth in range(1, len(parts)):
        parent = entries.get("/".join(parts[:depth]))
        if parent is not None and parent.get("type") != "tree":
            f.state = "refused"
            warnings.append(
                f"{path}: {'/'.join(parts[:depth])} is a file: the commit will be refused"
            )
            return
    if existing is not None and (
        existing.get("type") == "tree" or str(existing.get("mode")) in ("120000", "160000")
    ):
        f.state = "refused"
        kind = "a directory" if existing.get("type") == "tree" else "a submodule or symlink"
        warnings.append(f"{path} is {kind}: the commit will be refused")
        return
    f.existing = existing
    if f.change.delete:
        if existing is None:
            f.state = "missing"
            warnings.append(
                f"{path}: cannot delete, it is not in the base commit (will be refused)"
            )
        else:
            f.state = "deleted"
    elif existing is None:
        f.state = "new"
    elif existing.get("sha") == blob_sha(f.change.data or b""):
        f.state = "unchanged"
        warnings.append(f"{path}: the new content matches the base commit: no change")
    else:
        f.state = "changed"


_LABELS = {
    "new": "new",
    "changed": "changed",
    "deleted": "deleted",
    "unchanged": "unchanged",
    "missing": "delete (not found)",
    "refused": "refused",
}


async def render_commit_files(
    service: ServiceHandler | None,
    values: dict[str, Any],
    *,
    params: dict[str, Any],
    max_chars: int,
    built_at: str,
    budget: float,
) -> Preview:
    owner, repo = _text(values.get("owner", ""), 100), _text(values.get("repo", ""), 100)
    branch = str(values.get("branch", ""))
    where = f"{owner}/{repo}@{_text(branch, 60)}"
    base = str(values.get("base_sha", ""))
    message = Section(
        "text", "Commit message", _text(str(values.get("message", "")), MESSAGE_LIMIT)
    )
    max_diffs = int(params.get("max_diffs", DEFAULT_MAX_DIFFS))
    max_bytes = int(params.get("max_bytes", DEFAULT_MAX_BYTES))
    max_lines = int(params.get("max_lines", DEFAULT_MAX_LINES))
    max_diff_chars = int(params.get("max_diff_chars", DEFAULT_MAX_DIFF_CHARS))

    try:
        changes = parse_files(values.get("files"))
    except ValueError as e:
        head = [["Repository", f"{owner}/{repo}"], ["Branch", _text(branch, max_chars)]]
        return Preview(
            title=_cap(f"Commit files to {where}"),
            summary=_cap(f"commit files to {where} (invalid: will be refused)"),
            built_at=built_at,
            sections=[Section("kv", "Commit", head), message],
            warnings=[f"This commit will be refused: {_text(str(e), 300)}"],
        )

    files = [_File(c) for c in changes]
    warnings: list[str] = []
    for f in files:
        warnings.extend(f"{_text(f.change.path, 200)}: {w}" for w in _path_warnings(f.change.path))

    lookups = _Lookups(service, values, time.monotonic() + budget) if service else None
    tip: str | None = None
    default_branch: str | None = None
    entries: dict[str, dict[str, Any]] | None = None
    if lookups is not None:
        commit, branch_info, repo_info = await asyncio.gather(
            lookups.get("commit", COMMIT), lookups.get("branch", BRANCH), lookups.get("repo", REPO)
        )
        if isinstance(branch_info, dict):
            tip = (branch_info.get("commit") or {}).get("sha")
        if isinstance(repo_info, dict):
            default_branch = repo_info.get("default_branch")
        tree_sha = (commit.get("tree") or {}).get("sha") if isinstance(commit, dict) else None
        if tree_sha:
            tree = await lookups.get(
                "tree", TREES, {"tree_sha": tree_sha}, {"recursive": "1"}, TREE_MAX_BYTES
            )
            if isinstance(tree, dict) and not tree.get("truncated"):
                entries = {
                    e["path"]: e
                    for e in tree.get("tree", [])
                    if isinstance(e, dict) and "path" in e
                }
            elif isinstance(tree, dict):
                warnings.append("The repository tree is too large: the commit will be refused")
            else:
                warnings.append("The base tree could not be read: file states and diffs not shown")
        else:
            reason = _reason(commit) if isinstance(commit, BaseException) else "no tree"
            warnings.append(
                f"The base commit could not be read ({reason}): file states and diffs not shown"
            )

    if (default_branch and branch == default_branch) or (
        not default_branch and branch in _DEFAULT_BRANCHES
    ):
        warnings.append("Commits directly to the default branch")
    if lookups is not None and tip is None:
        warnings.append(
            "The branch tip could not be read: the commit is refused if it is not the base commit"
        )
    if tip is not None and tip != base:
        warnings.append("The branch has moved since the agent read it: the commit will be refused")

    if entries is not None:
        for f in files:
            _state(f, entries, warnings)

    # Current content, for changed and deleted text files, within the diff budget
    wanted = [
        f
        for f in files
        if f.state in ("changed", "deleted")
        and f.existing is not None
        and int(f.existing.get("size") or 0) <= max_bytes
        and (f.change.delete or _is_text(f.change.data or b"") is not None)
    ][:max_diffs]
    if wanted and lookups is not None:
        limit = asyncio.Semaphore(BLOB_CONCURRENCY)

        async def fetch(f: _File) -> None:
            async with limit:
                if lookups.left() <= 0:
                    return
                got = await lookups.get(
                    "blob",
                    BLOB,
                    {"blob_sha": f.existing["sha"]},
                    max_bytes=max_bytes * 2,
                    note=False,
                )
            if isinstance(got, dict) and got.get("encoding") == "base64":
                f.old = _decode(str(got.get("content", "")))

        await asyncio.gather(*(fetch(f) for f in wanted))
        fetched = sum(1 for f in wanted if f.old is not None)
        lookups.notes.append(
            LookupNote("blobs", "ok" if fetched == len(wanted) else "failed",
                       f"{fetched} of {len(wanted)} current files read", _now())
        )  # fmt: skip

    added = removed = 0
    diffs_shown = 0
    not_shown = 0
    truncated = False
    for f in files:
        path = f.change.path
        new_text = _is_text(f.change.data) if f.change.data is not None else None
        old_text = _is_text(f.old) if f.old is not None else None
        if f.change.data is not None and new_text is None:
            f.lines = f"binary, {len(f.change.data):,} bytes"
            continue
        if f.state == "deleted":
            if old_text is not None:
                f.lines = f"-{_lines(old_text)}"
                removed += _lines(old_text)
            continue
        if f.state in ("new", "unknown") and new_text is not None:
            if f.state == "new":
                f.lines = f"+{_lines(new_text)}"
                added += _lines(new_text)
            if diffs_shown < max_diffs:
                text, _, _, cut = _diff_lines("", new_text, path, max_lines, max_diff_chars)
                f.diff = (path, text)
                truncated |= cut
                diffs_shown += 1
            else:
                not_shown += 1
        elif f.state == "changed":
            if old_text is not None and new_text is not None and diffs_shown < max_diffs:
                text, plus, minus, cut = _diff_lines(
                    old_text, new_text, path, max_lines, max_diff_chars
                )
                f.lines = f"+{plus} -{minus}"
                added, removed = added + plus, removed + minus
                f.diff = (path, text)
                truncated |= cut
                diffs_shown += 1
            else:
                f.lines = "not shown"
                not_shown += 1
        if f.diff is not None:
            f.formatted = formatted_section(path, new_text, FORMATTED_MAX_CHARS)
    if not_shown:
        truncated = True
        warnings.append(
            f"Diffs of {not_shown} file{'s' if not_shown != 1 else ''} not shown "
            f"(limit {max_diffs} per commit); every file is listed"
        )

    counts: dict[str, int] = {}
    for f in files:
        counts[f.state] = counts.get(f.state, 0) + 1
    parts = [
        f"{counts[k]} {k}" for k in ("new", "changed", "deleted", "unchanged") if counts.get(k)
    ]
    known = ", ".join(parts) if parts else "states unknown"
    n = len(files)
    rows = [["Change", "Path", "Lines"]] + [
        [
            _LABELS.get(f.state, "delete (unknown)" if f.change.delete else "write (unknown)"),
            _text(f.change.path, max_chars),
            f.lines,
        ]
        for f in files
    ]
    if tip is None:
        base_text = _text(base[:12], 12)
    else:
        base_text = f"{base[:12]} ({'still' if tip == base else 'no longer'} the branch tip)"
    lines = f"+{added} / -{removed}" if (added or removed) else "none shown"
    summary_lines = f": +{added} -{removed}" if (added or removed) else ""
    sections = [
        Section("kv", "Commit", [
            ["Repository", f"{owner}/{repo}"],
            ["Branch", _text(branch, max_chars)],
            ["Base commit", base_text],
            ["Files", f"{n}: {known}"],
            ["Lines", lines],
        ]),
        message,
        Section("table", "Files", rows),
    ]  # fmt: skip
    for f in files:
        if f.diff is not None:
            sections.append(Section("diff", _text(f.diff[0], max_chars), f.diff[1]))
            if f.formatted is not None:
                sections.append(
                    Section(
                        "markdown",
                        f"{_text(f.change.path, max_chars)}, formatted",
                        f.formatted.data,
                    )
                )
    plural = "s" if n != 1 else ""
    return Preview(
        title=_cap(f"Commit {n} file{plural} to {where}"),
        summary=_cap(f"commit {n} file{plural} to {where} ({known}){summary_lines}"),
        built_at=built_at,
        sections=sections,
        warnings=list(dict.fromkeys(warnings)),
        lookups=lookups.notes if lookups is not None else [],
        truncated=truncated,
    )
