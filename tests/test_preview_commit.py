"""The commit_files renderer for gh_commit_files over the real tools/github.yaml."""

from __future__ import annotations

import base64

from agentpass.config import load_tools_file
from agentpass.github_commit import blob_sha
from agentpass.preview import Preview, PreviewService
from agentpass.registry import ToolRegistry
from agentpass.services.base import ServiceHandler
from agentpass.services.http import HTTPServiceError
from tests.preview_helpers import section

BASE = "b" * 40
TREE = "t" * 40
COMMIT = "/repos/{owner}/{repo}/git/commits/{base_sha}"
BRANCH = "/repos/{owner}/{repo}/branches/{branch:path}"
REPO = "/repos/{owner}/{repo}"
TREES = "/repos/{owner}/{repo}/git/trees/{tree_sha}"
BLOB = "/repos/{owner}/{repo}/git/blobs/{blob_sha}"
OLD_README = b"# App\n\nOld line.\n"


def b64(data: str | bytes) -> str:
    return base64.b64encode(data.encode() if isinstance(data, str) else data).decode()


def entry(path: str, mode: str, data: bytes) -> dict:
    return {"path": path, "mode": mode, "type": "blob", "sha": blob_sha(data), "size": len(data)}


class FakeGitHub(ServiceHandler):
    """Answers the renderer's lookups; blobs by sha. A value that is an Exception is raised."""

    def __init__(self, blobs: dict[str, bytes] | None = None, **over):
        readme, run = OLD_README, b"#!/bin/sh\necho hi\n"
        self.blobs = {blob_sha(readme): readme, blob_sha(run): run, **(blobs or {})}
        self.answers = {
            COMMIT: {"sha": BASE, "tree": {"sha": TREE}},
            BRANCH: {"name": "feat/x", "commit": {"sha": BASE}},
            REPO: {"default_branch": "main"},
            TREES: {"tree": [entry("README.md", "100644", readme), entry("bin/run", "100755", run)],
                    "truncated": False},
        }  # fmt: skip
        self.answers.update(over)
        self.calls: list[tuple[str, dict]] = []

    async def execute(self, tool_name, args):
        raise AssertionError("a preview must never execute a tool")

    async def lookup(self, path, args, *, query=None, timeout=2.0, max_bytes=262144):
        self.calls.append((path, dict(args)))
        if path == BLOB:
            data = self.blobs.get(args["blob_sha"])
            if data is None:
                raise HTTPServiceError("HTTP 404")
            return {"content": b64(data), "encoding": "base64", "size": len(data)}
        answer = self.answers.get(path)
        if answer is None:
            raise HTTPServiceError("HTTP 404")
        if isinstance(answer, Exception):
            raise answer
        return answer

    async def health_check(self):
        return True

    async def close(self):
        pass


def args(files, **kw):
    out = {"owner": "o", "repo": "r", "branch": "feat/x", "base_sha": BASE,
           "message": "Add the files", "files": files}  # fmt: skip
    out.update(kw)
    return out


async def build(a, fake: FakeGitHub | None = None) -> Preview:
    tools = load_tools_file("tools/github.yaml", "github")
    svc = PreviewService(ToolRegistry({t.name: t for t in tools}), {"github": fake or FakeGitHub()})
    p = await svc.build("gh_commit_files", a)
    assert isinstance(p, Preview), p
    return p


def rows(p: Preview) -> list[list[str]]:
    return section(p, "Files").data[1:]


async def test_new_changed_and_deleted_files_in_one_preview():
    p = await build(args([
        {"path": "README.md", "content": b64("# App\n\nNew line.\n")},
        {"path": "src/app.js", "content": b64("let a;\nlet b;\n")},
        {"path": "bin/run", "delete": True},
    ]))  # fmt: skip
    assert p.title == "Commit 3 files to o/r@feat/x"
    assert "1 new, 1 changed, 1 deleted" in p.summary
    assert section(p, "Files").data[0] == ["Change", "Path", "Lines"]
    assert rows(p) == [
        ["changed", "README.md", "+1 -1"],
        ["new", "src/app.js", "+2"],
        ["deleted", "bin/run", "-2"],
    ]
    readme = section(p, "README.md").data
    assert "-Old line." in readme and "+New line." in readme
    assert section(p, "src/app.js").kind == "diff"
    commit = dict(section(p, "Commit").data)
    assert commit["Files"] == "3: 1 new, 1 changed, 1 deleted"
    assert commit["Base commit"] == BASE[:12] + " (still the branch tip)"
    assert section(p, "Commit message").data == "Add the files"
    assert p.warnings == []


async def test_a_markdown_file_is_also_shown_formatted():
    p = await build(args([{"path": "docs/GUIDE.md", "content": b64("# Guide\n\n- a\n")}]))
    formatted = section(p, "docs/GUIDE.md, formatted")
    assert formatted.kind == "markdown" and formatted.data.startswith("# Guide")


async def test_an_unchanged_file_is_marked_and_not_diffed():
    p = await build(args([{"path": "README.md", "content": b64(OLD_README)}]))
    assert rows(p) == [["unchanged", "README.md", ""]]
    assert all(s.label != "README.md" for s in p.sections)
    assert any("no change" in w for w in p.warnings)


async def test_branch_moved_since_the_agent_read_it_warns():
    fake = FakeGitHub(**{BRANCH: {"commit": {"sha": "c" * 40}}})
    p = await build(args([{"path": "a.txt", "content": b64("x")}]), fake)
    assert any("branch has moved" in w and "refused" in w for w in p.warnings)
    assert (
        dict(section(p, "Commit").data)["Base commit"] == BASE[:12] + " (no longer the branch tip)"
    )


async def test_invalid_files_warn_that_the_commit_will_be_refused():
    p = await build(args([{"path": "../escape", "content": b64("x")}]))
    assert any(w.startswith("This commit will be refused:") for w in p.warnings)


async def test_deleting_a_file_that_is_not_there_warns():
    p = await build(args([{"path": "nope.txt", "delete": True}]))
    assert rows(p) == [["delete (not found)", "nope.txt", ""]]
    assert any("nope.txt" in w and "not in the base commit" in w for w in p.warnings)


async def test_paths_get_the_same_warnings_as_single_file_writes():
    p = await build(args([{"path": ".github/workflows/ci.yml", "content": b64("on: push\n")}]))
    assert any(w.startswith(".github/workflows/ci.yml: Changes CI") for w in p.warnings)


async def test_default_branch_warns():
    fake = FakeGitHub(**{BRANCH: {"commit": {"sha": BASE}}, REPO: {"default_branch": "trunk"}})
    p = await build(args([{"path": "a.txt", "content": b64("x")}], branch="trunk"), fake)
    assert "Commits directly to the default branch" in p.warnings


async def test_diffs_are_capped_but_every_file_is_listed():
    files = [{"path": f"f{i:03}.txt", "content": b64(f"line {i}\n")} for i in range(120)]
    p = await build(args(files))
    assert len(rows(p)) == 120
    diffs = [s for s in p.sections if s.kind == "diff"]
    assert 0 < len(diffs) <= 25
    assert p.truncated and any("not shown" in w for w in p.warnings)


async def test_base_commit_lookup_failure_still_lists_the_files():
    fake = FakeGitHub(**{COMMIT: HTTPServiceError("HTTP 500")})
    p = await build(args([{"path": "README.md", "content": b64("x")}]), fake)
    assert rows(p) == [["write (unknown)", "README.md", ""]]
    assert any("base commit could not be read" in w for w in p.warnings)


async def test_binary_files_show_sizes_not_diffs():
    p = await build(args([{"path": "logo.png", "content": b64(b"\x89PNG\x00\x01")}]))
    assert rows(p) == [["new", "logo.png", "binary, 6 bytes"]]
    assert all(s.label != "logo.png" for s in p.sections)


async def test_the_preview_never_calls_a_write():
    fake = FakeGitHub()
    await build(args([{"path": "a.txt", "content": b64("x")}]), fake)
    assert {path for path, _ in fake.calls} <= {COMMIT, BRANCH, REPO, TREES, BLOB}


async def test_an_unreadable_branch_tip_warns_that_the_commit_may_be_refused():
    fake = FakeGitHub(**{BRANCH: HTTPServiceError("HTTP 404")})
    p = await build(args([{"path": "a.txt", "content": b64("x")}]), fake)
    assert any("branch tip could not be read" in w for w in p.warnings)
