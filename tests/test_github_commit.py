"""gh_commit_files: file validation and the Git Data API sequence (fake GitHub)."""

from __future__ import annotations

import base64
import hashlib
from typing import Any

import pytest

from agentpass.executor import ExecutionError
from agentpass.github_commit import MAX_FILES, blob_sha, commit_files, parse_files

BASE = "b" * 40
TREE = "t" * 40


def b64(text: str | bytes) -> str:
    return base64.b64encode(text.encode() if isinstance(text, str) else text).decode()


def git_sha(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\x00" % len(data) + data).hexdigest()


class FakeGitHub:
    """Answers the Git Data API calls one commit makes; records every call."""

    def __init__(
        self,
        entries: list[dict[str, Any]] | None = None,
        ref_status: int = 200,
        tip: str | None = BASE,
    ):
        self.entries = (
            entries
            if entries is not None
            else [
                {"path": "README.md", "mode": "100644", "type": "blob", "sha": git_sha(b"old\n")},
                {"path": "bin/run", "mode": "100755", "type": "blob", "sha": git_sha(b"#!x\n")},
                {"path": "docs", "mode": "040000", "type": "tree", "sha": "d" * 40},
                {"path": "vendor/lib", "mode": "160000", "type": "commit", "sha": "e" * 40},
            ]
        )
        self.ref_status = ref_status
        self.tip = tip
        self.truncated = False
        self.calls: list[tuple[str, str, Any]] = []

    async def __call__(self, method: str, path: str, body: Any = None, query=None):
        self.calls.append((method, path, body))
        if method == "GET" and path == "/repos/o/r/git/ref/heads/feat/x":
            if self.tip is None:
                return 404, {"message": "Not Found"}
            return 200, {"ref": "refs/heads/feat/x", "object": {"sha": self.tip, "type": "commit"}}
        if method == "GET" and path == f"/repos/o/r/git/commits/{BASE}":
            return 200, {"sha": BASE, "tree": {"sha": TREE}}
        if method == "GET" and path == f"/repos/o/r/git/trees/{TREE}":
            assert query == {"recursive": "1"}
            return 200, {"sha": TREE, "tree": self.entries, "truncated": self.truncated}
        if method == "POST" and path == "/repos/o/r/git/blobs":
            data = base64.b64decode(body["content"])
            assert body["encoding"] == "base64"
            return 201, {"sha": git_sha(data)}
        if method == "POST" and path == "/repos/o/r/git/trees":
            return 201, {"sha": "n" * 40}
        if method == "POST" and path == "/repos/o/r/git/commits":
            return 201, {"sha": "c" * 40, "html_url": "https://github.com/o/r/commit/" + "c" * 40}
        if method == "PATCH" and path == "/repos/o/r/git/refs/heads/feat/x":
            return self.ref_status, {"message": "Update is not a fast forward"}
        return 404, {"message": "Not Found"}

    def body(self, method: str, path: str) -> Any:
        return next(b for m, p, b in self.calls if m == method and p == path)


def args(files, **kw):
    out = {"owner": "o", "repo": "r", "branch": "feat/x", "base_sha": BASE,
           "message": "Add the files", "files": files}  # fmt: skip
    out.update(kw)
    return out


# ---- parse_files ----


def test_parse_files_reads_writes_and_deletes():
    changes = parse_files(
        [{"path": "a.txt", "content": b64("hi")}, {"path": "b.txt", "delete": True}]
    )
    assert [(c.path, c.data, c.delete) for c in changes] == [
        ("a.txt", b"hi", False),
        ("b.txt", None, True),
    ]


@pytest.mark.parametrize(
    ("files", "message"),
    [
        ([], "at least one file"),
        ("nope", "list"),
        ([{"path": "a"}], "content or delete"),
        ([{"path": "a", "content": b64("x"), "delete": True}], "content or delete"),
        ([{"path": "a", "delete": False}], "content or delete"),
        ([{"path": "a", "content": "%%%"}], "base64"),
        ([{"path": "a", "content": b64("x"), "mode": "100755"}], "unknown key"),
        ([{"path": "/abs", "content": b64("x")}], "path"),
        ([{"path": "a/../b", "content": b64("x")}], "path"),
        ([{"path": "a//b", "content": b64("x")}], "path"),
        ([{"path": "a\\b", "content": b64("x")}], "path"),
        ([{"path": "a\nb", "content": b64("x")}], "path"),
        ([{"path": ".git/config", "content": b64("x")}], "path"),
        ([{"path": "A.txt", "content": b64("x")}, {"path": "A.txt", "delete": True}], "twice"),
    ],
)
def test_parse_files_refuses_bad_entries(files, message):
    with pytest.raises(ValueError, match=message):
        parse_files(files)


def test_parse_files_caps_the_number_of_files():
    with pytest.raises(ValueError, match=str(MAX_FILES)):
        parse_files([{"path": f"f{i}", "content": b64("x")} for i in range(MAX_FILES + 1)])


def test_blob_sha_matches_git():
    assert blob_sha(b"hello\n") == "ce013625030ba8dba906f756967f9e9ca394464a"


# ---- commit_files ----


async def test_one_commit_for_new_changed_and_deleted_files():
    gh = FakeGitHub()
    result = await commit_files(
        gh,
        args(
            [
                {"path": "README.md", "content": b64("new\n")},
                {"path": "src/app.js", "content": b64("let a;\n")},
                {"path": "bin/run", "delete": True},
            ]
        ),
    )
    tree = gh.body("POST", "/repos/o/r/git/trees")
    assert tree["base_tree"] == TREE
    assert tree["tree"] == [
        {"path": "README.md", "mode": "100644", "type": "blob", "sha": git_sha(b"new\n")},
        {"path": "src/app.js", "mode": "100644", "type": "blob", "sha": git_sha(b"let a;\n")},
        {"path": "bin/run", "mode": "100755", "type": "blob", "sha": None},
    ]
    commit = gh.body("POST", "/repos/o/r/git/commits")
    assert commit == {"message": "Add the files", "tree": "n" * 40, "parents": [BASE]}
    assert gh.body("PATCH", "/repos/o/r/git/refs/heads/feat/x") == {"sha": "c" * 40, "force": False}
    assert result == {
        "commit_sha": "c" * 40, "branch": "feat/x",
        "html_url": "https://github.com/o/r/commit/" + "c" * 40,
        "added": 1, "changed": 1, "deleted": 1, "unchanged": 0,
    }  # fmt: skip


async def test_an_executable_keeps_its_mode_when_changed():
    gh = FakeGitHub()
    await commit_files(gh, args([{"path": "bin/run", "content": b64("#!y\n")}]))
    assert gh.body("POST", "/repos/o/r/git/trees")["tree"][0]["mode"] == "100755"


async def test_unchanged_files_are_skipped_and_counted():
    gh = FakeGitHub()
    result = await commit_files(
        gh,
        args(
            [{"path": "README.md", "content": b64("old\n")}, {"path": "n.txt", "content": b64("x")}]
        ),
    )
    assert [e["path"] for e in gh.body("POST", "/repos/o/r/git/trees")["tree"]] == ["n.txt"]
    assert result["unchanged"] == 1 and result["added"] == 1
    # No blob is uploaded for a file that is already there
    assert sum(1 for m, p, _ in gh.calls if p == "/repos/o/r/git/blobs") == 1


async def test_nothing_to_commit_is_an_error_and_moves_nothing():
    gh = FakeGitHub()
    with pytest.raises(ExecutionError, match="no changes"):
        await commit_files(gh, args([{"path": "README.md", "content": b64("old\n")}]))
    assert not any(m == "PATCH" for m, _, _ in gh.calls)


@pytest.mark.parametrize(
    ("files", "message"),
    [
        ([{"path": "gone.txt", "delete": True}], "not in the base commit"),
        ([{"path": "docs", "content": b64("x")}], "directory"),
        ([{"path": "docs", "delete": True}], "directory"),
        ([{"path": "vendor/lib", "content": b64("x")}], "submodule or symlink"),
        ([{"path": "README.md/x", "content": b64("x")}], "is a file"),
    ],
)
async def test_paths_that_cannot_be_written_fail_before_any_write(files, message):
    gh = FakeGitHub()
    with pytest.raises(ExecutionError, match=message):
        await commit_files(gh, args(files))
    assert all(m == "GET" for m, _, _ in gh.calls)


async def test_branch_moved_since_approval_is_reported():
    gh = FakeGitHub(ref_status=422)
    with pytest.raises(ExecutionError, match="branch moved since approval"):
        await commit_files(gh, args([{"path": "n.txt", "content": b64("x")}]))


async def test_unknown_base_commit_is_reported():
    gh = FakeGitHub(tip="f" * 40)
    with pytest.raises(ExecutionError, match="base commit"):
        await commit_files(gh, args([{"path": "n.txt", "content": b64("x")}], base_sha="f" * 40))


async def test_a_truncated_tree_is_refused():
    gh = FakeGitHub()
    gh.truncated = True
    with pytest.raises(ExecutionError, match="too large"):
        await commit_files(gh, args([{"path": "n.txt", "content": b64("x")}]))
    assert all(m == "GET" for m, _, _ in gh.calls)


async def test_invalid_files_fail_without_calling_github():
    gh = FakeGitHub()
    with pytest.raises(ExecutionError, match="path"):
        await commit_files(gh, args([{"path": "../x", "content": b64("x")}]))
    assert gh.calls == []


# ---- tool definition, policy and the GitHub service ----


from aiohttp import web  # noqa: E402
from aiohttp.test_utils import TestServer  # noqa: E402

from agentpass.config import AuthConfig, ConfigError, ServiceConfig, load_tools_file  # noqa: E402
from agentpass.engine import validate_args  # noqa: E402
from agentpass.models import Decision  # noqa: E402
from agentpass.services.http import GenericHTTPService  # noqa: E402
from tests.test_github_tools import _decide, _engine, _registry  # noqa: E402


def test_the_tool_is_one_commit_on_a_branch_with_signed_files():
    tool = _registry().get_tool("gh_commit_files")
    assert tool.builtin == "github_commit_files" and tool.request is None
    assert tool.signature == "{owner}/{repo}, {branch}"
    assert tool.args["files"].signature is False and tool.args["base_sha"].required
    assert tool.redact_args == ["files"] and tool.risk == "medium"
    assert tool.preview.renderer == "commit_files"
    assert tool.remember_resource is not None


def test_tool_args_validate():
    ok = args([{"path": "a.md", "content": b64("x")}])
    validate_args("gh_commit_files", ok, _registry())
    for bad in ({"base_sha": "xyz"}, {"files": "a.md"}, {"files": [1]}, {"branch": "a b"}):
        with pytest.raises(ValueError):
            validate_args("gh_commit_files", ok | bad, _registry())


def test_commits_to_main_and_master_are_denied_like_file_writes(tmp_path):
    engine = _engine(tmp_path)
    a = args([{"path": "a.md", "content": b64("x")}], owner="me", repo="notes")
    for branch, decision in (
        ("main", Decision.DENY),
        ("master", Decision.DENY),
        ("feat/x", Decision.ASK),
    ):
        assert _decide(engine, "gh_commit_files", **(a | {"branch": branch})) == decision


def test_builtin_and_request_are_exclusive(tmp_path):
    path = tmp_path / "t.yaml"
    path.write_text(
        "tools:\n  t:\n    builtin: github_commit_files\n    request: { method: GET, path: /x }\n"
    )
    with pytest.raises(ConfigError, match="builtin"):
        load_tools_file(str(path), "svc")
    path.write_text("tools:\n  t:\n    builtin: run_anything\n")
    with pytest.raises(ConfigError, match="builtin"):
        load_tools_file(str(path), "svc")


@pytest.fixture
async def github():
    """A real HTTP server playing GitHub's Git Data API, checking the gateway's token."""
    fake = FakeGitHub()
    seen: list[str] = []

    async def handle(request: web.Request) -> web.Response:
        seen.append(request.headers.get("Authorization", ""))
        body = await request.json() if request.can_read_body else None
        query = dict(request.query) or None
        status, data = await fake(request.method, request.path, body, query)
        return web.json_response(data, status=status)

    app = web.Application()
    app.router.add_route("*", "/{tail:.*}", handle)
    srv = TestServer(app)
    await srv.start_server()
    yield srv, fake, seen
    await srv.close()


async def test_the_github_service_runs_the_builtin_with_its_own_token(github):
    srv, fake, seen = github
    tools = [
        t for t in load_tools_file("tools/github.yaml", "github") if t.name == "gh_commit_files"
    ]
    cfg = ServiceConfig(
        name="github",
        url=str(srv.make_url("")).rstrip("/"),
        auth=AuthConfig(type="bearer", token="gw-token"),
        tools=tools,
    )
    svc = GenericHTTPService(cfg)
    try:
        out = await svc.execute("gh_commit_files", args([{"path": "n.txt", "content": b64("x")}]))
    finally:
        await svc.close()
    assert out["commit_sha"] == "c" * 40 and out["added"] == 1
    assert seen and all(h == "Bearer gw-token" for h in seen)
    assert [m for m, _, _ in fake.calls] == ["GET", "GET", "GET", "POST", "POST", "POST", "PATCH"]


async def test_a_branch_with_slashes_is_one_ref_path(github):
    srv, fake, _ = github
    tools = [
        t for t in load_tools_file("tools/github.yaml", "github") if t.name == "gh_commit_files"
    ]
    cfg = ServiceConfig(name="github", url=str(srv.make_url("")).rstrip("/"),
                        auth=AuthConfig(type="bearer", token="t"), tools=tools)  # fmt: skip
    svc = GenericHTTPService(cfg)
    try:
        await svc.execute("gh_commit_files", args([{"path": "n.txt", "content": b64("x")}]))
    finally:
        await svc.close()
    assert ("PATCH", "/repos/o/r/git/refs/heads/feat/x") in [(m, p) for m, p, _ in fake.calls]


async def test_a_base_that_is_not_the_branch_tip_is_refused_before_anything_is_written():
    # A base that descends from the tip would fast-forward the branch with commits the
    # approver never saw; an older base would be refused only by the ref update.
    for tip in ("f" * 40, None):
        fake = FakeGitHub(tip=tip)
        with pytest.raises(ExecutionError, match="branch moved"):
            await commit_files(fake, args([{"path": "n.txt", "content": b64("x")}]))
        assert [m for m, _, _ in fake.calls] == ["GET"]
