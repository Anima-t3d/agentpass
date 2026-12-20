"""Markdown previews: the section kind, `format: markdown` fields, and Markdown files in diffs."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from agentpass.config import ConfigError, load_tools_file
from agentpass.passkey import assets
from agentpass.preview.model import SECTION_KINDS
from tests.preview_helpers import b64, build, section

MARKDOWN_LOGIC = Path(assets.__file__).parent / "static" / "markdown-logic.mjs"
REPO = "/repos/{owner}/{repo}"


def test_markdown_is_a_section_kind():
    assert "markdown" in SECTION_KINDS


def test_page_script_carries_the_tested_markdown_logic_once_and_scoped():
    js = assets.APP_JS
    assert "export " not in js
    source = MARKDOWN_LOGIC.read_text(encoding="utf-8")
    for name in ("parse", "parseInline"):
        assert f"export function {name}(" in source, name
        assert js.count(f"function {name}(") == 1, name
    # Wrapped so its helper names cannot clash with the rest of the page script
    assert re.search(r"const md = \(\(\) => \{", js)
    assert "sec.kind === 'markdown'" in js
    assert "md.parse(" in js


def test_markdown_logic_ships_in_the_package():
    import tomllib

    root = Path(__file__).parent.parent
    patterns = tomllib.loads((root / "pyproject.toml").read_text())["tool"]["setuptools"][
        "package-data"
    ]["agentpass"]
    rel = MARKDOWN_LOGIC.relative_to(root / "src" / "agentpass").as_posix()
    assert any(Path(rel).match(p) for p in patterns), (rel, patterns)


def _tools(tmp_path, fields: str):
    path = tmp_path / "t.yaml"
    path.write_text(
        "tools:\n"
        "  post:\n"
        "    signature: '{room}'\n"
        "    args:\n"
        "      room: { type: string, required: true }\n"
        "      body: { type: text, required: true }\n"
        "    preview:\n"
        "      fields:\n" + fields + "    request: { method: POST, path: /post }\n"
    )
    return load_tools_file(str(path), "svc")


def test_a_field_may_ask_for_markdown(tmp_path):
    [tool] = _tools(
        tmp_path,
        "        - { label: Room, value: '{room}' }\n"
        "        - { label: Body, value: '{body}', format: markdown }\n",
    )
    assert [f.format for f in tool.preview.fields] == ["text", "markdown"]


def test_an_unknown_field_format_is_refused(tmp_path):
    with pytest.raises(ConfigError, match="format"):
        _tools(tmp_path, "        - { label: Body, value: '{body}', format: html }\n")


async def test_issue_body_is_a_markdown_section_not_a_detail_row():
    p = await build(
        "github",
        "github",
        "gh_create_issue",
        {"owner": "o", "repo": "r", "title": "T", "body": "# Steps\n\n- one\n- two"},
    )
    assert section(p, "Body").kind == "markdown"
    assert section(p, "Body").data == "# Steps\n\n- one\n- two"
    assert "Body" not in dict(section(p, "Details").data)


@pytest.mark.parametrize(
    ("tool", "extra", "label"),
    [
        ("gh_create_issue_comment", {"number": 3}, "Comment"),
        ("gh_create_pull", {"title": "T", "head": "feat/x", "base": "main"}, "Body"),
    ],
)
async def test_comment_and_pull_request_bodies_are_markdown(tool, extra, label):
    p = await build(
        "github", "github", tool, {"owner": "o", "repo": "r", "body": "**hi**", **extra}
    )
    assert section(p, label).kind == "markdown"


async def test_markdown_value_is_still_escaped_for_control_and_bidi():
    p = await build(
        "github",
        "github",
        "gh_create_issue",
        {"owner": "o", "repo": "r", "title": "T", "body": "a‮b"},
    )
    assert "‮" not in section(p, "Body").data


async def test_a_new_markdown_file_also_shows_formatted():
    p = await build(
        "github",
        "github",
        "gh_put_contents",
        {
            "owner": "o",
            "repo": "r",
            "branch": "feat/docs",
            "path": "docs/GUIDE.md",
            "message": "Add guide",
            "content": b64("# Guide\n\nHello **there**.\n"),
        },
        {REPO: {"default_branch": "main"}},
    )
    formatted = section(p, "Formatted file")
    assert formatted.kind == "markdown"
    assert formatted.data.startswith("# Guide")


async def test_a_code_file_gets_no_formatted_section():
    p = await build(
        "github",
        "github",
        "gh_put_contents",
        {
            "owner": "o",
            "repo": "r",
            "branch": "feat/x",
            "path": "src/app.js",
            "message": "m",
            "content": b64("# not markdown\n"),
        },
        {REPO: {"default_branch": "main"}},
    )
    assert all(s.kind != "markdown" for s in p.sections)


def test_a_code_block_shows_its_whole_info_line():
    from agentpass.passkey.assets import APP_CSS, APP_JS

    assert "h('div', {cls: 'md-lang', text: b.lang})" in APP_JS and ".md-lang{" in APP_CSS


def test_a_field_may_ask_for_a_text_block(tmp_path):
    [tool] = _tools(tmp_path, "        - { label: Body, value: '{body}', format: block }\n")
    assert [f.format for f in tool.preview.fields] == ["block"]


async def test_a_squash_merge_shows_the_whole_commit_message_with_its_lines():
    message = "Stickers and voices\n\n* unseen-first reveal\n* neural voices"
    p = await build(
        "github",
        "github",
        "gh_merge_pull_request",
        {"owner": "o", "repo": "r", "number": 11, "sha": "a" * 40, "merge_method": "squash",
         "commit_title": "feat: stickers (#11)", "commit_message": message},
    )  # fmt: skip
    assert section(p, "Commit message").kind == "text"
    assert section(p, "Commit message").data == message


async def test_a_long_squash_message_is_not_cut():
    message = "\n".join(f"* change {i:04}" for i in range(600))  # ~8 KB
    p = await build(
        "github",
        "github",
        "gh_merge_pull_request",
        {"owner": "o", "repo": "r", "number": 11, "sha": "a" * 40, "merge_method": "squash",
         "commit_title": "feat: x (#11)", "commit_message": message},
    )  # fmt: skip
    assert section(p, "Commit message").data == message
