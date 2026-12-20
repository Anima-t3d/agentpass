"""PreviewService: build the trusted preview for one approval (docs/APPROVAL-PREVIEWS.md).

Runs once per pending request, before fan-out. The trusted text comes only from the
validated args and from read-only GET lookups the gateway makes itself, through the
tool's own service. A failure of any kind returns ``Unavailable(reason)``: it never
raises, never blocks the request past its timeout and never approves anything.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any
from zoneinfo import ZoneInfo

from agentpass.config import PreviewSpec, PreviewWarning, ToolDefinition
from agentpass.preview.automation_render import render_automation
from agentpass.preview.commit_render import render_commit_files
from agentpass.preview.diff_render import render_diff
from agentpass.preview.email_render import render_email
from agentpass.preview.model import LookupNote, Preview, Section, Unavailable
from agentpass.preview.renderers import render_entity_state, render_resource_summary
from agentpass.preview.sanitize import escape_unsafe
from agentpass.preview.timefmt import TimeFormatter
from agentpass.services.http import HTTPServiceError

if TYPE_CHECKING:
    from agentpass.registry import ToolRegistry
    from agentpass.services.base import ServiceHandler

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT = 3.0  # whole build, seconds
DEFAULT_MAX_BYTES = 64 * 1024  # serialized preview
SUMMARY_LIMIT = 300
LOOKUP_MAX_BYTES = 256 * 1024
IMPLEMENTED_RENDERERS = frozenset(
    {"template", "entity_state", "email", "diff", "resource_summary", "automation", "commit_files"}
)

_REF_RE = re.compile(r"\{(\w+)((?:\.[\w-]+)*)\}")
_MISSING = object()


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _lookup_in(data: Any, path: str) -> Any:
    """Follow ``.a.b.0`` through dicts and lists; anything absent is ``_MISSING``."""
    for part in [p for p in path.split(".") if p]:
        if isinstance(data, dict) and part in data:
            data = data[part]
        elif isinstance(data, list) and part.isdigit() and int(part) < len(data):
            data = data[int(part)]
        else:
            return _MISSING
    return data


def _as_text(value: Any) -> str | object:
    if value is None:
        return _MISSING
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    return str(value)


class _Context:
    """The values a template may reference: validated args and successful lookups."""

    def __init__(
        self,
        values: dict[str, Any],
        max_chars: int,
        times: TimeFormatter | None = None,
        lookup_ids: frozenset[str] = frozenset(),
    ) -> None:
        self._values = values
        self._max = max_chars
        self._times = times
        self._lookup_ids = lookup_ids
        self.raw_times: dict[str, list[str]] = {}  # lookup id -> "path: raw" of rewritten times

    def render(self, template: str, display: bool = True) -> str | None:
        """Substitute ``{ref}``; ``None`` if any reference has no value.

        Output is plain text: control and bidi characters are escaped, each value is
        capped at ``max_chars``. The template itself is written by the operator. With
        ``display`` a timestamp that came from a lookup is shown in the display zone.
        """
        failed = False

        def sub(m: re.Match[str]) -> str:
            nonlocal failed
            root = m.group(1)
            raw = _lookup_in(self._values[root], m.group(2)) if root in self._values else _MISSING
            text = _as_text(raw) if raw is not _MISSING else _MISSING
            if text is _MISSING:
                failed = True
                return ""
            assert isinstance(text, str)
            if display and self._times is not None and m.group(1) in self._lookup_ids:
                shown = self._times.format(text)
                if shown is not None:
                    seen = self.raw_times.setdefault(m.group(1), [])
                    entry = f"{m.group(2).lstrip('.') or m.group(1)}: {text}"
                    if entry not in seen:
                        seen.append(entry)
                    text = shown
            text = escape_unsafe(text)
            return text if len(text) <= self._max else text[: self._max - 1] + "…"

        out = _REF_RE.sub(sub, template)
        return None if failed else out

    def value(self, template: str) -> str | None:
        """The raw text, for comparisons: never rewritten for display."""
        return self.render(template, display=False)


def _warning_fires(w: PreviewWarning, ctx: _Context) -> bool:
    value = ctx.value(w.value)
    if value is None:
        return False
    if w.comparison == "equals":
        return value == w.operand
    if w.comparison == "in":
        return value in w.operand
    if w.comparison == "not_in":
        return value not in w.operand
    return not value.endswith(w.operand)  # endswith_not


def _refs_present(lookup: Any, args: dict[str, Any]) -> bool:
    templates = [lookup.path, *(lookup.query or {}).values()]
    return all(args.get(ref) is not None for t in templates for ref in re.findall(r"\{(\w+)\}", t))


def _failure_reason(exc: BaseException) -> str:
    """A short, content-free reason for a failed lookup."""
    if isinstance(exc, TimeoutError):
        return "timeout"
    if isinstance(exc, HTTPServiceError):
        return str(exc)[:80]
    if isinstance(exc, LookupError):
        return "not supported"
    return "error"


class PreviewService:
    """Builds previews. ``services`` are the live handlers, keyed by service name."""

    def __init__(
        self,
        registry: ToolRegistry,
        services: dict[str, ServiceHandler],
        *,
        timeout: float = DEFAULT_TIMEOUT,
        max_bytes: int = DEFAULT_MAX_BYTES,
        display_timezone: str = "UTC",
    ) -> None:
        self._zone = display_timezone
        ZoneInfo(display_timezone)  # fail at start-up, not on the first request
        self._registry = registry
        self._services = services
        self._timeout = timeout
        self._max_bytes = max_bytes

    def has_preview(self, tool: str) -> bool:
        definition = self._registry.get_tool(tool)
        return definition is not None and definition.preview is not None

    async def build(self, tool: str, args: dict[str, Any]) -> Preview | Unavailable | None:
        """The preview for ``tool(args)``, ``Unavailable`` on failure, ``None`` if undeclared."""
        definition = self._registry.get_tool(tool)
        if definition is None or definition.preview is None:
            return None
        try:
            return await asyncio.wait_for(self._build(definition, args), self._timeout)
        except TimeoutError:
            logger.warning("Preview for %s timed out", tool)
            return Unavailable("timeout", _now())
        except Exception:
            logger.exception("Preview for %s failed", tool)  # no args or content in the message
            return Unavailable("error", _now())

    async def _build(
        self, definition: ToolDefinition, args: dict[str, Any]
    ) -> Preview | Unavailable:
        spec = definition.preview
        assert spec is not None
        if spec.renderer not in IMPLEMENTED_RENDERERS:
            return Unavailable("renderer not available", _now())
        values: dict[str, Any] = dict(self._registry.apply_defaults(definition.name, args))
        if spec.renderer == "commit_files":
            # Its lookups depend on the files and on each other, so the renderer makes them
            preview = await render_commit_files(
                self._services.get(definition.service_name),
                values,
                params=spec.params,
                max_chars=spec.max_chars,
                built_at=_now(),
                budget=self._timeout * 0.75,
            )
            return self._fit(preview).seal()
        notes, failure = await self._run_lookups(definition, spec, values)
        if failure is not None:
            return Unavailable(failure, _now())
        times = TimeFormatter(self._zone)
        if spec.renderer != "template":
            preview = self._builtin(definition, spec, values, notes, times)
            if isinstance(preview, Unavailable):
                return preview
            first_ok = next((n for n in notes if n.status == "ok"), None)
            if first_ok is not None and times.seen:
                label = "last_changed" if spec.renderer == "entity_state" else "time"
                first_ok.raw_times = [f"{label}: {raw}" for _, raw in times.seen]
            if spec.confirm_text:
                preview.confirm_text = _Context(values, spec.max_chars).render(
                    spec.confirm_text, display=False
                )
            return self._fit(preview).seal()
        return self._render(definition, spec, values, notes, times)

    def _builtin(
        self,
        definition: ToolDefinition,
        spec: PreviewSpec,
        values: dict[str, Any],
        notes: list[LookupNote],
        times: TimeFormatter,
    ) -> Preview | Unavailable:
        kw: dict[str, Any] = {"max_chars": spec.max_chars, "built_at": _now()}
        if spec.renderer == "entity_state":
            return render_entity_state(definition, values, notes, times=times, **kw)
        if spec.renderer == "resource_summary":
            return render_resource_summary(values, notes, times=times, **kw)
        if spec.renderer == "email":
            return render_email(values, notes, params=spec.params, **kw)
        if spec.renderer == "automation":
            return render_automation(definition, values, notes, params=spec.params, **kw)
        return render_diff(values, notes, params=spec.params, **kw)

    async def _run_lookups(
        self, definition: ToolDefinition, spec: PreviewSpec, values: dict[str, Any]
    ) -> tuple[list[LookupNote], str | None]:
        """Run the lookups concurrently; fills ``values`` with the successful ones."""
        if not spec.lookups:
            return [], None
        service = self._services.get(definition.service_name)
        if service is None:
            return [], "service not configured"
        args = dict(values)
        # A lookup that needs an optional arg the agent left out is skipped, not failed
        runnable = [lk for lk in spec.lookups if _refs_present(lk, args)]
        if not runnable:
            return [], None

        async def one(lk: Any) -> Any:
            return await asyncio.wait_for(
                service.lookup(
                    lk.path,
                    args,
                    query=lk.query,
                    timeout=lk.timeout,
                    max_bytes=LOOKUP_MAX_BYTES,
                ),
                lk.timeout + 0.5,
            )

        results = await asyncio.gather(*(one(lk) for lk in runnable), return_exceptions=True)
        notes: list[LookupNote] = []
        failure: str | None = None
        for lk, result in zip(runnable, results, strict=True):
            if isinstance(result, asyncio.CancelledError):
                raise result
            if isinstance(result, BaseException):
                reason = _failure_reason(result)
                logger.info("Preview lookup %s of %s failed: %s", lk.id, definition.name, reason)
                notes.append(LookupNote(lk.id, "failed", reason, _now()))
                if lk.on_error == "unavailable" and failure is None:
                    failure = f"lookup {lk.id} failed ({reason})"
            else:
                values[lk.id] = result
                notes.append(LookupNote(lk.id, "ok", "", _now()))
        return notes, failure

    def _render(
        self,
        definition: ToolDefinition,
        spec: PreviewSpec,
        values: dict[str, Any],
        notes: list[LookupNote],
        times: TimeFormatter,
    ) -> Preview | Unavailable:
        ctx = _Context(values, spec.max_chars, times, frozenset(lk.id for lk in spec.lookups))
        rows = []
        formatted: list[Section] = []  # markdown and block fields, each its own section
        for f in spec.fields:
            label, value = ctx.render(f.label), ctx.render(f.value)
            if label is None or value is None:
                continue
            if f.format == "markdown":
                formatted.append(Section("markdown", label, value))
            elif f.format == "block":
                formatted.append(Section("text", label, value))
            else:
                rows.append([label, value])
        if spec.fields and not rows and not formatted:
            return Unavailable("no fields could be rendered", _now())
        title = (ctx.render(spec.title) if spec.title else None) or definition.name
        summary = (ctx.render(spec.summary) if spec.summary else None) or title
        if len(summary) > SUMMARY_LIMIT:
            summary = summary[: SUMMARY_LIMIT - 1] + "…"
        preview = Preview(
            title=title,
            summary=summary,
            built_at=_now(),
            sections=([Section("kv", "Details", rows)] if rows else []) + formatted,
            warnings=[
                ctx.render(w.text) or w.text for w in spec.warnings if _warning_fires(w, ctx)
            ],
            lookups=notes,
            confirm_text=ctx.render(spec.confirm_text, display=False)
            if spec.confirm_text
            else None,
        )
        for note in notes:
            note.raw_times = ctx.raw_times.get(note.id, [])
        return self._fit(preview).seal()

    def _fit(self, preview: Preview) -> Preview:
        """Keep the serialized preview under the size cap; truncation is always labelled."""

        def size() -> int:
            return len(json.dumps(preview.to_dict(), ensure_ascii=False).encode())

        while size() > self._max_bytes and preview.sections:
            preview.sections.pop()
            preview.truncated = True
        if preview.truncated:
            preview.warnings.append("preview is partial")
        return preview
