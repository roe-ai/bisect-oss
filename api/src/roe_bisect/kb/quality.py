"""Markdown & Mermaid v11 quality validation and deterministic sanitization for `roe-kb` docs."""
from __future__ import annotations

import json
import logging
import os
import posixpath
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

logger = logging.getLogger(__name__)

_FENCE_OPEN_RE = re.compile(r"^(\s*)(`{3,}|~{3,})(.*)$")
_H1_RE = re.compile(r"^#\s+\S")
_H2_RE = re.compile(r"^##\s+\S")
_ROUTING_HEADING_RE = re.compile(r"^##\s+Routing table\s*$", re.IGNORECASE)
_MD_LINK_RE = re.compile(r"(?<!!)\[([^\]]+)\]\(([^)\n]+)\)")
_INLINE_CODE_RE = re.compile(r"(`+)(?:(?!\1).)+\1")
_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")

# Mermaid header keywords supported by Mermaid 11 in our KB docs.
_MERMAID_HEADER_RE = re.compile(
    r"^(?:"
    r"flowchart(?:\s+(?:TB|TD|BT|RL|LR))?"
    r"|graph(?:\s+(?:TB|TD|BT|RL|LR))?"
    r"|sequenceDiagram"
    r"|stateDiagram(?:-v2)?"
    r"|classDiagram(?:-v2)?"
    r"|erDiagram"
    r"|gantt"
    r"|pie"
    r"|mindmap"
    r"|timeline"
    r"|gitGraph"
    r"|journey"
    r"|quadrantChart"
    r"|requirementDiagram"
    r"|C4Context|C4Container|C4Component|C4Dynamic|C4Deployment"
    r"|xychart-beta|block-beta|architecture-beta|packet-beta|kanban|sankey-beta|zenuml"
    r")\b",
    re.IGNORECASE,
)

# Non-HTML angle-bracket placeholders like <id>, <tenant>, <repo_short> that DOMPurify strips.
_ANGLE_PLACEHOLDER_RE = re.compile(r"(?<!<)<([a-zA-Z][a-zA-Z0-9_.-]{0,40})>(?!>)")
_HTML_INLINE_TAGS = frozenset(
    {"br", "b", "i", "u", "em", "strong", "code", "span", "small", "sub", "sup", "p", "div", "a", "hr"}
)

# Sequence diagram lines whose trailing text cannot contain unescaped semicolons `;`.
_SEQ_MSG_OR_NOTE_RE = re.compile(
    r"^(\s*(?:"
    r"Note\s+(?:left\s+of|right\s+of|over)\s+[^:\n]+:\s*"
    r"|[^\s:%][^:\n]*?(?:<<-->>|<<->>|-->>|->>|-->|->|--\)|-\)|--x|-x)[^:\n]+:\s*"
    r"|(?:par|and|alt|else|opt|loop|critical|option)\s+"
    r"))(.+)$"
)

# Flowchart pipe edge labels: match already-quoted `|"..."|` (which may contain `|`) first so we
# never split inside quoted labels like `-->|"User | None"|`, then fall back to unquoted `|...|`.
_FLOW_PIPE_EDGE_RE = re.compile(
    r'((?:<--?>|-->|---|-\.->|-\.-|==>|===|--o|--x|o--o|x--x|~~~)\s*)'
    r'(?:\|"[^"\n]*"\||\|([^|\n]+)\|)'
)
# Risky punctuation inside unquoted Mermaid flowchart labels.
_RISKY_LABEL_CHARS_RE = re.compile(r'[()\[\]{}/*:<>;#&\\"\']')

# Flowchart node shapes (always skip already-quoted labels starting with `"`):
# 1. Cylinder: ID[(label)] where label is not already quoted.
_FLOW_CYLINDER_RE = re.compile(r'\b([A-Za-z_][A-Za-z0-9_-]*)\[\((?!")([^)\n]+)\)\]')
# 2. Rectangular node: ID[label] (not [[, [(, or already quoted ["..."]).
_FLOW_RECT_RE = re.compile(r'\b([A-Za-z_][A-Za-z0-9_-]*)\[(?!\[|\(|")([^\[\]\n]+)\]')
_FLOW_SKIP_LINE_PREFIXES = (
    "%%",
    "subgraph ",
    "end",
    "classdef ",
    "class ",
    "style ",
    "linkstyle ",
    "click ",
    "direction ",
    "acctitle",
    "accdescr",
)

_MERMAID_SCRIPT = Path(__file__).resolve().with_name("mermaid_parse.mjs")
_MERMAID_HTTP_TIMEOUT_SECONDS = 5.0


@dataclass(slots=True)
class MermaidBlock:
    index: int
    start_line: int  # 1-based line number of opening fence
    end_line: int  # 1-based line number of closing fence
    code: str


@dataclass(slots=True)
class MermaidBlockCheck:
    index: int
    start_line: int
    ok: bool
    error: str | None = None
    parser: str = "static"


@dataclass(slots=True)
class DocQualityReport:
    ok: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    sanitized_markdown: str = ""
    mermaid_blocks_checked: int = 0
    mermaid_blocks_sanitized: int = 0
    mermaid_parser: str = "none"


def _strip_mermaid_frontmatter_and_comments(code: str) -> tuple[str, list[str]]:
    """Return `(header_line, body_lines)` skipping YAML frontmatter and `%%` directives."""
    lines = code.splitlines()
    idx = 0
    while idx < len(lines):
        s = lines[idx].strip()
        if not s or s.startswith("%%"):
            idx += 1
            continue
        if s == "---":
            idx += 1
            while idx < len(lines) and lines[idx].strip() != "---":
                idx += 1
            if idx < len(lines):
                idx += 1
            continue
        break
    if idx >= len(lines):
        return "", []
    return lines[idx].strip(), lines[idx + 1 :]


def _detect_mermaid_kind(code: str) -> str:
    header, _ = _strip_mermaid_frontmatter_and_comments(code)
    low = header.lower()
    if low.startswith(("flowchart", "graph")):
        return "flowchart"
    if low.startswith("sequencediagram"):
        return "sequence"
    return "other"


def _replace_angle_placeholders(code: str) -> str:
    """Replace non-HTML `<placeholder>` tokens with `{placeholder}` so strict DOMPurify keeps them."""

    def _sub(match: re.Match[str]) -> str:
        tag = match.group(1)
        low = tag.lower()
        if low in _HTML_INLINE_TAGS:
            return match.group(0)
        if re.search(rf"</{re.escape(tag)}\s*>", code, re.IGNORECASE):
            return match.group(0)
        return "{" + tag + "}"

    return _ANGLE_PLACEHOLDER_RE.sub(_sub, code)


def _strip_raw_semicolons(text: str) -> str:
    """Replace unescaped `;` (Mermaid sequenceDiagram statement terminators) inside payload text."""
    cleaned = re.sub(r";\s*(?=<br\s*/?>)", "", text, flags=re.IGNORECASE)
    out: list[str] = []
    i = 0
    n = len(cleaned)
    while i < n:
        if cleaned[i] == ";":
            lookback = cleaned[max(0, i - 12) : i]
            if re.search(r"&(?:#[0-9]{1,6}|#x[0-9a-fA-F]{1,6}|[a-zA-Z]{2,10})$", lookback):
                out.append(";")
            else:
                out.append(",")
        else:
            out.append(cleaned[i])
        i += 1
    return "".join(out)


def _quote_label_content(raw: str) -> str:
    inner = raw.strip().replace('"', "'")
    return f'"{inner}"'


def _transform_outside_quotes(text: str, transform: re.Pattern[str], repl) -> str:
    """Apply regex substitution only to unquoted segments outside `"..."` strings on one line."""
    parts: list[str] = []
    buf: list[str] = []
    in_quote = False
    for ch in text:
        if ch == '"':
            if in_quote:
                buf.append(ch)
                parts.append("".join(buf))
                buf = []
                in_quote = False
            else:
                if buf:
                    parts.append(transform.sub(repl, "".join(buf)))
                    buf = []
                buf.append(ch)
                in_quote = True
        else:
            buf.append(ch)
    if buf:
        seg = "".join(buf)
        parts.append(seg if in_quote else transform.sub(repl, seg))
    return "".join(parts)


def _sanitize_flowchart_line(line: str) -> str:
    stripped = line.strip()
    if not stripped or stripped.lower().startswith(_FLOW_SKIP_LINE_PREFIXES):
        return line

    # 1. Quote unquoted pipe edge labels containing characters that break Mermaid 11 parsing.
    def _quote_edge(m: re.Match[str]) -> str:
        arrow, unquoted = m.group(1), m.group(2)
        if unquoted is None:
            return m.group(0)
        trimmed = unquoted.strip()
        if _RISKY_LABEL_CHARS_RE.search(trimmed):
            return f"{arrow}|{_quote_label_content(trimmed)}|"
        return m.group(0)

    updated = _FLOW_PIPE_EDGE_RE.sub(_quote_edge, line)

    # 2. Quote cylinder node labels `ID[(...)]` outside quoted strings when containing risky chars.
    def _quote_cylinder(m: re.Match[str]) -> str:
        node_id, label = m.group(1), m.group(2)
        trimmed = label.strip()
        if _RISKY_LABEL_CHARS_RE.search(trimmed):
            return f"{node_id}[({_quote_label_content(trimmed)})]"
        return m.group(0)

    updated = _transform_outside_quotes(updated, _FLOW_CYLINDER_RE, _quote_cylinder)

    # 3. Quote rectangular node labels `ID[...]` outside quoted strings while preserving valid
    # parallelogram/trapezoid shapes (`[/.../]`, `[\...\]`, `[/...\]`, `[\.../]`).
    def _quote_rect(m: re.Match[str]) -> str:
        node_id, label = m.group(1), m.group(2)
        trimmed = label.strip()
        if not trimmed:
            return m.group(0)
        if len(trimmed) >= 2 and trimmed[0] in "/\\" and trimmed[-1] in "/\\":
            inner = trimmed[1:-1].strip()
            if inner and not (len(inner) >= 2 and inner.startswith('"') and inner.endswith('"')):
                if _RISKY_LABEL_CHARS_RE.search(inner):
                    return f"{node_id}[{trimmed[0]}{_quote_label_content(inner)}{trimmed[-1]}]"
            return m.group(0)
        if _RISKY_LABEL_CHARS_RE.search(trimmed):
            return f"{node_id}[{_quote_label_content(trimmed)}]"
        return m.group(0)

    updated = _transform_outside_quotes(updated, _FLOW_RECT_RE, _quote_rect)
    return updated


def sanitize_mermaid_code(code: str) -> str:
    """Deterministically normalize common LLM Mermaid v11 syntax slips without changing diagram semantics."""
    normalized = code.replace("\r\n", "\n").replace("\r", "\n").strip("\n")
    if not normalized.strip():
        return normalized

    lines = normalized.splitlines()
    if lines and re.match(r"^\s*```(?:mermaid)?\s*$", lines[0], re.IGNORECASE):
        lines = lines[1:]
    if lines and re.match(r"^\s*```\s*$", lines[-1]):
        lines = lines[:-1]
    normalized = "\n".join(lines).strip("\n")

    normalized = _replace_angle_placeholders(normalized)
    kind = _detect_mermaid_kind(normalized)

    if kind == "sequence":
        out_lines: list[str] = []
        for line in normalized.splitlines():
            m = _SEQ_MSG_OR_NOTE_RE.match(line)
            if m:
                out_lines.append(m.group(1) + _strip_raw_semicolons(m.group(2)))
            else:
                out_lines.append(line)
        return "\n".join(out_lines)

    if kind == "flowchart":
        return "\n".join(_sanitize_flowchart_line(line) for line in normalized.splitlines())

    return normalized


def extract_mermaid_blocks(markdown: str) -> list[MermaidBlock]:
    """Extract all fenced ```mermaid blocks with 1-based fence line numbers."""
    blocks: list[MermaidBlock] = []
    lines = markdown.splitlines()
    fence_char: str | None = None
    fence_len = 0
    in_mermaid = False
    start_line = 0
    buf: list[str] = []

    for lineno, line in enumerate(lines, start=1):
        m = _FENCE_OPEN_RE.match(line)
        if m:
            marker = m.group(2)
            info = m.group(3).strip()
            if fence_char is None:
                fence_char = marker[0]
                fence_len = len(marker)
                lang = info.split(None, 1)[0].lower() if info else ""
                if lang == "mermaid":
                    in_mermaid = True
                    start_line = lineno
                    buf = []
                continue
            if marker[0] == fence_char and len(marker) >= fence_len and not info:
                if in_mermaid:
                    blocks.append(
                        MermaidBlock(
                            index=len(blocks),
                            start_line=start_line,
                            end_line=lineno,
                            code="\n".join(buf),
                        )
                    )
                    in_mermaid = False
                    buf = []
                fence_char = None
                fence_len = 0
                continue
        if in_mermaid:
            buf.append(line)
    return blocks


def sanitize_mermaid_blocks_in_markdown(markdown: str) -> tuple[str, int]:
    """Sanitize every fenced ```mermaid block in `markdown`, returning `(updated_md, changed_count)`."""
    lines = markdown.splitlines(keepends=True)
    out: list[str] = []
    fence_char: str | None = None
    fence_len = 0
    in_mermaid = False
    buf: list[str] = []
    changed = 0

    for line in lines:
        raw_no_nl = line.rstrip("\r\n")
        m = _FENCE_OPEN_RE.match(raw_no_nl)
        if m:
            marker = m.group(2)
            info = m.group(3).strip()
            if fence_char is None:
                fence_char = marker[0]
                fence_len = len(marker)
                lang = info.split(None, 1)[0].lower() if info else ""
                if lang == "mermaid":
                    in_mermaid = True
                    buf = []
                out.append(line)
                continue
            if marker[0] == fence_char and len(marker) >= fence_len and not info:
                if in_mermaid:
                    original = "\n".join(buf)
                    cleaned = sanitize_mermaid_code(original)
                    if cleaned != original:
                        changed += 1
                    if cleaned:
                        out.append(cleaned + "\n")
                    in_mermaid = False
                    buf = []
                fence_char = None
                fence_len = 0
                out.append(line)
                continue
        if in_mermaid:
            buf.append(raw_no_nl)
        else:
            out.append(line)

    if in_mermaid and buf:
        out.extend(b + "\n" for b in buf)
    return "".join(out), changed


def _static_check_mermaid_code(code: str) -> str | None:
    """Fast pure-Python Mermaid v11 syntax sanity checks (used as fallback when Node is unavailable)."""
    stripped_code = code.strip()
    if not stripped_code:
        return "Mermaid diagram block is empty."
    header, body = _strip_mermaid_frontmatter_and_comments(stripped_code)
    if not header:
        return "Mermaid diagram is missing a diagram type header (e.g. `flowchart LR` or `sequenceDiagram`)."
    if not _MERMAID_HEADER_RE.match(header):
        return f"Unrecognized Mermaid diagram header: {header!r}."
    if not any(ln.strip() and not ln.strip().startswith("%%") for ln in body):
        return f"Mermaid diagram ({header}) has no nodes or edges."

    kind = _detect_mermaid_kind(stripped_code)
    if kind == "sequence":
        for offset, line in enumerate(stripped_code.splitlines(), start=1):
            m = _SEQ_MSG_OR_NOTE_RE.match(line)
            if m:
                payload = m.group(2)
                if _strip_raw_semicolons(payload) != payload:
                    return (
                        f"Line {offset} of sequenceDiagram contains an unescaped semicolon `;` "
                        "which terminates Mermaid sequence statements."
                    )
    elif kind == "flowchart":
        for offset, line in enumerate(stripped_code.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.lower().startswith(_FLOW_SKIP_LINE_PREFIXES):
                continue
            for m in _FLOW_PIPE_EDGE_RE.finditer(line):
                unquoted = m.group(2)
                if unquoted is None:
                    continue
                lbl = unquoted.strip()
                if any(ch in lbl for ch in "()[]{}"):
                    return (
                        f"Line {offset} has unquoted brackets/parentheses inside edge label `|{lbl}|`; "
                        'wrap the label in double quotes (`|"..."|`).'
                    )
            for m in _FLOW_RECT_RE.finditer(line):
                lbl = m.group(2).strip()
                if lbl.startswith("/") and not lbl.endswith(("/", "\\")):
                    return (
                        f"Line {offset} has unquoted node label starting with `/` (`[{lbl}]`), "
                        'which Mermaid parses as a parallelogram; wrap it in quotes (`["..."]`).'
                    )
    return None


def _resolve_mermaid_node_modules() -> Path | None:
    """Locate a directory containing `node_modules/mermaid` (Docker image or local `web/`)."""
    candidates: list[Path] = []
    env_dir = os.environ.get("BISECT_MERMAID_DIR", "").strip()
    if env_dir:
        candidates.append(Path(env_dir))
    candidates.append(Path("/opt/mermaid-validator"))
    here = Path(__file__).resolve()
    for parent in here.parents:
        web_dir = parent / "web"
        if (web_dir / "node_modules" / "mermaid").is_dir():
            candidates.append(web_dir)
            break
    for base in candidates:
        nm = base if base.name == "node_modules" else base / "node_modules"
        if (nm / "mermaid" / "dist" / "mermaid.core.mjs").is_file() or (
            nm / "mermaid" / "dist" / "mermaid.esm.min.mjs"
        ).is_file():
            return nm
    return None


def _validate_mermaid_via_http(
    codes: list[str],
    validator_url: str,
    *,
    timeout_seconds: float,
) -> list[tuple[bool, str | None]] | None:
    """Delegate Mermaid validation to an internal HTTP service (e.g. `web`'s `/internal/validate-mermaid`)."""
    parsed_url = urlsplit(validator_url)
    if parsed_url.scheme.lower() not in ("http", "https") or not parsed_url.hostname:
        logger.warning(
            "Ignoring invalid BISECT_MERMAID_VALIDATOR_URL=%r; falling back to static checks.",
            validator_url,
        )
        return None
    timeout = min(_MERMAID_HTTP_TIMEOUT_SECONDS, max(0.1, float(timeout_seconds)))
    post_kwargs: dict[str, Any] = {
        "json": {"diagrams": codes},
        "timeout": timeout,
        "follow_redirects": False,
    }
    internal_secret = (os.environ.get("BISECT_INTERNAL_DISPATCH_SECRET") or "").strip()
    if internal_secret:
        post_kwargs["headers"] = {"X-Bisect-Internal-Secret": internal_secret}
    try:
        response = httpx.post(
            validator_url,
            **post_kwargs,
        )
        if response.status_code != 200:
            logger.warning(
                "Mermaid HTTP validator at %s returned HTTP %d; falling back to static checks.",
                validator_url,
                response.status_code,
            )
            return None
        parsed = response.json()
        raw_results = parsed.get("results") if isinstance(parsed, dict) else None
        if not isinstance(raw_results, list) or len(raw_results) != len(codes):
            logger.warning(
                "Mermaid HTTP validator at %s returned malformed results; falling back to static checks.",
                validator_url,
            )
            return None
        out: list[tuple[bool, str | None]] = []
        for item in raw_results:
            if not isinstance(item, dict):
                logger.warning(
                    "Mermaid HTTP validator at %s returned non-object result item; falling back to static checks.",
                    validator_url,
                )
                return None
            ok = bool(item.get("ok"))
            err = None if ok else str(item.get("error") or "Mermaid syntax error")
            out.append((ok, err))
        return out
    except Exception as exc:
        logger.warning(
            "Mermaid HTTP validator at %s failed (%s); falling back to static checks.",
            validator_url,
            exc,
        )
        return None


def validate_mermaid_code_batch(
    codes: list[str],
    *,
    use_node_parser: bool = True,
    timeout_seconds: float = 20.0,
) -> tuple[list[tuple[bool, str | None]], str]:
    """Validate a list of raw Mermaid diagram strings via local Node, HTTP delegation, or static fallback."""
    if not codes:
        return [], "none"

    if use_node_parser:
        node_bin = shutil.which("node")
        node_modules = _resolve_mermaid_node_modules() if node_bin else None
        if node_bin and node_modules and _MERMAID_SCRIPT.is_file():
            minimal_env = {
                "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
                "HOME": os.environ.get("HOME", "/tmp"),
                "NODE_ENV": "production",
            }
            try:
                proc = subprocess.run(
                    [node_bin, str(_MERMAID_SCRIPT), str(node_modules)],
                    input=json.dumps({"blocks": codes}),
                    env=minimal_env,
                    capture_output=True,
                    text=True,
                    timeout=timeout_seconds,
                    check=False,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    parsed = json.loads(proc.stdout)
                    raw_results = parsed.get("results") or []
                    if len(raw_results) == len(codes):
                        out: list[tuple[bool, str | None]] = []
                        for item in raw_results:
                            ok = bool(item.get("ok"))
                            err = None if ok else str(item.get("error") or "Mermaid syntax error")
                            out.append((ok, err))
                        return out, "mermaid-node"
                logger.warning(
                    "Mermaid Node validator exited rc=%d (%s); falling back to static Mermaid checks.",
                    proc.returncode,
                    (proc.stderr or proc.stdout)[:300],
                )
            except Exception as exc:
                logger.warning("Mermaid Node validator failed (%s); falling back to static checks.", exc)
        else:
            validator_url = os.environ.get("BISECT_MERMAID_VALIDATOR_URL", "").strip()
            if validator_url:
                http_results = _validate_mermaid_via_http(
                    codes,
                    validator_url,
                    timeout_seconds=timeout_seconds,
                )
                if http_results is not None:
                    return http_results, "mermaid-http"

    fallback = [
        (err is None, err)
        for err in (_static_check_mermaid_code(c) for c in codes)
    ]
    return fallback, "static"


def validate_mermaid_blocks(
    markdown: str,
    *,
    use_node_parser: bool = True,
    timeout_seconds: float = 15.0,
) -> tuple[list[MermaidBlockCheck], str]:
    """Validate every fenced ```mermaid block in `markdown` using Mermaid v11 (with static fallback)."""
    blocks = extract_mermaid_blocks(markdown)
    if not blocks:
        return [], "none"

    results, parser_used = validate_mermaid_code_batch(
        [b.code for b in blocks],
        use_node_parser=use_node_parser,
        timeout_seconds=timeout_seconds,
    )
    checks = [
        MermaidBlockCheck(
            index=block.index,
            start_line=block.start_line,
            ok=ok,
            error=err,
            parser=parser_used,
        )
        for block, (ok, err) in zip(blocks, results, strict=True)
    ]
    return checks, parser_used


def _find_unclosed_fence(markdown: str) -> tuple[int, str] | None:
    """Return `(1-based start line, marker)` if any Markdown code fence is left unclosed."""
    fence_char: str | None = None
    fence_len = 0
    opened_at = 0
    marker_str = ""
    for lineno, line in enumerate(markdown.splitlines(), start=1):
        m = _FENCE_OPEN_RE.match(line)
        if not m:
            continue
        marker = m.group(2)
        info = m.group(3).strip()
        if fence_char is None:
            fence_char = marker[0]
            fence_len = len(marker)
            opened_at = lineno
            marker_str = marker + (f" {info}" if info else "")
        elif marker[0] == fence_char and len(marker) >= fence_len and not info:
            fence_char = None
            fence_len = 0
    if fence_char is not None:
        return opened_at, marker_str
    return None


def _scan_markdown_structure(markdown: str) -> tuple[bool, bool, bool, int]:
    """Return `(has_h1, has_h2, has_routing_heading, non_heading_body_chars)` outside fences."""
    has_h1 = False
    has_h2 = False
    has_routing = False
    body_chars = 0
    fence_char: str | None = None
    fence_len = 0
    for line in markdown.splitlines():
        m = _FENCE_OPEN_RE.match(line)
        if m:
            marker = m.group(2)
            info = m.group(3).strip()
            if fence_char is None:
                fence_char = marker[0]
                fence_len = len(marker)
                continue
            if marker[0] == fence_char and len(marker) >= fence_len and not info:
                fence_char = None
                fence_len = 0
                continue
        if fence_char is not None:
            body_chars += len(line.strip())
            continue
        stripped = line.strip()
        if not stripped:
            continue
        if _H1_RE.match(line):
            has_h1 = True
        elif _H2_RE.match(line):
            has_h2 = True
            if _ROUTING_HEADING_RE.match(line):
                has_routing = True
        else:
            body_chars += len(stripped)
    return has_h1, has_h2, has_routing, body_chars


def _find_broken_relative_links(
    markdown: str,
    *,
    doc_path: str,
    known_doc_paths: set[str],
) -> list[str]:
    broken: list[str] = []
    fence_char: str | None = None
    fence_len = 0
    for lineno, line in enumerate(markdown.splitlines(), start=1):
        m = _FENCE_OPEN_RE.match(line)
        if m:
            marker = m.group(2)
            info = m.group(3).strip()
            if fence_char is None:
                fence_char = marker[0]
                fence_len = len(marker)
                continue
            if marker[0] == fence_char and len(marker) >= fence_len and not info:
                fence_char = None
                fence_len = 0
                continue
        if fence_char is not None:
            continue
        stripped_code = _INLINE_CODE_RE.sub("", line)
        for link in _MD_LINK_RE.finditer(stripped_code):
            raw_dest = link.group(2).strip()
            url_token = raw_dest.split(None, 1)[0].strip("<>")
            if not url_token or url_token.startswith(("#", "/", "\\")) or _SCHEME_RE.match(url_token):
                continue
            target = url_token.split("#", 1)[0].split("?", 1)[0]
            if not target.endswith(".md"):
                continue
            base = posixpath.dirname(doc_path)
            norm = posixpath.normpath(posixpath.join(base, target)) if base else posixpath.normpath(target)
            if norm not in known_doc_paths:
                broken.append(f"Line {lineno}: broken relative KB link `{url_token}` -> `{norm}`")
    return broken


def validate_kb_doc_markdown(
    markdown: str,
    *,
    sanitize_mermaid: bool = True,
    min_chars: int = 0,
    require_h2: bool = False,
    require_routing_table: bool = False,
    existing_markdown: str | None = None,
    doc_path: str | None = None,
    known_doc_paths: set[str] | None = None,
    use_node_parser: bool = True,
    precomputed_mermaid_checks: tuple[list[MermaidBlockCheck], str] | None = None,
) -> DocQualityReport:
    """Sanitize and validate a generated or persisted KB Markdown document."""
    working = markdown
    mermaid_sanitized = 0
    if sanitize_mermaid and working:
        working, mermaid_sanitized = sanitize_mermaid_blocks_in_markdown(working)

    errors: list[str] = []
    warnings: list[str] = []
    stripped = working.strip()

    if not stripped:
        errors.append("Document markdown is empty.")
        return DocQualityReport(
            ok=False,
            errors=errors,
            warnings=warnings,
            sanitized_markdown=working,
            mermaid_blocks_checked=0,
            mermaid_blocks_sanitized=mermaid_sanitized,
            mermaid_parser="none",
        )

    unclosed = _find_unclosed_fence(working)
    if unclosed is not None:
        errors.append(f"Unclosed fenced code block opened at line {unclosed[0]} (`{unclosed[1]}`).")

    has_h1, has_h2, has_routing, body_chars = _scan_markdown_structure(working)
    if not has_h1:
        errors.append("Document is missing a top-level `# <Title>` H1 heading.")
    if body_chars == 0:
        errors.append("Document contains only a heading with no body content.")
    if min_chars > 0 and len(stripped) < min_chars:
        errors.append(
            f"Document is unexpectedly short ({len(stripped)} chars; expected at least {min_chars} chars)."
        )
    if require_h2 and not has_h2:
        errors.append("Document is missing `##` section headings.")
    if require_routing_table and not has_routing:
        errors.append("Overview `index.md` is missing the required `## Routing table` section.")

    if existing_markdown is not None:
        prev_len = len(existing_markdown.strip())
        shrink_floor = min(2500, max(500, int(prev_len * 0.25)))
        if prev_len >= 1500 and len(stripped) < shrink_floor:
            errors.append(
                f"Document shrank catastrophically from {prev_len} to {len(stripped)} chars "
                f"(below safety floor {shrink_floor} chars)."
            )

    if precomputed_mermaid_checks is not None:
        mermaid_checks, parser_used = precomputed_mermaid_checks
    else:
        mermaid_checks, parser_used = validate_mermaid_blocks(
            working, use_node_parser=use_node_parser
        )
    for chk in mermaid_checks:
        if not chk.ok:
            errors.append(
                f"Mermaid diagram #{chk.index + 1} (line {chk.start_line}) failed {chk.parser} "
                f"validation: {chk.error}"
            )

    if doc_path and known_doc_paths:
        for broken_msg in _find_broken_relative_links(
            working, doc_path=doc_path, known_doc_paths=known_doc_paths
        ):
            warnings.append(broken_msg)

    return DocQualityReport(
        ok=len(errors) == 0,
        errors=errors,
        warnings=warnings,
        sanitized_markdown=working,
        mermaid_blocks_checked=len(mermaid_checks),
        mermaid_blocks_sanitized=mermaid_sanitized,
        mermaid_parser=parser_used,
    )


def validate_kb_repo_dir(
    repo_kb_dir: Path,
    *,
    fix: bool = False,
    min_doc_chars: int = 200,
    use_node_parser: bool = True,
) -> dict[str, object]:
    """Validate (and optionally deterministically fix Mermaid in) all Markdown files under one repo KB."""
    root = repo_kb_dir.resolve()
    candidates: list[tuple[str, Path]] = []
    idx_file = root / "index.md"
    if idx_file.is_file():
        candidates.append(("overview", idx_file))
    for section in ("docs", "reverts", "learnings"):
        sec_dir = root / section
        if sec_dir.is_dir():
            for p in sorted(sec_dir.rglob("*.md")):
                candidates.append((section, p))

    known_paths = {str(p.relative_to(root)) for _, p in candidates}
    has_domain_docs = any(sec == "docs" for sec, _ in candidates)

    # First read all files and prepare optional deterministic Mermaid sanitization.
    prepared: list[tuple[str, Path, str, str, str, int]] = []
    all_codes: list[str] = []
    block_spans: list[tuple[list[MermaidBlock], int, int]] = []

    for section, fp in candidates:
        rel = str(fp.relative_to(root))
        raw = fp.read_text(encoding="utf-8", errors="replace")
        if fix:
            working, changed = sanitize_mermaid_blocks_in_markdown(raw)
        else:
            working, changed = raw, 0
        blocks = extract_mermaid_blocks(working)
        start = len(all_codes)
        all_codes.extend(b.code for b in blocks)
        block_spans.append((blocks, start, len(all_codes)))
        prepared.append((section, fp, rel, raw, working, changed))

    batch_results, parser_used = validate_mermaid_code_batch(
        all_codes, use_node_parser=use_node_parser
    )

    failures: list[dict[str, object]] = []
    warnings_out: list[dict[str, object]] = []
    docs_fixed = 0

    for (section, fp, rel, raw, working, changed), (blocks, start, end) in zip(
        prepared, block_spans, strict=True
    ):
        checks = [
            MermaidBlockCheck(
                index=b.index,
                start_line=b.start_line,
                ok=ok,
                error=err,
                parser=parser_used,
            )
            for b, (ok, err) in zip(blocks, batch_results[start:end], strict=True)
        ]
        is_primary = section in ("overview", "docs")
        enforce_depth = is_primary and min_doc_chars > 0
        report = validate_kb_doc_markdown(
            working,
            sanitize_mermaid=False,
            min_chars=min_doc_chars if is_primary else 0,
            require_h2=enforce_depth,
            require_routing_table=(section == "overview" and has_domain_docs and enforce_depth),
            doc_path=rel,
            known_doc_paths=known_paths,
            precomputed_mermaid_checks=(checks, parser_used if checks else "none"),
        )
        # Only write back deterministic fixes if they leave all Mermaid blocks valid.
        if fix and changed > 0 and working != raw and all(c.ok for c in checks):
            fp.write_text(working, encoding="utf-8")
            docs_fixed += 1
        if not report.ok:
            failures.append({"path": rel, "errors": report.errors})
        if report.warnings:
            warnings_out.append({"path": rel, "warnings": report.warnings})

    return {
        "repo_dir": str(root),
        "docs_checked": len(candidates),
        "mermaid_blocks_checked": len(all_codes),
        "mermaid_parser": parser_used if all_codes else "none",
        "docs_fixed": docs_fixed,
        "ok": len(failures) == 0,
        "failures": failures,
        "warnings": warnings_out,
    }
