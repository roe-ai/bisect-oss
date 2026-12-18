"""Deterministic SHA-pinned file and line-range citation verifier for `roe-kb` docs."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

BLOB_LINK_RE = re.compile(
    r"\[([^\]]+)\]\(https://github\.com/[^/]+/[^/]+/blob/[0-9a-fA-F]{7,64}/([^)#\s]+?)(?:#L(\d+)(?:-L?(\d+))?)?\)"
)
HUMAN_BLOCK_RE = re.compile(
    r"(<!--\s*human:start(?:\s+id=[\"']?([\w-]+)[\"']?)?\s*-->.*?<!--\s*human:end\s*-->)",
    re.DOTALL | re.IGNORECASE,
)


@dataclass(slots=True)
class CitationReport:
    total_links: int = 0
    valid_links: int = 0
    stripped_line_ranges: int = 0
    broken_paths: list[str] = field(default_factory=list)
    sanitized_markdown: str = ""

    @property
    def validity_rate(self) -> float:
        if self.total_links == 0:
            return 1.0
        return round(self.valid_links / self.total_links, 4)


def _file_line_count(root: Path, rel_path: str) -> int | None:
    cleaned = rel_path.lstrip("/")
    if not cleaned or "*" in cleaned:
        return -1  # glob link — do not reject as missing file
    try:
        target = (root / cleaned).resolve()
        target.relative_to(root.resolve())
    except ValueError:
        return None
    if target.is_dir():
        return -1
    if not target.is_file():
        return None
    with target.open("rb") as fh:
        return sum(1 for _ in fh)


_FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})(.*)$")


def verify_and_sanitize_citations(worktree_root: Path, markdown: str) -> CitationReport:
    """Validate every GitHub blob citation against `worktree_root` and strip bad line suffixes."""
    report = CitationReport()
    root = worktree_root.resolve()

    def _replace(match: re.Match[str]) -> str:
        full = match.group(0)
        label, rel_path, start_s, end_s = match.groups()
        report.total_links += 1
        line_count = _file_line_count(root, rel_path)
        if line_count is None:
            report.broken_paths.append(rel_path)
            return f"`{rel_path}`"
        if line_count == -1 or start_s is None:
            report.valid_links += 1
            return full
        start = int(start_s)
        end = int(end_s) if end_s is not None else start
        if 1 <= start <= end <= line_count:
            report.valid_links += 1
            return full
        report.stripped_line_ranges += 1
        url_part = full.split("](", 1)[1].rsplit("#L", 1)[0]
        clean_label = re.sub(r"\s*[:#•]\s*L?\d+(?:-L?\d+)?", "", label).strip() or rel_path
        return f"[{clean_label}]({url_part})"

    out_lines: list[str] = []
    fence_char: str | None = None
    fence_len = 0
    for line in markdown.splitlines(keepends=True):
        m = _FENCE_RE.match(line.rstrip("\r\n"))
        if m:
            marker = m.group(1)
            info = m.group(2).strip()
            if fence_char is None:
                fence_char, fence_len = marker[0], len(marker)
                out_lines.append(line)
                continue
            if marker[0] == fence_char and len(marker) >= fence_len and not info:
                fence_char, fence_len = None, 0
                out_lines.append(line)
                continue
        if fence_char is not None:
            out_lines.append(line)
        else:
            out_lines.append(BLOB_LINK_RE.sub(_replace, line))

    report.sanitized_markdown = "".join(out_lines)
    return report


def extract_human_blocks(existing_markdown: str) -> list[str]:
    """Return preserved `<!-- human:start --> ... <!-- human:end -->` sections."""
    return [m.group(1).strip() for m in HUMAN_BLOCK_RE.finditer(existing_markdown)]


def merge_human_blocks(new_markdown: str, blocks: list[str]) -> str:
    """Ensure every previously authored human-owned block survives incremental regeneration."""
    missing = [b for b in blocks if b not in new_markdown]
    if not missing:
        return new_markdown
    return new_markdown.rstrip() + "\n\n" + "\n\n".join(missing) + "\n"
