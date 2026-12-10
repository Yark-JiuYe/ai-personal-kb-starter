#!/usr/bin/env python3
"""Personal AI Knowledge Base automated linter (zero third-party dependencies).

Hard checks (fail exit code 1):
  1. Local relative Markdown links across all .md files (0 broken links).
  2. CURRENT.md hard line cap (<= 60 lines; roll history into sibling LOG.md).
  3. Anti-status-drift on entry / INDEX / PROJECT / CURRENT files (no PR review claims in prose).
  4. Exact duplicate files by SHA256 across the repository.
  5. Media & large-file boundary (blocks .zip/.mp4/.mov/.mkv/.avi/.psd or >500 KB files).
  6. Secret & credential leak guard (blocks common API keys, GitHub tokens, private keys).

Soft checks (warnings, exit code 0):
  7. Unindexed Wiki pages (04_知识库/) or projects (03_项目/) missing from INDEX.md.
  8. Stale CURRENT.md review date (> 30 days since 核对日期).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import os
import re
import sys
import urllib.parse
from collections import defaultdict
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

CURRENT_MAX_LINES = 60
MAX_FILE_BYTES = 500 * 1024  # 500 KB
STALE_DAYS = 30
FORBIDDEN_EXTS = {".zip", ".mp4", ".mov", ".mkv", ".avi", ".psd", ".rar", ".7z"}
TEXT_SCAN_EXTS = {".md", ".txt", ".json", ".yml", ".yaml", ".csv", ".env", ".ini", ".toml"}

MD_LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
FENCED_CODE_RE = re.compile(r"```.*?```", re.DOTALL)
DATE_LINE_RE = re.compile(r"核对日期[^0-9]*(\d{4}-\d{2}-\d{2})")

STALE_PATTERNS = [
    re.compile(r"PR\s*#\d+[^\n]{0,24}(待审|候审|未合并|待批准)"),
    re.compile(r"(不得合并|不合并|未合并)\s*main"),
    re.compile(r"候选建档[^\n]{0,20}(待本人审核|不代表已发布)"),
    re.compile(r"待审增量"),
]

SECRET_PATTERNS = [
    ("OpenAI/API Key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("GitHub Fine-Grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
]


def iter_repo_files() -> list[Path]:
    files: list[Path] = []
    for root, dirs, filenames in os.walk(REPO_ROOT):
        dirs[:] = [d for d in dirs if d not in {".git", "node_modules", "__pycache__"}]
        for name in filenames:
            files.append(Path(root) / name)
    return sorted(files)


def rel_posix(path: Path) -> str:
    return path.relative_to(REPO_ROOT).as_posix()


def check_broken_links(files: list[Path]) -> tuple[int, list[str]]:
    errors: list[str] = []
    checked = 0
    for f in files:
        if f.suffix.lower() != ".md":
            continue
        text = f.read_text(encoding="utf-8", errors="replace")
        cleaned = FENCED_CODE_RE.sub("", text)
        for m in MD_LINK_RE.finditer(cleaned):
            raw = m.group(1).strip()
            if re.match(r"^(https?://|mailto:|#|skills://)", raw, re.IGNORECASE):
                continue
            target = raw.split()[0].split("#")[0]
            if not target:
                continue
            checked += 1
            decoded = urllib.parse.unquote(target)
            resolved = (f.parent / decoded).resolve()
            if not resolved.exists():
                errors.append(f"[BROKEN_LINK] {rel_posix(f)} -> {target}")
    return checked, errors


def check_current_line_cap(files: list[Path]) -> list[str]:
    errors: list[str] = []
    for f in files:
        if f.name != "CURRENT.md":
            continue
        lines = f.read_text(encoding="utf-8", errors="replace").splitlines()
        if len(lines) > CURRENT_MAX_LINES:
            errors.append(
                f"[CURRENT_TOO_LONG] {rel_posix(f)}: {len(lines)} lines "
                f"(limit <= {CURRENT_MAX_LINES}; roll history into LOG.md)"
            )
    return errors


def check_stale_pr_status(files: list[Path]) -> list[str]:
    errors: list[str] = []
    fixed_targets = {"README.md", "AI_START.md", "03_项目/INDEX.md", "04_知识库/INDEX.md"}
    for f in files:
        rel = rel_posix(f)
        if "/模板/" in rel or "/_归档/" in rel or rel.startswith("09_维护与规范/"):
            continue
        is_target = rel in fixed_targets or (
            rel.startswith("03_项目/")
            and f.name in {"CURRENT.md", "PROJECT.md", "INDEX.md"}
        )
        if not is_target:
            continue
        lines = f.read_text(encoding="utf-8", errors="replace").splitlines()
        for idx, line in enumerate(lines, start=1):
            for pat in STALE_PATTERNS:
                if pat.search(line):
                    errors.append(
                        f"[STALE_PR_STATUS] {rel}:{idx}: matched '{pat.pattern}' -> {line.strip()[:100]}"
                    )
                    break
    return errors


def check_duplicates(files: list[Path]) -> list[str]:
    by_hash: dict[str, list[str]] = defaultdict(list)
    for f in files:
        if f.stat().st_size == 0:
            continue
        h = hashlib.sha256(f.read_bytes()).hexdigest()
        by_hash[h].append(rel_posix(f))
    errors: list[str] = []
    for _, paths in sorted(by_hash.items()):
        if len(paths) > 1:
            errors.append(f"[DUPLICATE_FILE] ({len(paths)} copies): " + " | ".join(paths))
    return errors


def check_media_boundary(files: list[Path]) -> list[str]:
    errors: list[str] = []
    for f in files:
        rel = rel_posix(f)
        size = f.stat().st_size
        ext = f.suffix.lower()
        if ext in FORBIDDEN_EXTS:
            errors.append(f"[BINARY_ASSET] {rel} ({size // 1024} KB, ext={ext})")
        elif size > MAX_FILE_BYTES:
            errors.append(f"[LARGE_FILE] {rel} ({size // 1024} KB > 500 KB limit)")
    return errors


def check_secrets(files: list[Path]) -> list[str]:
    errors: list[str] = []
    self_path = Path(__file__).resolve()
    for f in files:
        if f.resolve() == self_path:
            continue
        if f.suffix.lower() not in TEXT_SCAN_EXTS:
            continue
        text = f.read_text(encoding="utf-8", errors="replace")
        for idx, line in enumerate(text.splitlines(), start=1):
            for label, pat in SECRET_PATTERNS:
                if pat.search(line):
                    errors.append(f"[POSSIBLE_SECRET] {rel_posix(f)}:{idx} ({label})")
                    break
    return errors


def check_unindexed_entries(files: list[Path]) -> list[str]:
    warnings: list[str] = []

    wiki_index = REPO_ROOT / "04_知识库" / "INDEX.md"
    if wiki_index.exists():
        index_text = wiki_index.read_text(encoding="utf-8", errors="replace")
        for f in files:
            rel = rel_posix(f)
            if not rel.startswith("04_知识库/") or f.suffix.lower() != ".md":
                continue
            if f.name in {"INDEX.md", "模板_知识专题.md"}:
                continue
            sub_rel = rel[len("04_知识库/") :]
            if sub_rel not in index_text and urllib.parse.quote(sub_rel) not in index_text:
                warnings.append(f"[UNINDEXED_WIKI] {rel} not linked in 04_知识库/INDEX.md")

    proj_index = REPO_ROOT / "03_项目" / "INDEX.md"
    if proj_index.exists():
        p_text = proj_index.read_text(encoding="utf-8", errors="replace")
        proj_root = REPO_ROOT / "03_项目"
        for child in sorted(proj_root.iterdir()):
            if not child.is_dir() or child.name in {"模板", "_归档"}:
                continue
            if child.name not in p_text:
                warnings.append(
                    f"[UNINDEXED_PROJECT] 03_项目/{child.name}/ not referenced in 03_项目/INDEX.md"
                )

    return warnings


def check_stale_review_dates(files: list[Path]) -> list[str]:
    warnings: list[str] = []
    today = dt.date.today()
    for f in files:
        rel = rel_posix(f)
        if f.name != "CURRENT.md" or "/模板/" in rel or "/_归档/" in rel:
            continue
        text = f.read_text(encoding="utf-8", errors="replace")
        m = DATE_LINE_RE.search(text)
        if not m:
            continue
        try:
            review_date = dt.date.fromisoformat(m.group(1))
        except ValueError:
            continue
        delta = (today - review_date).days
        if delta > STALE_DAYS:
            warnings.append(
                f"[STALE_REVIEW] {rel}: 核对日期 {review_date.isoformat()} ({delta} days ago > {STALE_DAYS}d)"
            )
    return warnings


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    files = iter_repo_files()

    checked_links, link_errors = check_broken_links(files)
    current_errors = check_current_line_cap(files)
    stale_pr_errors = check_stale_pr_status(files)
    dup_errors = check_duplicates(files)
    media_errors = check_media_boundary(files)
    secret_errors = check_secrets(files)

    index_warnings = check_unindexed_entries(files)
    date_warnings = check_stale_review_dates(files)

    all_errors = (
        link_errors
        + current_errors
        + stale_pr_errors
        + dup_errors
        + media_errors
        + secret_errors
    )
    all_warnings = index_warnings + date_warnings

    print(f"=== KB Lint Report ({len(files)} files scanned) ===")
    print(f"1. Local Markdown links: {checked_links} checked, {len(link_errors)} broken")
    print(f"2. CURRENT.md <= {CURRENT_MAX_LINES} lines: {len(current_errors)} violations")
    print(f"3. Anti-status-drift (entry/INDEX/PROJECT/CURRENT): {len(stale_pr_errors)} violations")
    print(f"4. Exact duplicate files (SHA256): {len(dup_errors)} groups")
    print(f"5. Media/large-file boundary (>500 KB or binary): {len(media_errors)} violations")
    print(f"6. Secret/credential leak guard: {len(secret_errors)} violations")
    print(f"7. Unindexed Wiki/Project entries (warning): {len(index_warnings)}")
    print(f"8. Stale CURRENT.md review date > {STALE_DAYS}d (warning): {len(date_warnings)}")

    if all_warnings:
        print("\n--- WARNINGS ---")
        for w in all_warnings:
            print(w)

    if all_errors:
        print("\n--- ERRORS ---")
        for err in all_errors:
            print(err)
        print(f"\nRESULT: FAILED ({len(all_errors)} error(s), {len(all_warnings)} warning(s))")
        return 1

    print(f"\nRESULT: PASSED (0 errors, {len(all_warnings)} warning(s))")
    return 0


if __name__ == "__main__":
    sys.exit(main())
