#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exempt verified Cursor usage/quota notices from `just merge-pr` gates.

    cursor_quota.py --self-test
    cursor_quota.py --check-reviews --pr <N> [--allow-comments] < graphql.json
    cursor_quota.py --check-failure-exempt --repo <owner/repo> --sha <sha> --pr <N> < rollup.json

Fails closed on every ambiguous, incomplete, spoofed, or non-quota condition:
- Unresolved review threads and `CHANGES_REQUESTED` reviews are never exempted.
- Top-level comments are exempted only for exact `cursor` / `cursor[bot]` logins
  whose first heading line matches known Cursor usage/spend/quota boilerplate.
- Check failures are exempted only when every non-passing rollup entry is a
  `FAILURE` from `app.slug == "cursor"` matching `^Cursor (?:Bugbot|Security Agent\\b)`
  backed by explicit quota text (or a matching `Request ID` in a Cursor quota comment).
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from collections.abc import Callable

BOT_LOGIN_RE = re.compile(r"^(claude|cursor|github-advanced-security|codeql)", re.IGNORECASE)
CURSOR_EXACT_LOGINS = frozenset({"cursor", "cursor[bot]"})
CURSOR_CHECK_NAME_RE = re.compile(r"^Cursor (?:Bugbot|Security Agent\b)", re.IGNORECASE)
REQUEST_ID_RE = re.compile(
    r"\bRequest ID:\s*([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b",
    re.IGNORECASE,
)

HTML_HEADING_RE = re.compile(r"^<h[1-6]\b[^>]*>(.*?)</h[1-6]>$", re.IGNORECASE)
MD_HEADING_RE = re.compile(r"^#{1,6}\s+")

CURSOR_QUOTA_COMMENT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"^bugbot couldn['\u2019]t run\s*[-\u2013\u2014:]\s*(?:usage|spend|quota)\s+limit\s+reached$",
        re.IGNORECASE,
    ),
    re.compile(
        r"^security review run failed to start:.*(?:usage|spend|weekly|quota)\s+limit",
        re.IGNORECASE,
    ),
)

CURSOR_QUOTA_OUTPUT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bweekly usage limit reached\b", re.IGNORECASE),
    re.compile(r"\busage limit reached\b", re.IGNORECASE),
    re.compile(r"\bhit a usage or spend limit\b", re.IGNORECASE),
    re.compile(r"\bbuy credits to keep going\b", re.IGNORECASE),
    re.compile(r"\bspend limit reached\b", re.IGNORECASE),
    re.compile(r"\bcredit balance\b", re.IGNORECASE),
)

PASSING_STATES = frozenset({"SKIPPED", "SUCCESS", "NEUTRAL"})


def _first_non_empty_line(body: str) -> str:
    for line in body.splitlines():
        stripped = line.strip()
        if stripped:
            return stripped
    return ""


def _strip_heading(line: str) -> str:
    cleaned = line.strip()
    html_m = HTML_HEADING_RE.match(cleaned)
    if html_m:
        cleaned = html_m.group(1).strip()
    cleaned = MD_HEADING_RE.sub("", cleaned).strip()
    return cleaned


def is_cursor_quota_comment(body: str) -> bool:
    """True only when the comment's first heading matches Cursor quota boilerplate."""
    first = _strip_heading(_first_non_empty_line(body))
    if not first:
        return False
    return any(pat.search(first) for pat in CURSOR_QUOTA_COMMENT_PATTERNS)


def is_cursor_quota_check_output(
    title: str | None, summary: str | None, text: str | None
) -> bool:
    """True when Cursor check-run output explicitly reports a usage/spend/credit limit."""
    parts = [p.strip() for p in (title, summary, text) if isinstance(p, str) and p.strip()]
    if not parts:
        return False
    combined = "\n".join(parts)
    return any(pat.search(combined) for pat in CURSOR_QUOTA_OUTPUT_PATTERNS)


def _login_of(obj: object) -> str:
    if not isinstance(obj, dict):
        return ""
    login = obj.get("login")
    return login.strip() if isinstance(login, str) else ""


def evaluate_reviews(
    payload: object, allow_comments: bool = False
) -> tuple[int, list[str], list[str]]:
    """Inspect GraphQL PR review feedback into (exit_code, blocking_lines, notes)."""
    if not isinstance(payload, dict):
        return 1, ["invalid GraphQL response payload"], []
    data = payload.get("data")
    repo = data.get("repository") if isinstance(data, dict) else None
    pr = repo.get("pullRequest") if isinstance(repo, dict) else None
    if not isinstance(pr, dict):
        return 1, ["missing pullRequest in GraphQL response"], []

    threads = pr.get("reviewThreads")
    reviews = pr.get("latestReviews")
    comments = pr.get("comments")
    for key, conn in (
        ("reviewThreads", threads),
        ("latestReviews", reviews),
        ("comments", comments),
    ):
        if not isinstance(conn, dict) or not isinstance(conn.get("nodes"), list):
            return 1, [f"malformed {key} connection in GraphQL response"], []

    blocking: list[str] = []
    notes: list[str] = []

    for node in threads["nodes"]:
        if not isinstance(node, dict):
            blocking.append("  - [thread:?] malformed reviewThread node")
            continue
        if node.get("isResolved") is not True:
            path = node.get("path") or "?"
            line = node.get("line")
            line_text = "?" if line is None else str(line)
            c_nodes = (
                node["comments"].get("nodes")
                if isinstance(node.get("comments"), dict)
                and isinstance(node["comments"].get("nodes"), list)
                else []
            )
            first_c = c_nodes[0] if c_nodes and isinstance(c_nodes[0], dict) else {}
            author = _login_of(first_c.get("author")) or "?"
            first_line = _first_non_empty_line(str(first_c.get("body") or ""))
            blocking.append(f"  - [thread:{author}] {path}:{line_text}: {first_line}")

    for node in reviews["nodes"]:
        if not isinstance(node, dict):
            blocking.append("  - [review:?] malformed latestReviews node")
            continue
        if node.get("state") == "CHANGES_REQUESTED":
            author = _login_of(node.get("author")) or "?"
            first_line = _first_non_empty_line(str(node.get("body") or ""))
            blocking.append(f"  - [review:{author}] CHANGES_REQUESTED: {first_line}")

    for node in comments["nodes"]:
        if not isinstance(node, dict):
            blocking.append("  - [comment:?] malformed comments node")
            continue
        author = _login_of(node.get("author"))
        body = str(node.get("body") or "")
        if BOT_LOGIN_RE.search(author):
            first_line = _first_non_empty_line(body)
            if author.lower() in CURSOR_EXACT_LOGINS and is_cursor_quota_comment(body):
                notes.append(
                    f"Note: ignoring Cursor usage-limit notice comment ({author}): {first_line}"
                )
            else:
                blocking.append(f"  - [comment:{author}] {first_line}")

    for key, conn in (
        ("reviewThreads", threads),
        ("latestReviews", reviews),
        ("comments", comments),
    ):
        page_info = conn.get("pageInfo")
        if isinstance(page_info, dict) and page_info.get("hasNextPage") is True:
            blocking.append(
                f"  - [pagination:{key}] more than 100 entries; inspect remaining feedback manually"
            )

    if blocking and not allow_comments:
        return 1, blocking, notes
    if blocking and allow_comments:
        notes.append(
            f"Note: MERGE_ALLOW_COMMENTS=1 overriding {len(blocking)} review/scanner finding(s)."
        )
    return 0, [], notes


def _has_matching_bugbot_quota_comment(req_id: str, issue_comments: list[dict]) -> bool:
    req_lower = req_id.lower()
    for comment in issue_comments:
        if not isinstance(comment, dict):
            continue
        login = _login_of(comment.get("user")).lower()
        body = str(comment.get("body") or "")
        if (
            login in CURSOR_EXACT_LOGINS
            and is_cursor_quota_comment(body)
            and req_lower in body.lower()
        ):
            return True
    return False


def evaluate_failure_exempt(
    rollup_payload: object,
    check_runs: list[dict],
    issue_comments: list[dict] | None = None,
    comments_loader: Callable[[], list[dict]] | None = None,
) -> tuple[bool, list[str], str]:
    """Return (exempt, exempted_names, reason) for a failing statusCheckRollup.

    Exempts ONLY when every non-passing entry is a `FAILURE` belonging to
    `app.slug == "cursor"` matching `CURSOR_CHECK_NAME_RE` with quota proof.
    """
    if not isinstance(rollup_payload, dict):
        return False, [], "invalid statusCheckRollup JSON"
    rollup = rollup_payload.get("statusCheckRollup")
    if not isinstance(rollup, list) or not rollup:
        return False, [], "empty statusCheckRollup"

    non_passing: list[tuple[str, str]] = []
    for entry in rollup:
        if not isinstance(entry, dict):
            return False, [], "malformed entry in statusCheckRollup"
        state = str(entry.get("conclusion") or entry.get("state") or "").strip().upper()
        name = str(entry.get("name") or entry.get("context") or "").strip()
        if state in PASSING_STATES:
            continue
        non_passing.append((name, state))

    if not non_passing:
        return False, [], "no non-passing checks found to exempt"

    unique_names: list[str] = []
    seen: set[str] = set()
    for name, state in non_passing:
        if state != "FAILURE":
            return False, [], f"non-exempt check state {state or 'UNKNOWN'} on {name or '?'}"
        if not CURSOR_CHECK_NAME_RE.match(name):
            return False, [], f"non-Cursor check failed: {name or '?'}"
        if name not in seen:
            seen.add(name)
            unique_names.append(name)

    loaded_comments = issue_comments
    exempted: list[str] = []
    for name in unique_names:
        matches = [
            cr
            for cr in check_runs
            if isinstance(cr, dict)
            and str(cr.get("name") or "").strip() == name
            and isinstance(cr.get("app"), dict)
            and str(cr["app"].get("slug") or "").strip().lower() == "cursor"
        ]
        if not matches:
            return False, [], f"no cursor check-run record found for {name}"
        latest = max(
            matches,
            key=lambda cr: cr["id"] if isinstance(cr.get("id"), int) else -1,
        )
        if str(latest.get("conclusion") or "").strip().lower() != "failure":
            return False, [], f"latest cursor check-run for {name} is not failure"
        output = latest.get("output") if isinstance(latest.get("output"), dict) else {}
        title = output.get("title")
        summary = output.get("summary")
        text = output.get("text")

        if is_cursor_quota_check_output(title, summary, text):
            exempted.append(name)
            continue

        summary_str = summary if isinstance(summary, str) else ""
        if "bugbot failed to run" in summary_str.lower():
            req_match = REQUEST_ID_RE.search(summary_str)
            if req_match:
                if loaded_comments is None and comments_loader is not None:
                    loaded_comments = comments_loader()
                if isinstance(loaded_comments, list) and _has_matching_bugbot_quota_comment(
                    req_match.group(1), loaded_comments
                ):
                    exempted.append(name)
                    continue

        return False, [], f"no Cursor quota-limit proof for check {name}"

    return True, exempted, "ok"


def _gh_api_slurp(endpoint: str) -> list:
    proc = subprocess.run(
        ["gh", "api", "--paginate", "--slurp", endpoint],
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"gh api {endpoint} failed: {proc.stderr.strip()}")
    data = json.loads(proc.stdout)
    if not isinstance(data, list):
        raise RuntimeError(f"unexpected non-list response from gh api --slurp {endpoint}")
    return data


def _fetch_check_runs(repo: str, sha: str) -> list[dict]:
    pages = _gh_api_slurp(f"repos/{repo}/commits/{sha}/check-runs?per_page=100")
    runs: list[dict] = []
    for page in pages:
        if isinstance(page, dict) and isinstance(page.get("check_runs"), list):
            runs.extend(cr for cr in page["check_runs"] if isinstance(cr, dict))
    return runs


def _fetch_issue_comments(repo: str, pr: str) -> list[dict]:
    pages = _gh_api_slurp(f"repos/{repo}/issues/{pr}/comments?per_page=100")
    comments: list[dict] = []
    for page in pages:
        if isinstance(page, list):
            comments.extend(c for c in page if isinstance(c, dict))
    return comments


def _graphql_payload(
    *,
    threads: list[dict] | None = None,
    reviews: list[dict] | None = None,
    comments: list[dict] | None = None,
    has_next_threads: bool = False,
    has_next_reviews: bool = False,
    has_next_comments: bool = False,
) -> dict:
    return {
        "data": {
            "repository": {
                "pullRequest": {
                    "reviewThreads": {
                        "pageInfo": {"hasNextPage": has_next_threads},
                        "nodes": threads or [],
                    },
                    "latestReviews": {
                        "pageInfo": {"hasNextPage": has_next_reviews},
                        "nodes": reviews or [],
                    },
                    "comments": {
                        "pageInfo": {"hasNextPage": has_next_comments},
                        "nodes": comments or [],
                    },
                }
            }
        }
    }


def self_test() -> int:
    """Prove both exemption paths pass on real quota payloads and fail closed otherwise."""
    req_id = "0e754c0d-ee4b-445b-a91b-749823e270d9"
    bugbot_quota_body = (
        "<h3>Bugbot couldn't run - usage limit reached</h3>\n\n"
        "Bugbot is counted against Cursor usage for this user or team, and this run "
        "hit a usage or spend limit.\n\n"
        "A user or team admin can review and increase usage limits in the "
        "[Cursor dashboard](https://www.cursor.com/dashboard/spending).\n\n"
        f"(requestId: {req_id})\n"
    )

    # --- Comment exemption tests ---
    # 1. Real PR #391 Bugbot quota comment from cursor -> exempted, exit 0.
    code, blocking, notes = evaluate_reviews(
        _graphql_payload(comments=[{"author": {"login": "cursor"}, "body": bugbot_quota_body}])
    )
    assert code == 0 and not blocking and len(notes) == 1, (code, blocking, notes)

    # 2. Real Bugbot finding comment mentioning "usage limit" in paragraph 2 -> blocks.
    finding_body = (
        "<h3>Bugbot found 1 issue</h3>\n\n"
        "The retry loop fails to back off when hitting a usage limit error."
    )
    code, blocking, _ = evaluate_reviews(
        _graphql_payload(comments=[{"author": {"login": "cursor"}, "body": finding_body}])
    )
    assert code == 1 and len(blocking) == 1, (code, blocking)

    # 3. Same quota heading posted by claude or codeql -> blocks (only cursor exempted).
    for other_bot in ("claude", "claude[bot]", "codeql", "github-advanced-security"):
        code, blocking, _ = evaluate_reviews(
            _graphql_payload(
                comments=[{"author": {"login": other_bot}, "body": bugbot_quota_body}]
            )
        )
        assert code == 1 and len(blocking) == 1, (other_bot, code, blocking)

    # 4. Unresolved reviewThread from cursor alongside quota comment -> blocks.
    code, blocking, _ = evaluate_reviews(
        _graphql_payload(
            threads=[
                {
                    "isResolved": False,
                    "path": "src/main.rs",
                    "line": 12,
                    "comments": {"nodes": [{"author": {"login": "cursor"}, "body": "fix this"}]},
                }
            ],
            comments=[{"author": {"login": "cursor"}, "body": bugbot_quota_body}],
        )
    )
    assert code == 1 and any("[thread:cursor]" in b for b in blocking), (code, blocking)

    # 5. CHANGES_REQUESTED review alongside quota comment -> blocks.
    code, blocking, _ = evaluate_reviews(
        _graphql_payload(
            reviews=[
                {
                    "state": "CHANGES_REQUESTED",
                    "author": {"login": "reviewer"},
                    "body": "Please fix",
                }
            ],
            comments=[{"author": {"login": "cursor"}, "body": bugbot_quota_body}],
        )
    )
    assert code == 1 and any("CHANGES_REQUESTED" in b for b in blocking), (code, blocking)

    # 6. hasNextPage: true with 0 visible findings -> blocks (fail closed).
    code, blocking, _ = evaluate_reviews(_graphql_payload(has_next_comments=True))
    assert code == 1 and any("pagination" in b for b in blocking), (code, blocking)

    # 7. pullRequest: null -> blocks even with --allow-comments.
    code, blocking, _ = evaluate_reviews(
        {"data": {"repository": {"pullRequest": None}}}, allow_comments=True
    )
    assert code == 1 and blocking, (code, blocking)

    # 8. --allow-comments overrides real comment findings on a valid pullRequest payload.
    code, blocking, notes = evaluate_reviews(
        _graphql_payload(comments=[{"author": {"login": "claude"}, "body": "Finding"}]),
        allow_comments=True,
    )
    assert code == 0 and not blocking and notes, (code, blocking, notes)

    # --- Failure check exemption tests ---
    sec_name = "Cursor Security Agent: Security Reviewer"
    sec_cr = {
        "id": 100,
        "name": sec_name,
        "conclusion": "failure",
        "app": {"slug": "cursor"},
        "output": {
            "title": sec_name,
            "summary": (
                "Security Review run failed to start: Automation GitHub integration "
                "validation failed: Weekly usage limit reached. It resets in 3 days."
            ),
            "text": "",
        },
    }
    bugbot_cr = {
        "id": 200,
        "name": "Cursor Bugbot",
        "conclusion": "failure",
        "app": {"slug": "cursor"},
        "output": {
            "title": "Error",
            "summary": f"Bugbot failed to run\n\nRequest ID: {req_id}",
            "text": "",
        },
    }
    matching_comment = {"user": {"login": "cursor"}, "body": bugbot_quota_body}
    wrong_id_comment = {
        "user": {"login": "cursor"},
        "body": bugbot_quota_body.replace(req_id, "11111111-1111-1111-1111-111111111111"),
    }

    # 9. Cursor Security Agent quota FAILURE -> exempt.
    ok, names, reason = evaluate_failure_exempt(
        {"statusCheckRollup": [{"name": sec_name, "conclusion": "FAILURE"}]},
        [sec_cr],
    )
    assert ok and names == [sec_name], (ok, names, reason)

    # 10. Cursor Bugbot FAILURE with matching Request ID quota comment -> exempt.
    ok, names, reason = evaluate_failure_exempt(
        {"statusCheckRollup": [{"name": "Cursor Bugbot", "conclusion": "FAILURE"}]},
        [bugbot_cr],
        [matching_comment],
    )
    assert ok and names == ["Cursor Bugbot"], (ok, names, reason)

    # 11. Cursor Bugbot FAILURE with no matching comment or wrong Request ID -> refused.
    for label, cmts in (("none", []), ("wrong_id", [wrong_id_comment])):
        ok, _, _ = evaluate_failure_exempt(
            {"statusCheckRollup": [{"name": "Cursor Bugbot", "conclusion": "FAILURE"}]},
            [bugbot_cr],
            cmts,
        )
        assert not ok, f"Bugbot without matching comment ({label}) must fail closed"

    # 12. Spoofed non-cursor app.slug -> refused.
    spoof_cr = {**sec_cr, "app": {"slug": "evil-app"}}
    ok, _, _ = evaluate_failure_exempt(
        {"statusCheckRollup": [{"name": sec_name, "conclusion": "FAILURE"}]},
        [spoof_cr],
    )
    assert not ok, "spoofed app.slug must fail closed"

    # 13. Cursor quota FAILURE alongside build FAILURE -> refused.
    ok, _, _ = evaluate_failure_exempt(
        {
            "statusCheckRollup": [
                {"name": sec_name, "conclusion": "FAILURE"},
                {"name": "build (ubuntu-x64)", "conclusion": "FAILURE"},
            ]
        },
        [sec_cr],
    )
    assert not ok, "non-Cursor FAILURE must fail closed"

    # 14. Cursor quota FAILURE alongside STALE check -> refused.
    ok, _, _ = evaluate_failure_exempt(
        {
            "statusCheckRollup": [
                {"name": sec_name, "conclusion": "FAILURE"},
                {"name": "Other Check", "conclusion": "STALE"},
            ]
        },
        [sec_cr],
    )
    assert not ok, "STALE check alongside Cursor FAILURE must fail closed"

    # 15. claude-review FAILURE -> refused.
    ok, _, _ = evaluate_failure_exempt(
        {"statusCheckRollup": [{"name": "claude-review", "conclusion": "FAILURE"}]},
        [
            {
                "id": 300,
                "name": "claude-review",
                "conclusion": "failure",
                "app": {"slug": "cursor"},
                "output": {"summary": "Weekly usage limit reached."},
            }
        ],
    )
    assert not ok, "claude-review FAILURE must fail closed"

    # 16. Cursor Bugbot TIMED_OUT -> refused.
    ok, _, _ = evaluate_failure_exempt(
        {"statusCheckRollup": [{"name": "Cursor Bugbot", "conclusion": "TIMED_OUT"}]},
        [{**bugbot_cr, "conclusion": "timed_out"}],
        [matching_comment],
    )
    assert not ok, "Cursor Bugbot TIMED_OUT must fail closed"

    print("cursor_quota.py self-test passed")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--self-test", action="store_true", help="Run built-in self-tests")
    mode.add_argument(
        "--check-reviews", action="store_true", help="Filter GraphQL PR feedback JSON from stdin"
    )
    mode.add_argument(
        "--check-failure-exempt",
        action="store_true",
        help="Verify whether failing statusCheckRollup entries are solely Cursor quota failures",
    )
    parser.add_argument("--pr", default="")
    parser.add_argument("--repo", default="")
    parser.add_argument("--sha", default="")
    parser.add_argument("--allow-comments", action="store_true")
    args = parser.parse_args(argv)

    if args.self_test:
        return self_test()

    try:
        payload = json.load(sys.stdin)
    except Exception as exc:
        print(f"Error: invalid JSON input: {exc}", file=sys.stderr)
        return 1

    if args.check_reviews:
        code, blocking, notes = evaluate_reviews(payload, allow_comments=args.allow_comments)
        for note in notes:
            print(note, file=sys.stderr)
        if code != 0:
            pr_label = f" #{args.pr}" if args.pr else ""
            print(
                f"Error: PR{pr_label} has {len(blocking)} unaddressed review/scanner finding(s):",
                file=sys.stderr,
            )
            for line in blocking:
                print(line, file=sys.stderr)
            print(
                "Inspect and address all findings first, or re-run with "
                "MERGE_ALLOW_COMMENTS=1 once verified.",
                file=sys.stderr,
            )
        return code

    if not args.repo or not args.sha or not args.pr:
        print(
            "Error: --check-failure-exempt requires --repo, --sha, and --pr",
            file=sys.stderr,
        )
        return 1

    try:
        check_runs = _fetch_check_runs(args.repo, args.sha)
        exempt, names, reason = evaluate_failure_exempt(
            payload,
            check_runs,
            comments_loader=lambda: _fetch_issue_comments(args.repo, args.pr),
        )
    except Exception as exc:
        print(f"Error: failed to verify Cursor quota status: {exc}", file=sys.stderr)
        return 1

    if not exempt:
        return 1
    for name in names:
        print(f"Note: ignoring Cursor check failure due to usage/quota limit: {name}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
