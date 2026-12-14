#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Report Claude Code Review results and fail closed on non-quota errors.

    claude_review_report.py               # reads EXECUTION_FILE / STEP_OUTCOME / GITHUB_STEP_SUMMARY
    claude_review_report.py --self-test

When `Run Claude Code Review` uses `continue-on-error: true`, this script inspects
its `outcome` (never `conclusion`, which GitHub rewrites to `success`) and its
`execution_file`. Quota/rate-limit exhaustion exits 0 with a `::warning`
annotation and step summary notice; every other failure exits 1.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
from pathlib import Path

REDACTION_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"github_pat_[A-Za-z0-9_]{11,255}"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"sk-ant-[A-Za-z0-9_-]{16,}"), "[REDACTED_ANTHROPIC_KEY]"),
    (re.compile(r"(?:AKIA|ASIA)[A-Z0-9]{16}"), "[REDACTED_AWS_KEY_ID]"),
    (re.compile(r"xox[abpsr]-[A-Za-z0-9-]{10,}"), "[REDACTED_SLACK_TOKEN]"),
    (
        re.compile(
            r"eyJ[A-Za-z0-9_-]{10,2000}\.eyJ[A-Za-z0-9_-]{10,4000}\.[A-Za-z0-9_-]{10,2000}"
        ),
        "[REDACTED_JWT]",
    ),
    (re.compile(r"(?i)(authorization\s*:\s*(?:basic|bearer)\s+)\S+"), r"\1[REDACTED]"),
)

QUOTA_TEXT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\byou['\u2019]ve hit your\b.*\blimit\b", re.IGNORECASE),
    re.compile(
        r"\b(?:usage|spend|spending|weekly|5-hour|five-hour|session|quota|billing|rate)"
        r"\s+limit\s+(?:reached|exceeded)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\brate_limit_error\b", re.IGNORECASE),
    re.compile(r"\bcredit balance is too low\b", re.IGNORECASE),
    re.compile(r"\bout of (?:extra )?usage\b", re.IGNORECASE),
    re.compile(r"\binsufficient[ _]quota\b", re.IGNORECASE),
    re.compile(r"\boverage\b.*\blimit\b", re.IGNORECASE),
)

MAX_SUMMARY_MESSAGE_CHARS = 200_000
MAX_ANNOTATION_CHARS = 300

FOOTER_LINES = (
    "A clean review posts nothing to the pull request; findings appear as",
    "inline comments. A dispatched run posts nothing at all: its findings are",
    "the final message above.",
)


def scrub_output(value: str) -> str:
    """Apply redaction rules for known credential formats and Authorization headers."""
    for pattern, repl in REDACTION_RULES:
        value = pattern.sub(repl, value)
    return value


def sanitize_annotation(value: str) -> str:
    """Scrub credentials and strip control/newline characters for workflow commands."""
    cleaned = scrub_output(value).replace("\r", " ").replace("\n", " ")
    cleaned = "".join(ch for ch in cleaned if ord(ch) >= 0x20 and ord(ch) != 0x7F)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    cleaned = cleaned.replace("%", "%25")
    if len(cleaned) > MAX_ANNOTATION_CHARS:
        cleaned = cleaned[: MAX_ANNOTATION_CHARS - 3] + "..."
    return cleaned


def _first_non_empty_line(text: str) -> str:
    for line in text.splitlines():
        stripped = line.strip()
        if stripped:
            return stripped
    return text.strip()


def find_result_record(records: list[dict]) -> dict | None:
    """Return the last dict record carrying a `num_turns` field."""
    for rec in reversed(records):
        if "num_turns" in rec:
            return rec
    return None


def classify_quota_error(records: list[dict], result: dict) -> str | None:
    """Return a concise quota reason when the run failed on usage/billing limits, else None.

    Fail closed: `result["is_error"]` must be strictly `True` (so untrusted PR text
    cannot spoof a quota skip), and `authentication_failed` always returns `None`.
    """
    if result.get("is_error") is not True:
        return None

    for rec in reversed(records):
        if rec.get("type") == "assistant":
            err = rec.get("error")
            if isinstance(err, str) and err.strip():
                err_norm = err.strip().lower()
                if err_norm == "authentication_failed":
                    return None
                if err_norm in ("rate_limit", "billing_error"):
                    return f"Claude SDK reported {err_norm}"
                break

    for rec in reversed(records):
        if rec.get("type") == "rate_limit_event":
            info = rec.get("rate_limit_info")
            if isinstance(info, dict):
                if str(info.get("status") or "").strip().lower() == "rejected":
                    rate_type = info.get("rateLimitType")
                    if isinstance(rate_type, str) and rate_type.strip():
                        return f"Claude rate limit rejected ({rate_type.strip()})"
                    return "Claude rate limit rejected"
                break

    candidates: list[str] = []
    res_text = result.get("result")
    if isinstance(res_text, str) and res_text.strip():
        candidates.append(res_text)
    errors = result.get("errors")
    if isinstance(errors, list):
        for item in errors:
            if isinstance(item, str) and item.strip():
                candidates.append(item)

    for text in candidates:
        for pat in QUOTA_TEXT_PATTERNS:
            if pat.search(text):
                return _first_non_empty_line(text)

    return None


def _append_final_message(lines: list[str], result: dict) -> None:
    text = result.get("result")
    if isinstance(text, str) and text.strip():
        text = scrub_output(text.strip())
        if len(text) > MAX_SUMMARY_MESSAGE_CHARS:
            text = text[-MAX_SUMMARY_MESSAGE_CHARS:]
            note = "... (the earlier part of a very long message is not shown)"
        else:
            note = None
        lines.append("Final message from the review:")
        lines.append("")
        if note:
            lines.append(f"> {note}")
        for line in text.splitlines():
            lines.append(f"> {line}" if line.strip() else ">")
    else:
        lines.append(
            "**No final message was recorded**, so whether a review happened is unknown."
        )


def _failure_summary_line(result: dict) -> str:
    res_text = result.get("result")
    if isinstance(res_text, str) and res_text.strip():
        return _first_non_empty_line(res_text)
    errors = result.get("errors")
    if isinstance(errors, list):
        for item in errors:
            if isinstance(item, str) and item.strip():
                return _first_non_empty_line(item)
    return "Claude Code Review completed with a non-quota error."


def evaluate(step_outcome: str, execution_file: str | None) -> tuple[int, str, list[str]]:
    """Evaluate step outcome + execution log into (exit_code, summary_md, annotations)."""
    outcome = (step_outcome or "").strip().lower()
    lines: list[str] = ["### Claude Code Review", ""]

    if outcome in ("skipped", "cancelled"):
        lines.append(f"**The review was {outcome}.**")
        return 0, "\n".join(lines) + "\n", []

    if not execution_file or not os.path.isfile(execution_file):
        if outcome == "failure":
            lines.append(
                "**The review failed before producing an execution output** "
                "(e.g. missing/invalid CLAUDE_CODE_OAUTH_TOKEN or action setup failure)."
            )
            return (
                1,
                "\n".join(lines) + "\n",
                [
                    "::error title=Claude Code Review failed::"
                    "Run failed without an execution output (non-quota failure)."
                ],
            )
        lines.extend(
            [
                "**The review did NOT run.** No execution output was produced.",
                "",
                "The usual cause is the action's workflow-validation check, which skips",
                "with a `success` conclusion when this workflow file differs from the",
                "copy on the default branch — so any PR editing it gets no review.",
                "Search the job log for `Workflow validation failed` to confirm.",
            ]
        )
        return 0, "\n".join(lines) + "\n", []

    try:
        data = json.loads(Path(execution_file).read_text(encoding="utf-8"))
    except Exception as exc:
        err_msg = sanitize_annotation(str(exc))
        if outcome == "failure":
            lines.append(
                f"**The review failed**, and its output could not be parsed ({scrub_output(str(exc))})."
            )
            return (
                1,
                "\n".join(lines) + "\n",
                [f"::error title=Claude Code Review failed::Execution output could not be parsed ({err_msg})."],
            )
        lines.append(f"**The review ran**, but its output could not be parsed ({scrub_output(str(exc))}).")
        return 0, "\n".join(lines) + "\n", []

    candidates = data if isinstance(data, list) else [data]
    records = [c for c in candidates if isinstance(c, dict)]
    result = find_result_record(records)

    if result is None:
        if outcome == "failure":
            lines.append("**The review failed**, and produced no recognisable result record.")
            return (
                1,
                "\n".join(lines) + "\n",
                ["::error title=Claude Code Review failed::No recognisable result record produced."],
            )
        lines.append("**The review ran**, but produced no recognisable result record.")
        return 0, "\n".join(lines) + "\n", []

    turns = result.get("num_turns", "?")
    cost = result.get("total_cost_usd")
    errored = result.get("is_error", False) is True
    cost_text = (
        f", ${cost:.2f}"
        if isinstance(cost, (int, float)) and not isinstance(cost, bool)
        else ""
    )

    if outcome == "failure" or errored:
        reason = classify_quota_error(records, result)
        if reason is not None:
            lines.append(
                f"**The review was skipped due to a Claude quota/usage limit** — "
                f"{turns} turns{cost_text}."
            )
            lines.append("")
            if isinstance(turns, int) and not isinstance(turns, bool) and turns > 1:
                lines.append(
                    "The limit was hit mid-review, so partial inline comments may already "
                    "have been posted; `just merge-pr` still requires resolving them. "
                    "Re-run once quota resets."
                )
                lines.append("")
            _append_final_message(lines, result)
            lines.append("")
            lines.extend(FOOTER_LINES)
            annotation = (
                "::warning title=Claude Code Review skipped (quota)::"
                f"{sanitize_annotation(reason)}"
            )
            return 0, "\n".join(lines) + "\n", [annotation]

        lines.append(f"**The review ran** and completed with an error — {turns} turns{cost_text}.")
        lines.append("")
        _append_final_message(lines, result)
        lines.append("")
        lines.extend(FOOTER_LINES)
        annotation = (
            "::error title=Claude Code Review failed::"
            f"{sanitize_annotation(_failure_summary_line(result))}"
        )
        return 1, "\n".join(lines) + "\n", [annotation]

    lines.append(f"**The review ran** and completed — {turns} turns{cost_text}.")
    lines.append("")
    _append_final_message(lines, result)
    lines.append("")
    lines.extend(FOOTER_LINES)
    return 0, "\n".join(lines) + "\n", []


def self_test() -> int:
    """Exercise quota skips, fail-closed errors, prompt-injection defense, and redaction."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)

        def write_case(name: str, payload: object) -> str:
            path = tmp_dir / f"{name}.json"
            path.write_text(json.dumps(payload), encoding="utf-8")
            return str(path)

        # 1. Real turn-1 5-hour limit payload -> exit 0 with warning, no mid-review note.
        f1 = write_case(
            "turn1_quota",
            [
                {
                    "type": "result",
                    "subtype": "success",
                    "is_error": True,
                    "num_turns": 1,
                    "total_cost_usd": 0.0,
                    "result": "You've hit your 5-hour limit \u00b7 resets 7:30am (UTC)",
                }
            ],
        )
        code, summary, notes = evaluate("failure", f1)
        assert code == 0, f"turn-1 quota should exit 0, got {code}"
        assert any(n.startswith("::warning ") for n in notes), notes
        assert "mid-review" not in summary, summary

        # 2. Real mid-run 5-hour limit payload -> exit 0 with warning + mid-review note.
        f2 = write_case(
            "midrun_quota",
            [
                {
                    "type": "result",
                    "subtype": "success",
                    "is_error": True,
                    "num_turns": 17,
                    "total_cost_usd": 3.77,
                    "result": "You've hit your 5-hour limit \u00b7 resets 7:30am (UTC)",
                }
            ],
        )
        code, summary, notes = evaluate("failure", f2)
        assert code == 0, f"mid-run quota should exit 0, got {code}"
        assert any(n.startswith("::warning ") for n in notes), notes
        assert "mid-review" in summary, summary
        assert "$3.77" in summary, summary

        # 3. Structured rate_limit_event rejected with generic result -> exit 0 warning.
        f3 = write_case(
            "rate_event_rejected",
            [
                {
                    "type": "rate_limit_event",
                    "rate_limit_info": {"status": "rejected", "rateLimitType": "five_hour"},
                },
                {
                    "type": "result",
                    "is_error": True,
                    "num_turns": 1,
                    "result": "Request failed.",
                },
            ],
        )
        code, _, notes = evaluate("failure", f3)
        assert code == 0 and any("five_hour" in n and n.startswith("::warning ") for n in notes), (
            code,
            notes,
        )

        # 4. Structured assistant billing_error -> exit 0 warning.
        f4 = write_case(
            "billing_error",
            [
                {"type": "assistant", "error": "billing_error"},
                {"type": "result", "is_error": True, "num_turns": 1, "result": "Stopped."},
            ],
        )
        code, _, notes = evaluate("failure", f4)
        assert code == 0 and any("billing_error" in n and n.startswith("::warning ") for n in notes), (
            code,
            notes,
        )

        # 5. rate_limit_event allowed/allowed_warning + auth error -> MUST exit 1.
        for status in ("allowed", "allowed_warning"):
            f5 = write_case(
                f"rate_{status}",
                [
                    {"type": "rate_limit_event", "rate_limit_info": {"status": status}},
                    {
                        "type": "result",
                        "is_error": True,
                        "num_turns": 1,
                        "result": "OAuth token expired",
                    },
                ],
            )
            code, _, notes = evaluate("failure", f5)
            assert code == 1 and any(n.startswith("::error ") for n in notes), (status, code, notes)

        # 6. assistant authentication_failed MUST exit 1 even if text mentions "limit".
        f6 = write_case(
            "auth_fail_spoof",
            [
                {"type": "assistant", "error": "authentication_failed"},
                {
                    "type": "result",
                    "is_error": True,
                    "num_turns": 1,
                    "result": "You've hit your 5-hour limit",
                },
            ],
        )
        code, _, notes = evaluate("failure", f6)
        assert code == 1 and any(n.startswith("::error ") for n in notes), (code, notes)

        # 7. Non-quota errors with is_error: true -> MUST exit 1.
        for label, msg in (
            ("invalid_key", "Invalid API key"),
            ("invalid_req", "invalid_request_error: bad model"),
            ("server_err", "Internal server error"),
            ("max_turns", "Reached max turns"),
        ):
            f7 = write_case(
                label,
                [{"type": "result", "is_error": True, "num_turns": 3, "result": msg}],
            )
            code, _, notes = evaluate("failure", f7)
            assert code == 1 and any(n.startswith("::error ") for n in notes), (label, code, notes)

        # 8. Prompt-injection negative control: is_error: false MUST exit 1 on failure outcome.
        f8 = write_case(
            "prompt_injection",
            [
                {
                    "type": "result",
                    "is_error": False,
                    "num_turns": 5,
                    "result": "You've hit your 5-hour limit · resets 7:30am (UTC)",
                }
            ],
        )
        code, _, notes = evaluate("failure", f8)
        assert code == 1 and any(n.startswith("::error ") for n in notes), (code, notes)

        # 9. Missing execution_file on failure -> MUST exit 1.
        code, summary, notes = evaluate("failure", str(tmp_dir / "missing.json"))
        assert code == 1 and "CLAUDE_CODE_OAUTH_TOKEN" in summary, (code, summary)
        assert any(n.startswith("::error ") for n in notes), notes

        # 10. Corrupt JSON on failure -> MUST exit 1.
        corrupt = tmp_dir / "corrupt.json"
        corrupt.write_text("{not json", encoding="utf-8")
        code, _, notes = evaluate("failure", str(corrupt))
        assert code == 1 and any(n.startswith("::error ") for n in notes), (code, notes)

        # 11. Workflow-validation skip (success + missing execution_file) -> exit 0.
        code, summary, notes = evaluate("success", "")
        assert code == 0 and "Workflow validation failed" in summary and not notes, (
            code,
            summary,
            notes,
        )

        # 12. Clean review success -> exit 0, no warnings/errors.
        f12 = write_case(
            "clean",
            [
                {
                    "type": "result",
                    "is_error": False,
                    "num_turns": 12,
                    "total_cost_usd": 1.25,
                    "result": "No issues found.",
                }
            ],
        )
        code, summary, notes = evaluate("success", f12)
        assert code == 0 and not notes and "completed — 12 turns, $1.25." in summary, (
            code,
            summary,
            notes,
        )

        # 13. Skipped step -> exit 0.
        code, summary, notes = evaluate("skipped", "")
        assert code == 0 and "skipped" in summary and not notes, (code, summary, notes)

        # 14. Credential redaction + annotation newline/percent escaping.
        sample_a = "ghp_" + "a" * 24
        sample_b = "sk-ant-" + "b" * 24
        f14 = write_case(
            "redact",
            [
                {
                    "type": "result",
                    "is_error": True,
                    "num_turns": 1,
                    "result": (
                        f"You've hit your 5-hour limit 100%\n"
                        f"::error::injected {sample_a} {sample_b} Authorization: Bearer sample_cred_a"
                    ),
                }
            ],
        )
        code, summary, notes = evaluate("failure", f14)
        assert code == 0 and len(notes) == 1, (code, notes)
        for haystack in (summary, notes[0]):
            assert sample_a not in haystack, haystack
            assert sample_b not in haystack, haystack
            assert "sample_cred_a" not in haystack, haystack
        assert "\n" not in notes[0] and "\r" not in notes[0], notes[0]

        # Test error-path redaction + newline escaping as well.
        f14_err = write_case(
            "redact_err",
            [
                {
                    "type": "result",
                    "is_error": True,
                    "num_turns": 1,
                    "result": f"Bad auth 50%\n::warning::fake {sample_a} {sample_b} Authorization: Bearer sample_cred_b",
                }
            ],
        )
        code, summary, notes = evaluate("failure", f14_err)
        assert code == 1 and len(notes) == 1, (code, notes)
        for haystack in (summary, notes[0]):
            assert sample_a not in haystack, haystack
            assert sample_b not in haystack, haystack
            assert "sample_cred_b" not in haystack, haystack
        assert "\n" not in notes[0] and "\r" not in notes[0], notes[0]
        assert "50%25" in notes[0], notes[0]

    print("claude_review_report.py self-test passed")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", help="Run built-in self-tests")
    parser.add_argument("--execution-file", default=os.environ.get("EXECUTION_FILE"))
    parser.add_argument("--step-outcome", default=os.environ.get("STEP_OUTCOME", ""))
    parser.add_argument("--summary-file", default=os.environ.get("GITHUB_STEP_SUMMARY"))
    args = parser.parse_args(argv)

    if args.self_test:
        return self_test()

    exit_code, summary, annotations = evaluate(args.step_outcome, args.execution_file)
    sys.stdout.write(summary)
    if args.summary_file:
        with open(args.summary_file, "a", encoding="utf-8") as fh:
            fh.write(summary)
    for note in annotations:
        print(note)
    return exit_code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
