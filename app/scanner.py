"""Heuristic source-code checks. Findings are leads for human review, not verdicts."""

from __future__ import annotations

import re
from pathlib import Path

SOURCE_SUFFIXES = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".kt", ".go", ".rb",
    ".php", ".sql", ".html", ".json", ".yaml", ".yml",
}
MAX_FILE_BYTES = 1_000_000
MAX_FILE_PATH_LENGTH = 1024
MAX_FINDING_ID_LENGTH = 1200
MAX_FINDINGS = 2000

RULES = [
    ("personal_data_field", "Potential personal-data field", "medium",
     re.compile(r"\b(email|phone|mobile|address|full_?name|date_?of_?birth|aadhaar|passport)\b", re.I),
     "A field or identifier name may refer to personal data. Confirm what it contains and why it is collected."),
    ("personal_data_logging", "Possible personal-data logging", "high",
     re.compile(r"\b(?:log(?:ger)?\.(?:info|debug|warning|error)|console\.log|print)\s*\([^\n]{0,180}\b(email|phone|mobile|address|name|aadhaar)\b", re.I),
     "A logging call appears to reference a personal-data-like field. Check whether values can enter logs and remove or mask them if appropriate."),
    ("analytics_call", "Analytics or tracking call", "low",
     re.compile(r"\b(?:gtag\s*\(|dataLayer\.push\s*\(|GoogleAnalytics|mixpanel\.track\s*\(|analytics\.track\s*\()", re.I),
     "Review what data is sent, the purpose, notice and consent behavior, and the vendor configuration."),
    ("deletion_signal", "Deletion or retention keyword to investigate", "low",
     re.compile(r"\b(?:delete|erase|purge|retention|expires_at|ttl)\b", re.I),
     "A deletion or retention-related term appears here. This does not prove a user-data deletion path or retention policy; inspect the surrounding behavior."),
    ("camera_monitoring", "Camera or face-monitoring data flow", "high",
     re.compile(r"getUserMedia|image_b64|toDataURL\s*\(|/monitoring/frames|face_detected|face_count", re.I),
     "Camera/frame or face-monitoring code appears here. Trace whether images or derived signals leave the device, who can access them, and how long they are retained."),
    ("assessment_record", "Candidate answer or assessment record", "medium",
     re.compile(r"\b(?:answer_text|candidate_email|candidate_name|marks_obtained|total_score|suspicious_event_count)\b", re.I),
     "This field may identify a candidate or describe an assessment. Confirm access controls, purpose, notice, and retention in the backend."),
    ("browser_token_storage", "Authentication token in browser storage", "high",
     re.compile(r"\b(?:localStorage|sessionStorage)\.(?:getItem|setItem)\s*\([^\n]{0,100}access_token", re.I),
     "A bearer token appears to be read from or written to browser storage. Review XSS protections, token lifetime, revocation, and whether HttpOnly cookies fit the deployment."),
]


def _skipped_summary(skipped_count: int) -> dict[str, object]:
    return {
        "id": "scanner_skipped_findings:summary:1",
        "rule": "scanner_skipped_findings",
        "title": f"{skipped_count} finding(s) skipped due to path length limit",
        "severity": "low",
        "file": "(scan-summary)",
        "line": 1,
        "explanation": (
            f"Skipped {skipped_count} finding(s) whose relative path exceeded "
            f"{MAX_FILE_PATH_LENGTH} characters or finding ID exceeded {MAX_FINDING_ID_LENGTH} characters."
        ),
        "status": "needs_review",
    }


def scan_directory(root: Path) -> list[dict[str, object]]:
    """Scan eligible text files, reporting line and rule without copying source text."""
    findings: list[dict[str, object]] = []
    skipped = 0
    limit_reached = False
    for path in root.rglob("*"):
        if limit_reached:
            break
        if path.is_symlink() or not path.is_file() or path.suffix.lower() not in SOURCE_SUFFIXES:
            continue
        if any(part in {".git", "node_modules", ".venv", "venv", "dist", "build"} for part in path.parts):
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        rel_path = path.relative_to(root).as_posix()
        for line_number, line in enumerate(lines, 1):
            if limit_reached:
                break
            for rule_id, title, severity, pattern, explanation in RULES:
                if pattern.search(line):
                    finding_id = f"{rule_id}:{rel_path}:{line_number}"
                    if len(rel_path) > MAX_FILE_PATH_LENGTH or len(finding_id) > MAX_FINDING_ID_LENGTH:
                        skipped += 1
                        continue
                    findings.append({
                        "id": finding_id,
                        "rule": rule_id,
                        "title": title,
                        "severity": severity,
                        "file": rel_path,
                        "line": line_number,
                        "explanation": explanation,
                        "status": "needs_review",
                    })
                    if len(findings) >= MAX_FINDINGS:
                        limit_reached = True
                        break
    if skipped > 0:
        if len(findings) >= MAX_FINDINGS:
            findings[-1] = _skipped_summary(skipped)
        else:
            findings.append(_skipped_summary(skipped))
    return findings
