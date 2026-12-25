from pathlib import Path

from app.scanner import scan_directory


def test_scan_reports_patterns_without_source_values(tmp_path: Path) -> None:
    source = tmp_path / "src" / "profile.py"
    source.parent.mkdir()
    source.write_text('email = "person@example.test"\nlogger.info(email)\n', encoding="utf-8")

    findings = scan_directory(tmp_path)

    assert any(item["rule"] == "personal_data_field" and item["line"] == 1 for item in findings)
    assert any(item["rule"] == "personal_data_logging" and item["line"] == 2 for item in findings)
    assert all("person@example.test" not in str(item) for item in findings)
    assert all(item["status"] == "needs_review" for item in findings)


def test_scan_ignores_generated_and_unsupported_files(tmp_path: Path) -> None:
    generated = tmp_path / "node_modules" / "vendor.js"
    generated.parent.mkdir()
    generated.write_text("email = true", encoding="utf-8")
    unsupported = tmp_path / "notes.txt"
    unsupported.write_text("email = true", encoding="utf-8")

    assert scan_directory(tmp_path) == []


def test_scan_finding_limit(tmp_path: Path) -> None:
    source = tmp_path / "many.py"
    source.write_text(("email = value\n" * 2100), encoding="utf-8")

    assert len(scan_directory(tmp_path)) == 2000


def test_scan_flags_camera_and_assessment_data_flows(tmp_path: Path) -> None:
    source = tmp_path / "ExamTaking.tsx"
    source.write_text(
        'navigator.mediaDevices.getUserMedia({video: true})\n'
        'api.post("/monitoring/frames", {image_b64: frame})\n'
        'const candidate_email = user.email\n'
        'answer_text = draft\n', encoding="utf-8")

    findings = scan_directory(tmp_path)
    rules = {item["rule"] for item in findings}

    assert "camera_monitoring" in rules
    assert "assessment_record" in rules


def test_deletion_keyword_does_not_claim_a_deletion_path(tmp_path: Path) -> None:
    source = tmp_path / "api.ts"
    source.write_text('expires_at: string;\napi.del("/questions/1")\n', encoding="utf-8")

    finding = next(item for item in scan_directory(tmp_path) if item["rule"] == "deletion_signal")

    assert "does not prove" in finding["explanation"]


def test_scan_skips_and_reports_findings_over_path_limit(tmp_path: Path) -> None:
    class FakeStat:
        st_size = 20

    class FakeRelative:
        def __init__(self, rel: str) -> None:
            self._rel = rel

        def as_posix(self) -> str:
            return self._rel

    class FakePath:
        def __init__(self, rel: str) -> None:
            self._rel = rel
            self.suffix = ".py"
            self.parts = tuple(rel.split("/"))

        def is_symlink(self) -> bool:
            return False

        def is_file(self) -> bool:
            return True

        def stat(self) -> FakeStat:
            return FakeStat()

        def read_text(self, encoding: str = "utf-8", errors: str = "ignore") -> str:
            return "email = value\n"

        def relative_to(self, _root: Path) -> FakeRelative:
            return FakeRelative(self._rel)

    class FakeRoot:
        def rglob(self, _pattern: str):
            yield FakePath(("d/" * 550) + "deep.py")

    findings = scan_directory(FakeRoot())
    assert len(findings) == 1
    assert findings[0]["rule"] == "scanner_skipped_findings"
    assert "1 finding" in findings[0]["title"]
