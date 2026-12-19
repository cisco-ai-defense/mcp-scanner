# Copyright 2025 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0

"""Regression tests for VirusTotalAnalyzer upload-mode cache invalidation and file discovery."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, List

import pytest

from mcpscanner.core.analyzers import virustotal_analyzer as vt_mod
from mcpscanner.core.analyzers.virustotal_analyzer import VirusTotalAnalyzer


class _FakeResponse:
    def __init__(self, status_code: int, payload: Dict[str, Any] | None = None):
        self.status_code = status_code
        self._payload = payload or {}

    def json(self) -> Dict[str, Any]:
        return self._payload


class _FakeSession:
    """Minimal scripted httpx.Client stand-in for deterministic VT tests."""

    def __init__(
        self,
        *,
        file_responses: Dict[str, List[_FakeResponse]],
        analysis_responses: List[_FakeResponse] | None = None,
        upload_response: _FakeResponse | None = None,
    ):
        self.file_responses = {k: list(v) for k, v in file_responses.items()}
        self.analysis_responses = list(analysis_responses or [])
        self.upload_response = upload_response or _FakeResponse(
            200, {"data": {"id": "analysis-123"}}
        )
        self.get_file_calls: List[str] = []
        self.get_analysis_calls: List[str] = []
        self.post_file_calls: int = 0

    def get(self, url: str, timeout: int = 10) -> _FakeResponse:
        if "/files/" in url:
            file_hash = url.rsplit("/files/", 1)[1]
            self.get_file_calls.append(file_hash)
            queue = self.file_responses[file_hash]
            return queue.pop(0) if len(queue) > 1 else queue[0]
        if "/analyses/" in url:
            analysis_id = url.rsplit("/analyses/", 1)[1]
            self.get_analysis_calls.append(analysis_id)
            return (
                self.analysis_responses.pop(0)
                if len(self.analysis_responses) > 1
                else self.analysis_responses[0]
            )
        raise AssertionError(f"Unexpected GET URL: {url}")

    def post(self, url: str, files: Any = None, timeout: int = 60) -> _FakeResponse:
        self.post_file_calls += 1
        return self.upload_response


def _stats_response(stats: Dict[str, int]) -> _FakeResponse:
    return _FakeResponse(200, {"data": {"attributes": {"last_analysis_stats": stats}}})


def _vt_report_response(
    malicious: int, undetected: int = 30, suspicious: int = 0
) -> _FakeResponse:
    return _FakeResponse(
        200,
        {
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": malicious,
                        "suspicious": suspicious,
                        "undetected": undetected,
                        "harmless": 0,
                    },
                    "last_analysis_date": 1700000000,
                }
            }
        },
    )


def _analysis_response(status: str) -> _FakeResponse:
    return _FakeResponse(
        200,
        {
            "data": {
                "attributes": {
                    "status": status,
                    "stats": {"malicious": 40, "undetected": 30}
                    if status == "completed"
                    else {},
                }
            }
        },
    )


def _make_analyzer(
    monkeypatch: pytest.MonkeyPatch,
    session: _FakeSession,
    *,
    upload_files: bool = True,
) -> VirusTotalAnalyzer:
    monkeypatch.setattr(vt_mod.time, "sleep", lambda _secs: None)
    analyzer = VirusTotalAnalyzer(
        api_key="test-key", enabled=True, upload_files=upload_files
    )
    analyzer.session.close()
    monkeypatch.setattr(analyzer, "session", session)
    return analyzer


def test_analyze_file_upload_mode_invalidates_404_cache_and_reports_malware(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = tmp_path / "novel_malware.exe"
    payload.write_bytes(b"MZ" + b"\x90" * 64)

    analyzer = VirusTotalAnalyzer(api_key="test-key", enabled=True, upload_files=True)
    file_hash = analyzer._calculate_sha256(payload)
    session = _FakeSession(
        file_responses={
            file_hash: [
                _FakeResponse(404),
                _vt_report_response(malicious=40, undetected=30),
            ]
        },
        analysis_responses=[_analysis_response("completed")],
    )
    analyzer = _make_analyzer(monkeypatch, session)

    finding = analyzer.analyze_file(str(payload))

    assert finding is not None
    assert finding.severity == "HIGH"
    assert finding.details["malicious_count"] == 40
    assert finding.details["total_engines"] == 70
    assert session.post_file_calls == 1
    assert len(session.get_analysis_calls) == 1
    assert session.get_file_calls == [file_hash, file_hash]

    # Subsequent lookup of the same file reuses the refreshed positive cache
    cached_finding = analyzer.analyze_file(str(payload))
    assert cached_finding is not None
    assert cached_finding.details["malicious_count"] == 40
    assert session.post_file_calls == 1
    assert session.get_file_calls == [file_hash, file_hash]


@pytest.mark.parametrize(
    "pending_report",
    [
        pytest.param(_FakeResponse(404), id="not-indexed"),
        pytest.param(_stats_response({"failure": 70}), id="failed-engines"),
    ],
)
def test_upload_and_scan_waits_for_usable_file_report_after_completion(
    pending_report: _FakeResponse, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = tmp_path / "delayed_index.exe"
    payload.write_bytes(b"MZ" + b"\xcc" * 48)

    helper = VirusTotalAnalyzer(api_key="test-key", enabled=True, upload_files=True)
    file_hash = helper._calculate_sha256(payload)
    session = _FakeSession(
        file_responses={
            file_hash: [
                _FakeResponse(404),  # pre-upload lookup
                pending_report,
                _vt_report_response(malicious=12, undetected=58),
            ]
        },
        analysis_responses=[
            _analysis_response("completed"),
            _analysis_response("completed"),
        ],
    )
    analyzer = _make_analyzer(monkeypatch, session)

    finding = analyzer.analyze_file(str(payload))

    assert finding is not None
    assert finding.details["malicious_count"] == 12
    assert len(session.get_analysis_calls) == 2
    assert session.get_file_calls == [file_hash, file_hash, file_hash]


def test_upload_and_scan_post_retry_fallback_bypasses_stale_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = tmp_path / "slow_analysis.exe"
    payload.write_bytes(b"MZ" + b"\xaa" * 48)

    helper = VirusTotalAnalyzer(api_key="test-key", enabled=True, upload_files=True)
    file_hash = helper._calculate_sha256(payload)
    session = _FakeSession(
        file_responses={
            file_hash: [
                _FakeResponse(404),
                _vt_report_response(malicious=15, undetected=55),
            ]
        },
        analysis_responses=[_analysis_response("queued")],
    )
    analyzer = _make_analyzer(monkeypatch, session)

    finding = analyzer.analyze_file(str(payload))

    assert finding is not None
    assert finding.details["malicious_count"] == 15
    assert len(session.get_analysis_calls) == 6
    assert session.get_file_calls == [file_hash, file_hash]


@pytest.mark.parametrize("stats", [{}, {"type-unsupported": 65}])
def test_upload_and_scan_fallback_without_verdict_returns_none_and_skips_cache(
    stats: Dict[str, int], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = tmp_path / "queued_empty_stats.exe"
    payload.write_bytes(b"MZ" + b"\xbb" * 48)

    helper = VirusTotalAnalyzer(api_key="test-key", enabled=True, upload_files=True)
    file_hash = helper._calculate_sha256(payload)
    session = _FakeSession(
        file_responses={file_hash: [_stats_response(stats)]},
        analysis_responses=[_analysis_response("queued")],
    )
    analyzer = _make_analyzer(monkeypatch, session)
    # Seed pre-upload 404 negative cache entry as analyze_file/analyze_directory do
    analyzer._hash_cache[file_hash] = (None, False)

    result = analyzer._upload_and_scan(payload, file_hash)

    assert result is None
    assert file_hash not in analyzer._hash_cache
    assert len(session.get_analysis_calls) == 6
    assert session.get_file_calls == [file_hash]


def test_zero_engine_report_not_counted_clean_and_not_cached_for_duplicates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scan_dir = tmp_path / "pkg"
    scan_dir.mkdir()
    malware_bytes = b"MZ" + b"\x55" * 64
    copy_a = scan_dir / "a.exe"
    copy_b = scan_dir / "b.exe"
    copy_a.write_bytes(malware_bytes)
    copy_b.write_bytes(malware_bytes)

    helper = VirusTotalAnalyzer(api_key="test-key", enabled=True, upload_files=True)
    mal_hash = helper._calculate_sha256(copy_a)
    empty_stats_response = _FakeResponse(
        200, {"data": {"attributes": {"last_analysis_stats": {}}}}
    )
    session = _FakeSession(
        file_responses={
            mal_hash: [
                _FakeResponse(404),  # a.exe pre-upload lookup
                empty_stats_response,  # a.exe completed-poll lookup (0 engines)
                empty_stats_response,  # a.exe fallback lookup (still 0 engines)
                _vt_report_response(malicious=25, undetected=45),  # b.exe gets real report
            ]
        },
        analysis_responses=[
            _analysis_response("completed"),
            _analysis_response("queued"),
        ],
    )
    analyzer = _make_analyzer(monkeypatch, session)

    findings = analyzer.analyze_directory(str(scan_dir))

    assert len(findings) == 1
    assert findings[0].details["file_path"] == "b.exe"
    assert findings[0].details["malicious_count"] == 25
    assert analyzer.validated_files == []
    assert analyzer.last_scan_summary["clean"] == 0
    assert analyzer.last_scan_summary["malicious"] == 1
    assert analyzer.last_scan_summary["failed"] == 1
    assert session.post_file_calls == 1
    assert session.get_file_calls == [mal_hash, mal_hash, mal_hash, mal_hash]


@pytest.mark.parametrize(
    "stats",
    [
        {},
        {"failure": 70},
        {"type-unsupported": 65},
        {"timeout": 50, "confirmed-timeout": 20},
        {"failure": 30, "timeout": 15, "type-unsupported": 25},
    ],
)
def test_non_upload_report_without_verdict_treated_as_incomplete_not_clean(
    stats: Dict[str, int], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scan_dir = tmp_path / "readonly_pkg"
    scan_dir.mkdir()
    sample = scan_dir / "pending.exe"
    sample.write_bytes(b"MZ" + b"\x77" * 32)

    helper = VirusTotalAnalyzer(api_key="test-key", enabled=True, upload_files=False)
    sample_hash = helper._calculate_sha256(sample)
    session = _FakeSession(
        file_responses={
            sample_hash: [
                _stats_response(stats),
                _vt_report_response(malicious=10, undetected=60),
            ]
        },
    )
    analyzer = _make_analyzer(monkeypatch, session, upload_files=False)

    first_findings = analyzer.analyze_directory(str(scan_dir))
    assert first_findings == []
    assert analyzer.validated_files == []
    assert analyzer.last_scan_summary["clean"] == 0
    assert analyzer.last_scan_summary["failed"] == 1
    assert sample_hash not in analyzer._hash_cache

    # The next scan must fetch the updated report.
    second_findings = analyzer.analyze_directory(str(scan_dir))
    assert len(second_findings) == 1
    assert second_findings[0].details["malicious_count"] == 10


@pytest.mark.parametrize(
    ("verdict", "expected_status"),
    [
        ("malicious", "malicious"),
        ("suspicious", "suspicious"),
        ("undetected", "clean"),
        ("harmless", "clean"),
    ],
)
def test_one_verdict_among_failed_engines_is_usable(
    verdict: str, expected_status: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    stats = {verdict: 1, "failure": 69}
    report = _stats_response(stats)
    session = _FakeSession(file_responses={"hash": [report]})
    analyzer = _make_analyzer(monkeypatch, session, upload_files=False)

    result, found, error = analyzer._query_virustotal_cached("hash")
    assert found and error is None and result is not None
    assert result["total_engines"] == 70
    assert "hash" in analyzer._hash_cache
    finding, status = analyzer._evaluate_vt_report("sample.exe", "hash", result)
    assert status == expected_status
    assert (finding is not None) == (verdict == "malicious")
    if finding is not None:
        assert finding.details["total_engines"] == 70
        assert finding.severity == "MEDIUM"


@pytest.mark.parametrize("completion_mode", ["completed", "queued"])
def test_uploaded_suspicious_report_not_classified_as_clean(
    completion_mode: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scan_dir = tmp_path / f"suspicious_{completion_mode}"
    scan_dir.mkdir()
    sample_bytes = b"MZ" + b"\x88" * 64
    first = scan_dir / "a.exe"
    duplicate = scan_dir / "b.exe"
    first.write_bytes(sample_bytes)
    duplicate.write_bytes(sample_bytes)

    helper = VirusTotalAnalyzer(api_key="test-key", enabled=True, upload_files=True)
    sample_hash = helper._calculate_sha256(first)
    session = _FakeSession(
        file_responses={
            sample_hash: [
                _FakeResponse(404),
                _vt_report_response(malicious=0, suspicious=2, undetected=68),
            ]
        },
        analysis_responses=[_analysis_response(completion_mode)],
    )
    analyzer = _make_analyzer(monkeypatch, session)

    findings = analyzer.analyze_directory(str(scan_dir))

    assert findings == []
    assert analyzer.validated_files == []
    assert analyzer.last_scan_summary["clean"] == 0
    assert analyzer.last_scan_summary["malicious"] == 0
    assert analyzer.last_scan_summary["failed"] == 0
    assert session.post_file_calls == 1


def test_post_upload_transient_404_does_not_repoison_cache_or_reupload_duplicate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scan_dir = tmp_path / "transient_404_pkg"
    scan_dir.mkdir()
    sample_bytes = b"MZ" + b"\x99" * 64
    first = scan_dir / "a.exe"
    duplicate = scan_dir / "b.exe"
    first.write_bytes(sample_bytes)
    duplicate.write_bytes(sample_bytes)

    helper = VirusTotalAnalyzer(api_key="test-key", enabled=True, upload_files=True)
    sample_hash = helper._calculate_sha256(first)
    session = _FakeSession(
        file_responses={
            sample_hash: [
                _FakeResponse(404),  # a.exe pre-upload lookup
                _FakeResponse(404),  # a.exe fallback lookup still 404 (index lag)
                _vt_report_response(malicious=18, undetected=52),  # b.exe sees indexed report
            ]
        },
        analysis_responses=[_analysis_response("queued")],
    )
    analyzer = _make_analyzer(monkeypatch, session)

    findings = analyzer.analyze_directory(str(scan_dir))

    assert len(findings) == 1
    assert findings[0].details["file_path"] == "b.exe"
    assert findings[0].details["malicious_count"] == 18
    assert sample_hash in analyzer._hash_cache
    assert analyzer._hash_cache[sample_hash][1] is True
    # Uploaded only once; b.exe queried GET /files/{hash} instead of hitting a re-poisoned 404 cache
    assert session.post_file_calls == 1
    assert session.get_file_calls == [sample_hash, sample_hash, sample_hash]


def test_discover_files_keeps_files_under_dotted_and_parent_relative_ancestors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Dotted ancestor directory (e.g. ~/.cache/mcp-server or ~/.mcp/server)
    dotted_root = tmp_path / ".cache" / "mcp-server"
    dotted_root.mkdir(parents=True)
    bin_file = dotted_root / "payload.exe"
    bin_file.write_bytes(b"MZ" + b"\x00" * 32)
    nested_dir = dotted_root / "sub"
    nested_dir.mkdir()
    nested_file = nested_dir / "helper.dll"
    nested_file.write_bytes(b"MZ" + b"\x01" * 32)

    # Hidden files/dirs and __pycache__ *inside* the scanned directory must still be skipped
    (dotted_root / ".hidden.exe").write_bytes(b"MZ" + b"\x02" * 16)
    hidden_dir = dotted_root / ".git"
    hidden_dir.mkdir()
    (hidden_dir / "obj.bin").write_bytes(b"\x00" * 16)
    pycache = dotted_root / "__pycache__"
    pycache.mkdir()
    (pycache / "mod.pyc").write_bytes(b"\x00" * 16)

    # Escaping symlink must still be rejected by filter_safe_paths
    outside = tmp_path / "outside.exe"
    outside.write_bytes(b"MZ" + b"\xff" * 16)
    try:
        os.symlink(str(outside), str(dotted_root / "escape.exe"))
    except OSError:
        pass

    analyzer = VirusTotalAnalyzer(api_key="test-key", enabled=True, upload_files=False)

    discovered = [Path(p) for p in analyzer._discover_files(str(dotted_root))]
    assert discovered == sorted([bin_file, nested_file])

    # Relative path containing '..' should also discover files inside target root
    sibling = tmp_path / ".cache" / "workdir"
    sibling.mkdir()
    monkeypatch.chdir(sibling)
    rel_discovered = [Path(p).resolve() for p in analyzer._discover_files("../mcp-server")]
    assert rel_discovered == sorted([bin_file.resolve(), nested_file.resolve()])


def test_analyze_directory_under_dotted_ancestor_detects_uploaded_and_duplicate_malware(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dotted_root = tmp_path / ".mcp" / "server"
    dotted_root.mkdir(parents=True)
    malware_bytes = b"MZ" + b"\x41" * 64
    copy_a = dotted_root / "a.exe"
    copy_b = dotted_root / "b.exe"
    copy_a.write_bytes(malware_bytes)
    copy_b.write_bytes(malware_bytes)

    helper = VirusTotalAnalyzer(api_key="test-key", enabled=True, upload_files=True)
    mal_hash = helper._calculate_sha256(copy_a)
    session = _FakeSession(
        file_responses={
            mal_hash: [
                _FakeResponse(404),
                _vt_report_response(malicious=35, undetected=35),
            ]
        },
        analysis_responses=[_analysis_response("completed")],
    )
    analyzer = _make_analyzer(monkeypatch, session)

    findings = analyzer.analyze_directory(str(dotted_root))

    assert len(findings) == 2
    assert sorted(f.details["file_path"] for f in findings) == ["a.exe", "b.exe"]
    assert all(f.severity == "HIGH" for f in findings)
    # Uploaded only once; duplicate b.exe reuses refreshed cache
    assert session.post_file_calls == 1
    assert len(session.get_analysis_calls) == 1
