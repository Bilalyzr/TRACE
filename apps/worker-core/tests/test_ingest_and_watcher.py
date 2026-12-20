"""Unit tests for worker-core mapping profiles, WORM ingestion, and watched folder."""

from __future__ import annotations

import asyncio
import io
from pathlib import Path

import xlsxwriter
from trace_worker_core import (
    format_rejection_report_csv,
    poll_watch_folder_once,
    prepare_ingest_batch,
)
from trace_worker_core.cli import parse_legacy_seed_rows
from trace_worker_core.profiles import decode_csv_bytes

from trace_evidence import WORMStore


def _build_xlsx_bytes(rows: list[list[str]]) -> bytes:
    buf = io.BytesIO()
    wb = xlsxwriter.Workbook(buf, {"in_memory": True})
    ws = wb.add_worksheet("Complaints")
    for r_idx, row in enumerate(rows):
        ws.write_row(r_idx, 0, row)
    wb.close()
    return buf.getvalue()


def test_prepare_ingest_batch_schema_confirmation_and_rejections(tmp_path: Path) -> None:
    xlsx = _build_xlsx_bytes(
        [
            [
                "Complaint ID",
                "Crime Additional Information",
                "Suspect Details",
                "Complainant Mobile",
            ],
            ["NCRP-1", "Lost Rs 5000 on hxxps://evil[.]top", "evil.top", "+919999900001"],
            ["NCRP-2", "", "missing narrative", "+919999900002"],
        ]
    )
    worm = WORMStore(tmp_path / "evidence")

    # First-seen schema requires confirmation
    first = prepare_ingest_batch(
        xlsx, filename="batch.xlsx", worm_store=worm, schema_confirmed=False
    )
    assert first.requires_schema_confirmation is True
    assert first.profile_match.profile.profile_id == "ncrp_standard"

    # Confirmed schema processes valid & rejected rows without dropping silently
    second = prepare_ingest_batch(
        xlsx, filename="batch.xlsx", worm_store=worm, schema_confirmed=True
    )
    assert second.requires_schema_confirmation is False
    assert len(second.valid_rows) == 1
    assert len(second.rejections) == 1
    assert second.valid_rows[0].file_sha256 == second.stored_evidence.sha256
    assert second.valid_rows[0].source_row_number == 2
    assert "evil.top" in [i.canonical_value for i in second.valid_rows[0].extracted_indicators]

    csv_report = format_rejection_report_csv(second.rejections)
    assert "NCRP-2" in csv_report and "Missing required field" in csv_report


def test_csv_encoding_detection_and_watch_folder(tmp_path: Path) -> None:
    utf16_bytes = "Ack_No,Narrative,Suspect_Observable\nCCW-1,Fraud hxxp://x[.]com,x.com\n".encode(
        "utf-16"
    )
    decoded = decode_csv_bytes(utf16_bytes)
    assert "CCW-1" in decoded

    cp1252_bytes = "Ack_No,Narrative,Suspect_Observable\nCCW-2,Amount £500,x.com\n".encode("cp1252")
    assert "£500" in decode_csv_bytes(cp1252_bytes)

    watch_dir = tmp_path / "watch"
    watch_dir.mkdir()
    sample = watch_dir / "legacy.csv"
    sample.write_text("indicator_type,value,registry_status\ndomain,bad-bank.top,blacklisted\n")

    seen: list[str] = []

    async def _handler(path: Path, data: bytes) -> None:
        seen.append(path.name)

    count = asyncio.run(poll_watch_folder_once(watch_dir, _handler))
    assert count == 1
    assert seen == ["legacy.csv"]
    assert (watch_dir / "processed" / "legacy.csv").exists()

    seed_records = parse_legacy_seed_rows(watch_dir / "processed" / "legacy.csv")
    assert seed_records[0]["canonical_value"] == "bad-bank.top"
    assert seed_records[0]["registry_status"] == "blacklisted"
