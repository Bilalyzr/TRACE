"""Deterministic generator for the 10,000-row synthetic NCRP XLSX benchmark dataset."""

from __future__ import annotations

from pathlib import Path

import xlsxwriter

OUTPUT_PATH = Path(__file__).resolve().parent / "datasets" / "synthetic_ncrp_10k.xlsx"


def generate_synthetic_ncrp_10k(output_path: Path = OUTPUT_PATH, rows: int = 10_000) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    wb = xlsxwriter.Workbook(str(output_path), {"constant_memory": True})
    ws = wb.add_worksheet("NCRP_Complaints")

    headers = [
        "Complaint ID",
        "Crime Additional Information",
        "Suspect Details",
        "Incident Date",
        "Category",
        "District",
        "Unit",
        "Loss Amount",
        "Complainant Name",
        "Complainant Mobile",
    ]
    ws.write_row(0, 0, headers)

    narratives = [
        (
            "Victim clicked hxxps://sbi-kyc-update{i}[.]xyz and sent Rs 25000 via UPI "
            "scammer{i}@okicici after talking on +91 9 8 7 6 5 4 3 2 1.",
            "https://t.me/sbikyc{i} sbi-kyc-update{i}.xyz scammer{i}@okicici",
            "kyc_banking_phishing",
        ),
        (
            "இந்த இணையதளம் hxxps://apex-trade{i}(dot)top மூலம் பணம் மோசடி செய்தது "
            "கணக்கு எண் 30981234567890 IFSC SBIN0001234 எண் ௯௮௭௬௫௪௩௨௧௦.",
            "apex-trade{i}.top wa.me/919876543210 SBIN0001234",
            "investment_trading_scam",
        ),
        (
            "kadan kidaikkum endru panam kattanam 1500 ramesh{i}@ybl "
            "hxxp://quick-loan{i} dot in BTC 195rBRDQpKXp4nxRXSbDe1fGTTHRhRqJNo",
            "quick-loan{i}.in ramesh{i}@ybl 195rBRDQpKXp4nxRXSbDe1fGTTHRhRqJNo",
            "instant_loan_app_scam",
        ),
    ]

    districts = ("chennai", "coimbatore", "madurai", "salem", "trichy")
    for idx in range(1, rows + 1):
        # 50 intentional malformed rows (missing required fields)
        if idx % 200 == 0:
            ws.write_row(
                idx,
                0,
                [
                    f"NCRP-2026-{idx:05d}",
                    "",  # missing required narrative
                    "malformed-row",
                    "2026-12-15",
                    "other_cyber_fraud",
                    "chennai",
                    "cyber-chennai",
                    "1000",
                    "Synthetic Citizen",
                    "9876500000",
                ],
            )
            continue

        # 50 intentional duplicate rows repeating row idx - 1
        logical_id = idx - 1 if (idx % 200 == 100 and idx > 1) else idx
        tpl_nar, tpl_sus, cat = narratives[logical_id % len(narratives)]
        dist = districts[logical_id % len(districts)]
        ws.write_row(
            idx,
            0,
            [
                f"NCRP-2026-{logical_id:05d}",
                tpl_nar.format(i=logical_id),
                tpl_sus.format(i=logical_id),
                "2026-12-15",
                cat,
                dist,
                f"cyber-{dist}",
                str(1500 + (logical_id % 50) * 500),
                f"Victim {logical_id}",
                f"+9190000{logical_id % 100000:05d}",
            ],
        )

    wb.close()
    return output_path


if __name__ == "__main__":
    path = generate_synthetic_ncrp_10k()
    print(f"Generated {path} ({path.stat().st_size} bytes)")
