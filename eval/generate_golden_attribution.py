"""Generate labelled golden attribution dataset (2,000+ EN/TA/Tanglish/victim-trap samples)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

DEFAULT_OUTPUT = Path(__file__).resolve().parent / "datasets" / "golden_attribution.jsonl"


def generate_golden_dataset(output_path: Path = DEFAULT_OUTPUT, count: int = 2000) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    records: list[dict[str, object]] = []

    for idx in range(1, count + 1):
        mod = idx % 6
        if mod == 0:
            # English victim-trap + obfuscated suspect infrastructure (KYC / Bank impersonation)
            lang = "english"
            gold_category = "kyc_update_phishing"
            suspect_domain = f"sbi-kyc-help{idx}.xyz"
            suspect_vpa = f"kycdesk{idx}@okicici"
            victim_phone = f"+9191{idx % 100000000:08d}"
            victim_vpa = f"citizen{idx}@oksbi"
            obf_dom = suspect_domain.replace(".", "[.]")
            text = (
                f"I received SMS for SBI KYC update via hxxps://{obf_dom}/verify. "
                f"Scammer told me to send Rs 1999 from my UPI {victim_vpa} "
                f"and my phone {victim_phone} to {suspect_vpa}."
            )
            gold = [
                {"value": f"https://{suspect_domain}/verify", "type": "url", "role": "suspect"},
                {"value": suspect_domain, "type": "domain", "role": "suspect"},
                {"value": suspect_vpa, "type": "upi_vpa", "role": "suspect"},
                {"value": victim_vpa, "type": "upi_vpa", "role": "victim"},
                {"value": victim_phone, "type": "phone", "role": "victim"},
                {"value": "SBI", "type": "other", "role": "impersonated_brand"},
            ]
        elif mod == 1:
            # Tamil script + bank/IFSC (Investment trading scam)
            lang = "tamil"
            gold_category = "investment_trading_scam"
            suspect_dom = f"apextrade{idx}.top"
            suspect_tg = f"t.me/apexdesk{idx}"
            victim_phone = f"+9192{idx % 100000000:08d}"
            text = (
                f"எனது தொலைபேசி எண் {victim_phone} மூலம் {suspect_dom} மற்றும் {suspect_tg} "
                f"வழியாக கணக்கு எண் 30981234567890 IFSC SBIN0001234 க்கு பணம் அனுப்பச் சொன்னார்கள்."
            )
            gold = [
                {"value": suspect_dom, "type": "domain", "role": "suspect"},
                {"value": suspect_tg, "type": "telegram", "role": "suspect"},
                {"value": "30981234567890", "type": "bank_account", "role": "suspect"},
                {"value": "SBIN0001234", "type": "ifsc", "role": "suspect"},
                {"value": victim_phone, "type": "phone", "role": "victim"},
            ]
        elif mod == 2:
            # Mixed Tanglish + English + WhatsApp (Instant loan scam)
            lang = "mixed"
            gold_category = "instant_loan_scam"
            suspect_wa = f"wa.me/9198{idx % 100000000:08d}"
            suspect_dom = f"kadan-loan{idx}.in"
            victim_email = f"victim.user{idx}@gmail.com"
            text = (
                f"kadan kidaikkum endru hxxp://{suspect_dom.replace('.', '(dot)')} site la "
                f"en email {victim_email} kuduthen. {suspect_wa} la 1500 panam kettanga."
            )
            gold = [
                {"value": f"http://{suspect_dom}", "type": "url", "role": "suspect"},
                {"value": suspect_dom, "type": "domain", "role": "suspect"},
                {"value": suspect_wa, "type": "whatsapp", "role": "suspect"},
                {"value": victim_email, "type": "email", "role": "victim"},
            ]
        elif mod == 3:
            # Unpatterned app/brand + obfuscated email + victim UPI trap (Fake APK / bank)
            lang = "english"
            gold_category = "fake_apk_distribution"
            app_name = f"RupeeFlash{idx} App"
            suspect_email = f"support{idx}@hdfc-verify.top"
            victim_vpa = f"rajesh{idx}@ybl"
            text = (
                f"Downloaded {app_name} impersonating HDFC Bank. Received demand from "
                f"{suspect_email.replace('@', '[@]')}. Money debited from my UPI {victim_vpa}."
            )
            gold = [
                {"value": app_name, "type": "app_package", "role": "suspect"},
                {"value": suspect_email, "type": "email", "role": "suspect"},
                {"value": "HDFC Bank", "type": "other", "role": "impersonated_brand"},
                {"value": victim_vpa, "type": "upi_vpa", "role": "victim"},
            ]
        elif mod == 4:
            # Mixed Tamil/English crypto + IP + victim trap
            lang = "mixed"
            gold_category = "crypto_investment_fraud"
            btc = "195rBRDQpKXp4nxRXSbDe1fGTTHRhRqJNo"
            suspect_ip = "45.33.32.156"
            victim_phone = f"+9193{idx % 100000000:08d}"
            text = (
                f"பணம் இழந்தேன்: my mobile {victim_phone} got call to deposit BTC {btc} "
                f"via server {suspect_ip}."
            )
            gold = [
                {"value": btc, "type": "crypto_address", "role": "suspect"},
                {"value": suspect_ip, "type": "ip", "role": "suspect"},
                {"value": victim_phone, "type": "phone", "role": "victim"},
            ]
        else:
            # Legitimate brand mention + suspect fake job portal (Job recruitment scam)
            lang = "english"
            gold_category = "job_recruitment_scam"
            suspect_dom = f"quickjobs-offer{idx}.top"
            suspect_phone = f"+9197{idx % 100000000:08d}"
            text = (
                f"Fake job offer claiming partnership with ICICI Bank. Contacted from "
                f"{suspect_phone} and asked to pay registration fee on https://{suspect_dom}/apply."
            )
            gold = [
                {"value": f"https://{suspect_dom}/apply", "type": "url", "role": "suspect"},
                {"value": suspect_dom, "type": "domain", "role": "suspect"},
                {"value": suspect_phone, "type": "phone", "role": "suspect"},
                {"value": "ICICI Bank", "type": "other", "role": "impersonated_brand"},
            ]

        records.append(
            {
                "id": f"GOLD-{idx:04d}",
                "language": lang,
                "gold_category": gold_category,
                "text": text,
                "gold_mentions": gold,
                "hallucination_probes": [
                    f"https://totally-hallucinated-{idx}.invalid/scam",
                    f"ghost{idx}@fakebank.invalid",
                ],
            }
        )

    output_path.write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in records) + "\n",
        encoding="utf-8",
    )
    return output_path


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--count", type=int, default=2000)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    out = generate_golden_dataset(args.output, count=args.count)
    print(f"Generated {args.count} golden samples -> {out}")
