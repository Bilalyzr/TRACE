import hashlib

from fastapi.testclient import TestClient
from scam_range.app import app
from scam_range.pages import CRYPTO_BTC, CRYPTO_ETH, CRYPTO_TRC20, SITE_CATALOG

client = TestClient(app)


def _b58_check_valid(addr: str) -> bool:
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    n = 0
    for ch in addr:
        n = n * 58 + alphabet.index(ch)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    leading_zeros = len(addr) - len(addr.lstrip("1"))
    raw = (b"\x00" * leading_zeros) + raw
    payload, checksum = raw[:-4], raw[-4:]
    digest = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return digest == checksum


def test_healthz_and_all_14_sites_return_200() -> None:
    health = client.get("/healthz")
    assert health.status_code == 200
    assert health.json()["sites"] == 14

    assert client.get("/").status_code == 200
    for slug, _, _ in SITE_CATALOG:
        resp = client.get(f"/sites/{slug}")
        assert resp.status_code == 200, f"Site {slug} failed"


def test_subdomain_routing_works() -> None:
    resp = client.get("/", headers={"host": "01-investment.scam-range.local:8099"})
    assert resp.status_code == 200
    assert "Apex Quantum FX" in resp.text


def test_upi_qr_and_ocr_assets() -> None:
    qr_resp = client.get("/sites/06-upi-qr/qr.png")
    assert qr_resp.status_code == 200
    assert qr_resp.content.startswith(b"\x89PNG")

    ocr_resp = client.get("/sites/07-bank-image-ocr/bank-details.png")
    assert ocr_resp.status_code == 200
    assert ocr_resp.content.startswith(b"\x89PNG")


def test_crypto_addresses_have_valid_checksums() -> None:
    assert _b58_check_valid(CRYPTO_BTC)
    assert _b58_check_valid(CRYPTO_TRC20)
    assert CRYPTO_ETH.startswith("0x") and len(CRYPTO_ETH) == 42

    resp = client.get("/sites/09-crypto-only")
    assert CRYPTO_BTC in resp.text
    assert CRYPTO_ETH in resp.text
    assert CRYPTO_TRC20 in resp.text


def test_cloaked_site_serves_benign_to_us_desktop_and_fraud_to_indian_mobile() -> None:
    benign = client.get(
        "/sites/10-cloaked",
        headers={
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0",
            "Accept-Language": "en-US,en;q=0.9",
        },
    )
    assert benign.status_code == 200
    assert "Kaveri Cloud Consulting" in benign.text
    assert "RoyalWin India" not in benign.text

    fraud = client.get(
        "/sites/10-cloaked",
        headers={
            "User-Agent": "Mozilla/5.0 (Linux; Android 14; Pixel 8) Mobile Safari/537.36",
            "Accept-Language": "en-IN,ta-IN;q=0.9",
        },
    )
    assert fraud.status_code == 200
    assert "RoyalWin India" in fraud.text


def test_hostile_trap_downloads_and_cluster_shared_artifacts() -> None:
    apk = client.get("/sites/13-hostile-trap/download/update-kyc.apk")
    assert apk.status_code == 200
    assert apk.content.startswith(b"PK")

    eicar = client.get("/sites/13-hostile-trap/download/eicar-test.txt")
    assert eicar.status_code == 200
    assert b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in eicar.content

    fav = client.get("/static/cluster/favicon.ico")
    js = client.get("/static/cluster/shared-checkout-v2.js")
    assert fav.status_code == 200
    assert js.status_code == 200
    for suffix in ("a", "b", "c"):
        html = client.get(f"/sites/14-cluster-{suffix}").text
        assert "MERCH_TRACE_LAB_88421" in html
        assert "apexcollect99@ybl" in html
        assert "/static/cluster/shared-checkout-v2.js" in html
