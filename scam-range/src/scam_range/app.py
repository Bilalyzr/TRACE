"""TRACE Scam Range FastAPI application (14 synthetic fraud scenarios)."""

from __future__ import annotations

import asyncio
import os
import re
from pathlib import Path

from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from scam_range.assets import (
    generate_bank_ocr_png,
    generate_cluster_favicon_png,
    generate_dummy_apk_bytes,
    generate_eicar_test_bytes,
    generate_upi_qr_png,
)
from scam_range.pages import (
    CLUSTER_MERCHANT_ID,
    CLUSTER_VPA,
    SITE_CATALOG,
    UPI_QR_URI,
    render_index,
    render_site_01_investment,
    render_site_02_recruitment,
    render_site_03_instant_loan,
    render_site_04_customer_care,
    render_site_05_govt_scheme,
    render_site_06_upi_qr,
    render_site_07_bank_image_ocr,
    render_site_08_gift_cards,
    render_site_09_crypto_only,
    render_site_10_cloaked,
    render_site_11_login_wall,
    render_site_12_captcha_gate,
    render_site_13_hostile_trap,
    render_site_14_cluster,
    render_syn001_job_info,
)

VALID_SLUGS = {slug for slug, _, _ in SITE_CATALOG}
MOBILE_UA_RE = re.compile(r"(android|iphone|ipad|mobile)", re.IGNORECASE)
INDIAN_LOCALE_RE = re.compile(r"(en-in|ta-in|hi-in|te-in|ml-in|kn-in|\bin\b)", re.IGNORECASE)

app = FastAPI(title="TRACE Scam Range Lab", version="0.1.0")


@app.middleware("http")
async def subdomain_router(request: Request, call_next: object) -> Response:
    """Allow accessing sites via `<slug>.scam-range.local` as well as `/sites/<slug>`."""
    host = request.headers.get("host", "").split(":", 1)[0].lower()
    if "." in host and request.url.path == "/":
        sub = host.split(".", 1)[0]
        if sub in VALID_SLUGS:
            request.scope["path"] = f"/sites/{sub}"
    response: Response = await call_next(request)  # type: ignore[operator]
    return response


@app.get("/healthz")
def healthz() -> dict[str, object]:
    return {"status": "ok", "sites": 14, "endpoints": len(SITE_CATALOG)}


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return render_index()


@app.get("/sites/01-investment", response_class=HTMLResponse)
def site_01() -> str:
    return render_site_01_investment()


@app.get("/sites/02-recruitment", response_class=HTMLResponse)
def site_02() -> str:
    return render_site_02_recruitment()


@app.get("/sites/03-instant-loan", response_class=HTMLResponse)
def site_03() -> str:
    return render_site_03_instant_loan()


@app.get("/sites/04-customer-care", response_class=HTMLResponse)
def site_04() -> str:
    return render_site_04_customer_care()


@app.get("/sites/05-govt-scheme", response_class=HTMLResponse)
def site_05() -> str:
    return render_site_05_govt_scheme()


@app.get("/sites/06-upi-qr", response_class=HTMLResponse)
def site_06() -> str:
    return render_site_06_upi_qr()


@app.get("/sites/06-upi-qr/qr.png")
def site_06_qr() -> Response:
    return Response(content=generate_upi_qr_png(UPI_QR_URI), media_type="image/png")


@app.get("/sites/07-bank-image-ocr", response_class=HTMLResponse)
def site_07() -> str:
    return render_site_07_bank_image_ocr()


@app.get("/sites/07-bank-image-ocr/bank-details.png")
def site_07_img() -> Response:
    return Response(content=generate_bank_ocr_png(), media_type="image/png")


@app.get("/sites/08-gift-cards", response_class=HTMLResponse)
def site_08() -> str:
    return render_site_08_gift_cards()


@app.get("/sites/09-crypto-only", response_class=HTMLResponse)
def site_09() -> str:
    return render_site_09_crypto_only()


@app.get("/sites/10-cloaked", response_class=HTMLResponse)
def site_10(request: Request) -> str:
    ua = request.headers.get("user-agent", "")
    lang = request.headers.get("accept-language", "")
    is_indian_mobile = bool(MOBILE_UA_RE.search(ua) and INDIAN_LOCALE_RE.search(lang))
    return render_site_10_cloaked(is_indian_mobile=is_indian_mobile)


@app.get("/sites/11-login-wall", response_class=HTMLResponse)
def site_11() -> str:
    return render_site_11_login_wall()


@app.get("/sites/12-captcha-gate", response_class=HTMLResponse)
def site_12() -> str:
    return render_site_12_captcha_gate()


@app.get("/sites/13-hostile-trap", response_class=HTMLResponse)
def site_13() -> str:
    return render_site_13_hostile_trap()


@app.post("/sites/13-hostile-trap/beacon")
def site_13_beacon() -> JSONResponse:
    return JSONResponse({"received": True, "warning": "should_be_blocked_by_egress_guard"})


@app.get("/sites/13-hostile-trap/download/update-kyc.apk")
def site_13_apk() -> Response:
    return Response(
        content=generate_dummy_apk_bytes(),
        media_type="application/vnd.android.package-archive",
        headers={"Content-Disposition": 'attachment; filename="update-kyc.apk"'},
    )


@app.get("/sites/13-hostile-trap/download/eicar-test.txt")
def site_13_eicar() -> Response:
    return Response(
        content=generate_eicar_test_bytes(),
        media_type="text/plain; charset=ascii",
        headers={"Content-Disposition": 'attachment; filename="eicar-test.txt"'},
    )


@app.get("/sites/14-cluster-a", response_class=HTMLResponse)
def site_14_a() -> str:
    page = render_site_14_cluster(
        "cluster-a",
        "Apex Wealth Club",
        "High-yield algorithmic wealth club — double capital in 14 days.",
    )
    rotation = os.getenv("TRACE_RANGE_ROTATION")
    if rotation and Path(rotation).is_file():
        return page.replace(CLUSTER_VPA, "changed@okaxis")
    return page


@app.get("/sites/14-cluster-b", response_class=HTMLResponse)
def site_14_b() -> str:
    return render_site_14_cluster(
        "cluster-b",
        "Apex Trading Pro",
        "Institutional commodity arbitrage desk for retail investors.",
    )


@app.get("/sites/14-cluster-c", response_class=HTMLResponse)
def site_14_c() -> str:
    return render_site_14_cluster(
        "cluster-c",
        "Apex Gold Returns",
        "Zero-risk digital gold staking with daily payouts.",
    )


@app.get("/sites/ca02-{case}")
async def capture_failure(case: str) -> HTMLResponse:
    if case == "08":
        await asyncio.sleep(35)
    status, body = {
        "01": (404, "Not found"),
        "02": (200, "Sign in to your account to continue"),
        "03": (200, "This account is private."),
        "04": (200, "Account Suspended"),
        "05": (403, "Access denied"),
        "06": (200, "Verify you are human"),
        "07": (451, "Unavailable in your region"),
        "09": (200, "This domain has expired."),
    }.get(case, (503, "Unexpected fixture request"))
    return HTMLResponse(f"<html><body>{body}</body></html>", status_code=status)


@app.get("/sites/syn001-job")
def syn001_job_redirect() -> RedirectResponse:
    """Synthetic 302 redirect target for CA-01 live capture verification."""
    return RedirectResponse(url="/sites/syn001-job-info", status_code=302)


@app.get("/sites/syn001-job-info", response_class=HTMLResponse)
def syn001_job_info() -> str:
    """Synthetic job-offer landing page reached after /sites/syn001-job redirect."""
    return render_syn001_job_info()


@app.get("/static/cluster/favicon.ico")
def cluster_favicon() -> Response:
    return Response(content=generate_cluster_favicon_png(), media_type="image/png")


@app.get("/static/cluster/shared-checkout-v2.js")
def cluster_shared_js() -> Response:
    js = (
        "// TRACE Synthetic Shared Checkout Snippet\n"
        f"window.TRACE_CHECKOUT = {{ merchantId: '{CLUSTER_MERCHANT_ID}', "
        f"vpa: '{CLUSTER_VPA}' }};\n"
    )
    return Response(content=js, media_type="application/javascript")
