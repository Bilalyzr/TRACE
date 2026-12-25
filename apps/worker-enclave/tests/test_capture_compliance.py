"""Compliance acceptance tests for worker-enclave capture (CA-01, CA-02)."""

from __future__ import annotations

from trace_worker_enclave.collector import classify_failure_detail

from trace_domain import FailureCode


def test_ca01_ca02_failure_detail_classification_subtypes() -> None:
    """CA-02: failure classifier distinguishes login/private/suspended/expired/404."""
    code, detail = classify_failure_detail(
        http_status=404,
        html="<html><body>Page Not Found</body></html>",
        url="https://dead.example.invalid/",
    )
    assert code == FailureCode.F01_UNAVAILABLE
    assert detail == "page_unavailable"

    code, detail = classify_failure_detail(
        http_status=200,
        html="<html><body><p>This Account is Private. Follow to see photos.</p></body></html>",
        url="https://social.example.invalid/privateuser",
    )
    assert code == FailureCode.F02_LOGIN_REQUIRED
    assert detail == "private_profile"

    code, detail = classify_failure_detail(
        http_status=200,
        html="<html><body><h1>Account Suspended for violating policy</h1></body></html>",
        url="https://social.example.invalid/badactor",
    )
    assert code == FailureCode.F08_HTTP_4XX_FORBIDDEN
    assert detail == "account_suspended"

    code, detail = classify_failure_detail(
        http_status=200,
        html="<html><body><p>This domain has expired. Renew your domain.</p></body></html>",
        url="https://expired.example.invalid/",
    )
    assert code == FailureCode.F03_DNS_NXDOMAIN
    assert detail == "domain_expired"

    code, detail = classify_failure_detail(
        http_status=200,
        html="<html><body><div class='cf-turnstile'>Verify you are human</div></body></html>",
        url="https://gated.example.invalid/",
    )
    assert code == FailureCode.F06_CAPTCHA_BOT_PROTECTION
    assert detail == "captcha_bot_protection"
