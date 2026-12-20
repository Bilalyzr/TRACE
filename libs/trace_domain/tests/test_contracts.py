import pytest
from pydantic import ValidationError

from trace_domain import CollectRequest, EnrichRequest, FailureCode


def test_collect_request_forbids_extra_fields_like_victim_pii() -> None:
    with pytest.raises(ValidationError):
        CollectRequest.model_validate(
            {
                "target_url": "https://example.invalid/login",
                "victim_phone": "+919876543210",
            }
        )


def test_enrich_request_and_failure_codes() -> None:
    req = EnrichRequest(domain="example.invalid")
    assert req.domain == "example.invalid"
    assert FailureCode.F02_LOGIN_REQUIRED == "F02_LOGIN_REQUIRED"
    assert FailureCode.F06_CAPTCHA_BOT_PROTECTION == "F06_CAPTCHA_BOT_PROTECTION"
