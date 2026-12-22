import pytest
from pydantic import ValidationError

from trace_domain import CollectRequest, EnrichRequest, FailureCode


def test_collect_request_forbids_extra_fields_like_victim_pii() -> None:
    with pytest.raises(ValidationError):
        CollectRequest.model_validate(
            {
                "url": "https://example.invalid/login",
                "victim_phone": "+919876543210",
            }
        )

    req = CollectRequest.model_validate(
        {
            "url": "https://example.invalid/login",
            "egress_profile": "in-mobile",
            "nav_budget": 8,
        }
    )
    assert req.egress_profile == "in-mobile"
    assert req.nav_budget == 8


def test_enrich_request_and_failure_codes() -> None:
    with pytest.raises(ValidationError):
        EnrichRequest.model_validate({"domain": "example.invalid", "victim_name": "leak"})

    req = EnrichRequest(domain="example.invalid")
    assert req.domain == "example.invalid"
    assert FailureCode.F02_LOGIN_REQUIRED == "F02_LOGIN_REQUIRED"
    assert FailureCode.F06_CAPTCHA_BOT_PROTECTION == "F06_CAPTCHA_BOT_PROTECTION"


@pytest.mark.parametrize("value", ["text here", "a@b.in", "https://x.in", "a.in/a", "a..in"])
def test_reject_non_domain(value: str) -> None:
    with pytest.raises(ValueError):
        EnrichRequest(domain=value)
