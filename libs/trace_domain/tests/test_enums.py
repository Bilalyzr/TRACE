from trace_domain import (
    AdmiraltyGrade,
    BlacklistStatus,
    FailureCode,
    FraudCategory,
    IndicatorType,
    MentionRole,
    RegistryStatus,
    UserRole,
    VerificationStatus,
)


def test_prd_enum_cardinalities() -> None:
    assert len(UserRole) == 6
    assert len(IndicatorType) == 18
    assert len(RegistryStatus) == 6
    assert len(MentionRole) == 5
    assert len(FraudCategory) == 21
    assert len(FailureCode) == 16
    assert len(VerificationStatus) == 5
    assert len(AdmiraltyGrade) == 36
    assert len(BlacklistStatus) == 5


def test_failure_code_boundaries() -> None:
    assert FailureCode.F01_UNAVAILABLE == "F01_UNAVAILABLE"
    assert FailureCode.F02_LOGIN_REQUIRED == "F02_LOGIN_REQUIRED"
    assert FailureCode.F06_CAPTCHA_BOT_PROTECTION == "F06_CAPTCHA_BOT_PROTECTION"
    assert FailureCode.F15_PARKED_DOMAIN == "F15_PARKED_DOMAIN"
    assert FailureCode.F99_OTHER == "F99_OTHER"
