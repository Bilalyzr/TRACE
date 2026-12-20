"""Canonical TRACE StrEnum definitions (PRD Sections 6.2 & 6.3)."""

from __future__ import annotations

from enum import StrEnum


class TrustZone(StrEnum):
    """Logical security zone within TRACE."""

    CORE = "core"
    ENCLAVE = "enclave"


class UserRole(StrEnum):
    """Six RBAC roles enforced by Keycloak + OPA."""

    ANALYST = "analyst"
    SUPERVISOR = "supervisor"
    LEGAL_REVIEWER = "legal_reviewer"
    CONFIG_ADMIN = "config_admin"
    SYSTEM_ADMIN = "system_admin"
    AUDITOR = "auditor"


class IndicatorType(StrEnum):
    """Eighteen observable/indicator types (PRD Section 6.2)."""

    URL = "url"
    DOMAIN = "domain"
    IP = "ip"
    EMAIL = "email"
    PHONE = "phone"
    UPI_VPA = "upi_vpa"
    BANK_ACCOUNT = "bank_account"
    IFSC = "ifsc"
    CRYPTO_ADDRESS = "crypto_address"
    TELEGRAM = "telegram"
    WHATSAPP = "whatsapp"
    INSTAGRAM = "instagram"
    FACEBOOK = "facebook"
    X_HANDLE = "x_handle"
    YOUTUBE = "youtube"
    PAYMENT_LINK = "payment_link"
    APP_PACKAGE = "app_package"
    OTHER = "other"


class RegistryStatus(StrEnum):
    """Six indicator registry lifecycle statuses."""

    NEW = "new"
    PREVIOUSLY_REPORTED = "previously_reported"
    BLACKLISTED = "blacklisted"
    UNDER_MONITORING = "under_monitoring"
    PREVIOUSLY_ACTIONED = "previously_actioned"
    WHITELISTED_BENIGN = "whitelisted_benign"


class MentionRole(StrEnum):
    """Five entity attribution roles within a complaint."""

    SUSPECT = "suspect"
    VICTIM = "victim"
    IMPERSONATED_BRAND = "impersonated_brand"
    PLATFORM_REFERENCE = "platform_reference"
    UNKNOWN = "unknown"


class FraudCategory(StrEnum):
    """Twenty-one FRD cyber-fraud categories (PRD Section 6.3)."""

    INVESTMENT_TRADING_SCAM = "investment_trading_scam"
    JOB_RECRUITMENT_SCAM = "job_recruitment_scam"
    INSTANT_LOAN_APP_SCAM = "instant_loan_app_scam"
    CUSTOMER_CARE_IMPERSONATION = "customer_care_impersonation"
    DIGITAL_ARREST_EXTORTION = "digital_arrest_extortion"
    GOVT_SCHEME_IMPERSONATION = "govt_scheme_impersonation"
    KYC_BANKING_PHISHING = "kyc_banking_phishing"
    UPI_QR_PAYMENT_SCAM = "upi_qr_payment_scam"
    ECOMMERCE_MARKETPLACE_FRAUD = "ecommerce_marketplace_fraud"
    CRYPTO_PONZI_FRAUD = "crypto_ponzi_fraud"
    APK_MALWARE_DROPPER = "apk_malware_dropper"
    PARCEL_CUSTOMS_SCAM = "parcel_customs_scam"
    SEXTION_BLACKMAIL = "sextortion_blackmail"
    ROMANCE_MATRIMONIAL_SCAM = "romance_matrimonial_scam"
    OTP_CARD_VISHING = "otp_card_vishing"
    UTILITY_BILL_SCAM = "utility_bill_scam"
    LOTTERY_PRIZE_SCAM = "lottery_prize_scam"
    REMOTE_ACCESS_TECH_SUPPORT = "remote_access_tech_support"
    ILLEGAL_BETTING_GAMING = "illegal_betting_gaming"
    MULE_PAYMENT_INFRASTRUCTURE = "mule_payment_infrastructure"
    OTHER_CYBER_FRAUD = "other_cyber_fraud"


class FailureCode(StrEnum):
    """Sixteen standardized capture failure codes (F01-F15 + F99)."""

    F01_UNAVAILABLE = "F01_UNAVAILABLE"
    F02_LOGIN_REQUIRED = "F02_LOGIN_REQUIRED"
    F03_DNS_NXDOMAIN = "F03_DNS_NXDOMAIN"
    F04_TIMEOUT = "F04_TIMEOUT"
    F05_TLS_ERROR = "F05_TLS_ERROR"
    F06_CAPTCHA_BOT_PROTECTION = "F06_CAPTCHA_BOT_PROTECTION"
    F07_GEO_BLOCKED = "F07_GEO_BLOCKED"
    F08_HTTP_4XX_FORBIDDEN = "F08_HTTP_4XX_FORBIDDEN"
    F09_HTTP_5XX_SERVER_ERROR = "F09_HTTP_5XX_SERVER_ERROR"
    F10_EMPTY_OR_CORRUPT_RESPONSE = "F10_EMPTY_OR_CORRUPT_RESPONSE"
    F11_REDIRECT_LOOP = "F11_REDIRECT_LOOP"
    F12_UNSUPPORTED_CONTENT_TYPE = "F12_UNSUPPORTED_CONTENT_TYPE"
    F13_EGRESS_GUARD_BLOCKED = "F13_EGRESS_GUARD_BLOCKED"
    F14_QUARANTINE_MALWARE = "F14_QUARANTINE_MALWARE"
    F15_PARKED_DOMAIN = "F15_PARKED_DOMAIN"
    F99_OTHER = "F99_OTHER"


class VerificationStatus(StrEnum):
    """Human verification dispositions for indicators and assessments."""

    PENDING = "pending"
    CONFIRMED = "confirmed"
    REJECTED = "rejected"
    REQUIRES_FURTHER_EXAMINATION = "requires_further_examination"
    BENIGN_FALSE_POSITIVE = "benign_false_positive"


class AdmiraltyGrade(StrEnum):
    """Admiralty / NATO 6x6 reliability and credibility matrix (A1-F6)."""

    A1 = "A1"
    A2 = "A2"
    A3 = "A3"
    A4 = "A4"
    A5 = "A5"
    A6 = "A6"
    B1 = "B1"
    B2 = "B2"
    B3 = "B3"
    B4 = "B4"
    B5 = "B5"
    B6 = "B6"
    C1 = "C1"
    C2 = "C2"
    C3 = "C3"
    C4 = "C4"
    C5 = "C5"
    C6 = "C6"
    D1 = "D1"
    D2 = "D2"
    D3 = "D3"
    D4 = "D4"
    D5 = "D5"
    D6 = "D6"
    E1 = "E1"
    E2 = "E2"
    E3 = "E3"
    E4 = "E4"
    E5 = "E5"
    E6 = "E6"
    F1 = "F1"
    F2 = "F2"
    F3 = "F3"
    F4 = "F4"
    F5 = "F5"
    F6 = "F6"


class BlacklistStatus(StrEnum):
    """External/internal blacklist standing for an indicator."""

    CONFIRMED_BLACKLISTED = "confirmed_blacklisted"
    REPORTED = "reported"
    SUSPECTED = "suspected"
    NOT_FOUND = "not_found"
    UNKNOWN = "unknown"
