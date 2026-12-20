"""TRACE Payment Intelligence package (M10: PAY-1..PAY-10)."""

from trace_worker_core.payment.analyzer import (
    PaymentAnalysisResult,
    RegistryPromotionItem,
    analyze_payment,
)
from trace_worker_core.payment.gateways import GatewayFingerprintResult, fingerprint_gateways
from trace_worker_core.payment.heuristics import (
    entity_mismatch,
    looks_like_personal_name,
    vpa_inconsistent_with_entity,
)
from trace_worker_core.payment.ocr import OCRPaymentExtraction, analyze_payment_images_ocr
from trace_worker_core.payment.qr import (
    UPIPaymentURI,
    decode_qr_codes,
    extract_upi_qrs,
    parse_upi_uri,
)
from trace_worker_core.payment.vpa_ifsc import (
    IFSCDetail,
    VPAMapping,
    map_vpa_to_psp,
    validate_and_enrich_ifsc,
)

__all__ = [
    "GatewayFingerprintResult",
    "IFSCDetail",
    "OCRPaymentExtraction",
    "PaymentAnalysisResult",
    "RegistryPromotionItem",
    "UPIPaymentURI",
    "VPAMapping",
    "analyze_payment",
    "analyze_payment_images_ocr",
    "decode_qr_codes",
    "entity_mismatch",
    "extract_upi_qrs",
    "fingerprint_gateways",
    "looks_like_personal_name",
    "map_vpa_to_psp",
    "parse_upi_uri",
    "validate_and_enrich_ifsc",
    "vpa_inconsistent_with_entity",
]
