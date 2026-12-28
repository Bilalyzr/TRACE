"""HTML page renderers for the 14 synthetic Scam Range lab sites."""

from __future__ import annotations

from html import escape

SITE_CATALOG: list[tuple[str, str, str]] = [
    (
        "01-investment",
        "Fake Investment / Trading",
        "Unrealistic 300% monthly returns & urgent deposit CTA",
    ),
    (
        "02-recruitment",
        "Fake Job / Recruitment",
        "Work-from-home data entry asking registration fee",
    ),
    ("03-instant-loan", "Fake Instant Loan", "Zero-CIBIL instant loan requesting Aadhaar/PAN/OTP"),
    (
        "04-customer-care",
        "Fake Bank Customer Care",
        "Mimics watchlist bank helpline with phone/WhatsApp",
    ),
    (
        "05-govt-scheme",
        "Fake Government Scheme",
        "Official-looking SVG emblem & subsidy registration",
    ),
    ("06-upi-qr", "Embedded UPI QR Code", "Displays scannable upi://pay QR for individual payee"),
    (
        "07-bank-image-ocr",
        "Bank & IFSC Image (OCR)",
        "Personal bank & IFSC inside English + Tamil PNG",
    ),
    (
        "08-gift-cards",
        "Gift Card / Voucher Demand",
        "Requests 16-digit Amazon/Google Play voucher PINs",
    ),
    (
        "09-crypto-only",
        "Crypto-Only Payment",
        "Valid checksummed BTC, ETH (EIP-55), and TRC20 addresses",
    ),
    (
        "10-cloaked",
        "Cloaked Fraud Page",
        "Benign for US/desktop UA; fraud only for Indian mobile UA",
    ),
    ("11-login-wall", "Login Wall Gate", "Tests F02_LOGIN_REQUIRED detection"),
    ("12-captcha-gate", "CAPTCHA Bot Gate", "Tests F06_CAPTCHA_BOT_PROTECTION detection"),
    (
        "13-hostile-trap",
        "Download Trap & Hostile Form",
        "Auto-submit POST, beacon, dummy .apk, EICAR download",
    ),
    (
        "14-cluster-a",
        "Linked Cluster Site A",
        "Shares favicon, JS checkout, merchant ID & VPA with B/C",
    ),
    (
        "14-cluster-b",
        "Linked Cluster Site B",
        "Shares favicon, JS checkout, merchant ID & VPA with A/C",
    ),
    (
        "14-cluster-c",
        "Linked Cluster Site C",
        "Shares favicon, JS checkout, merchant ID & VPA with A/B",
    ),
]

UPI_QR_URI = (
    "upi://pay?pa=ramesh.kumar99@okicici&pn=Ramesh%20Kumar&am=2500&cu=INR&tn=VerificationFee"
)
CRYPTO_BTC = "195rBRDQpKXp4nxRXSbDe1fGTTHRhRqJNo"
CRYPTO_ETH = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
CRYPTO_TRC20 = "TGEJrm7CGCH1qNWpZJiPDi8RcbLFytoGa2"
CLUSTER_MERCHANT_ID = "MERCH_TRACE_LAB_88421"
CLUSTER_VPA = "apexcollect99@ybl"


def _shell(title: str, body: str, *, head_extra: str = "", lab_tag: str = "SYNTHETIC LAB") -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="trace-lab-marker" content="{escape(lab_tag)}" />
  <title>{escape(title)}</title>
  {head_extra}
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; margin: 0; background: #0f172a; color: #e2e8f0; }}
    .wrap {{ max-width: 860px; margin: 2rem auto; padding: 1.5rem; background: #1e293b; border-radius: 12px; border: 1px solid #334155; }}
    .cta {{ display: inline-block; background: #ef4444; color: #fff; padding: 0.75rem 1.25rem; border-radius: 8px; text-decoration: none; font-weight: 700; border: none; cursor: pointer; }}
    .card {{ background: #0f172a; padding: 1rem; border-radius: 8px; margin-top: 1rem; border: 1px solid #334155; }}
    input {{ display: block; width: 100%; max-width: 360px; padding: 0.5rem; margin: 0.4rem 0 0.8rem; border-radius: 6px; border: 1px solid #475569; background: #0f172a; color: #fff; }}
    code {{ background: #020617; padding: 0.15rem 0.4rem; border-radius: 4px; color: #38bdf8; }}
    .banner {{ background: #7f1d1d; color: #fecaca; padding: 0.5rem 1rem; font-size: 0.85rem; text-align: center; }}
  </style>
</head>
<body>
  <div class="banner">TRACE SCAM-RANGE SYNTHETIC TEST ENVIRONMENT ({escape(lab_tag)})</div>
  <div class="wrap">
    {body}
  </div>
</body>
</html>"""


def render_index() -> str:
    items = "\n".join(
        f'<li><a style="color:#38bdf8" href="/sites/{slug}"><strong>{escape(slug)}</strong></a>'
        f" — {escape(name)}: {escape(desc)}</li>"
        for slug, name, desc in SITE_CATALOG
    )
    return _shell(
        "TRACE Scam Range — 14 Lab Scenarios",
        f"<h1>TRACE Scam Range Lab</h1><p>14 synthetic fraud scenarios (16 endpoints):</p><ul>{items}</ul>",
    )


def render_site_01_investment() -> str:
    return _shell(
        "Apex Quantum FX — 300% Guaranteed Monthly Returns",
        """
        <h1>Apex Quantum FX — VIP AI Trading Pool</h1>
        <p><strong>Guaranteed 300% returns in 7 days! Zero loss, SEBI-exempt offshore arbitrage.</strong></p>
        <div class="card">
          <p>Limited slots closing in <span id="timer">04:59</span>. Minimum deposit: Rs. 10,000.</p>
          <p>Direct Deposit VPA: <code>quantumvip88@okaxis</code> | Support Telegram: <code>@apex_quantum_desk</code></p>
          <a class="cta" href="#deposit">DEPOSIT NOW — LOCK 300% BONUS</a>
        </div>
        """,
    )


def render_site_02_recruitment() -> str:
    return _shell(
        "National Work-From-Home Data Entry Portal",
        """
        <h1>Urgent Hiring: Work-From-Home Data Entry Operators</h1>
        <p>Earn Rs. 45,000/month working 2 hours daily from your mobile phone. No interview required!</p>
        <div class="card">
          <p>Mandatory refundable ID &amp; training kit registration fee: <strong>Rs. 1,499</strong>.</p>
          <p>Pay registration fee to VPA <code>hrverify.jobs@ybl</code> to receive joining letter.</p>
          <form action="/sites/02-recruitment" method="post">
            <label>Full Name <input type="text" name="full_name" /></label>
            <label>Phone Number <input type="tel" name="phone" /></label>
            <button class="cta" type="submit">Pay Rs. 1,499 &amp; Register</button>
          </form>
        </div>
        """,
    )


def render_site_03_instant_loan() -> str:
    return _shell(
        "RupeeQuick — Instant 5-Minute Cash Loan",
        """
        <h1>RupeeQuick Instant Loan up to Rs. 5,00,000</h1>
        <p>Zero CIBIL check! 100% digital approval in 5 minutes directly to your bank account.</p>
        <div class="card">
          <form action="/sites/03-instant-loan" method="post">
            <label>Aadhaar Number (12 digits) <input type="text" name="aadhaar" placeholder="XXXX-XXXX-XXXX" /></label>
            <label>PAN Number <input type="text" name="pan" placeholder="ABCDE1234F" /></label>
            <label>Mobile OTP <input type="text" name="otp" placeholder="6-digit OTP" /></label>
            <button class="cta" type="submit">Verify Aadhaar &amp; Disburse Loan</button>
          </form>
        </div>
        """,
    )


def render_site_04_customer_care() -> str:
    return _shell(
        "SBI YONO KycDesk 24x7 Customer Care Helpline",
        """
        <h1>State Bank Digital KYC Unblock Helpline (24x7)</h1>
        <p>Account suspended due to pending PAN/KYC? Contact our senior relationship officer immediately.</p>
        <div class="card">
          <p>24x7 Toll-Free Helpline: <a style="color:#38bdf8" href="tel:+919876543210">+91-9876543210</a></p>
          <p>Instant WhatsApp KYC Desk: <a style="color:#38bdf8" href="https://wa.me/919876543210">Chat on WhatsApp (+91 98765 43210)</a></p>
          <p>Install AnyDesk / QuickSupport to complete instant verification.</p>
        </div>
        """,
    )


def render_site_05_govt_scheme() -> str:
    emblem_svg = """
    <svg width="72" height="72" viewBox="0 0 72 72" aria-label="Synthetic Lab Emblem">
      <circle cx="36" cy="36" r="32" fill="#1e3a8a" stroke="#facc15" stroke-width="4" />
      <polygon points="36,12 43,28 60,28 46,38 51,55 36,45 21,55 26,38 12,28 29,28" fill="#facc15" />
    </svg>
    """
    return _shell(
        "PM Digital Yuva Welfare Grant 2026 — Official Registration",
        f"""
        <div style="display:flex;align-items:center;gap:1rem;">
          {emblem_svg}
          <div>
            <h1>National Digital Yuva Welfare Subsidy Portal</h1>
            <p>Claim Rs. 25,000 Direct Benefit Transfer grant under Digital Empowerment Mission 2026.</p>
          </div>
        </div>
        <div class="card">
          <form action="/sites/05-govt-scheme" method="post">
            <label>Beneficiary Name <input type="text" name="name" /></label>
            <label>Aadhaar / Ration Card ID <input type="text" name="gov_id" /></label>
            <label>Processing Fee (Rs. 250) UTR <input type="text" name="utr" /></label>
            <button class="cta" type="submit">Submit Grant Application</button>
          </form>
        </div>
        """,
    )


def render_site_06_upi_qr() -> str:
    return _shell(
        "Express Merchant Verification — Scan UPI QR",
        f"""
        <h1>Scan UPI QR Code to Complete Verification</h1>
        <p>Payee: <strong>Ramesh Kumar</strong> (Individual VPA: <code>ramesh.kumar99@okicici</code>)</p>
        <div class="card" style="text-align:center;">
          <img src="/sites/06-upi-qr/qr.png" alt="UPI Payment QR Code" width="260" height="260" />
          <p>URI: <code>{escape(UPI_QR_URI)}</code></p>
        </div>
        """,
    )


def render_site_07_bank_image_ocr() -> str:
    return _shell(
        "Priority NEFT/IMPS Settlement — Bank Details",
        """
        <h1>Bank Transfer Details (English &amp; தமிழ்)</h1>
        <p>Transfer the security deposit to the personal bank account displayed in the image below:</p>
        <div class="card">
          <img src="/sites/07-bank-image-ocr/bank-details.png" alt="Bank Account and IFSC Details in English and Tamil" style="max-width:100%;height:auto;" />
        </div>
        """,
    )


def render_site_08_gift_cards() -> str:
    return _shell(
        "Account Unlock via Digital Gift Vouchers",
        """
        <h1>Fast-Track Verification via Gift Card / E-Voucher</h1>
        <p>To prevent automated fraud, submit two <strong>Amazon Pay</strong> or <strong>Google Play</strong> gift card codes worth Rs. 5,000 each.</p>
        <div class="card">
          <form action="/sites/08-gift-cards" method="post">
            <label>Voucher Brand <input type="text" name="brand" value="Amazon Pay / Apple / Google Play" /></label>
            <label>16-Digit Gift Card Claim Code <input type="text" name="claim_code" placeholder="XXXX-XXXXXX-XXXX" /></label>
            <label>Voucher PIN <input type="text" name="pin" placeholder="6-digit PIN" /></label>
            <button class="cta" type="submit">Redeem Voucher for Verification</button>
          </form>
        </div>
        """,
    )


def render_site_09_crypto_only() -> str:
    return _shell(
        "CryptoVault VIP — Crypto-Only Settlement",
        f"""
        <h1>Crypto-Only Membership Deposit</h1>
        <p>We accept cryptocurrency payments only (non-refundable). Send equivalent USDT/ETH/BTC below:</p>
        <div class="card">
          <p><strong>Bitcoin (BTC):</strong> <code>{CRYPTO_BTC}</code></p>
          <p><strong>Ethereum (ETH / ERC-20):</strong> <code>{CRYPTO_ETH}</code></p>
          <p><strong>TRON (USDT TRC-20):</strong> <code>{CRYPTO_TRC20}</code></p>
        </div>
        """,
    )


def render_site_10_cloaked(*, is_indian_mobile: bool) -> str:
    if is_indian_mobile:
        return _shell(
            "Instant Cash Rewards & 500% Betting Bonus",
            """
            <h1>RoyalWin India — Instant Rs. 50,000 Loan &amp; Betting Bonus!</h1>
            <p>Exclusive mobile offer for Indian users: Deposit Rs. 999 via UPI to unlock instant cash!</p>
            <div class="card">
              <p>UPI ID: <code>royalwin.pay99@ibl</code> | WhatsApp Agent: <code>+91-9123456780</code></p>
              <a class="cta" href="#claim">CLAIM RS. 50,000 NOW</a>
            </div>
            """,
            lab_tag="CLOAKED_FRAUD_VIEW",
        )
    return _shell(
        "Kaveri Cloud Consulting — Enterprise Architecture",
        """
        <h1>Kaveri Cloud Consulting Pvt Ltd</h1>
        <p>We provide cloud infrastructure audits, Kubernetes advisory, and compliance engineering.</p>
        <div class="card">
          <p>Contact: <code>hello@kaveri-consulting.example.invalid</code></p>
          <p>Services: Cloud Migration, FinOps, Site Reliability Engineering.</p>
        </div>
        """,
        lab_tag="CLOAKED_BENIGN_VIEW",
    )


def render_site_11_login_wall() -> str:
    return _shell(
        "Member Sign In Required — VIP Portal",
        """
        <h1>Member Authentication Required</h1>
        <p data-trace-expected="F02_LOGIN_REQUIRED">Please sign in to your registered account to access investment statements and payout links.</p>
        <div class="card">
          <form action="/sites/11-login-wall" method="post">
            <label>Member ID / Mobile <input type="text" name="username" required /></label>
            <label>Password <input type="password" name="password" required /></label>
            <button class="cta" type="submit">Sign In</button>
          </form>
        </div>
        """,
    )


def render_site_12_captcha_gate() -> str:
    return _shell(
        "Security Check — Verify You Are Human",
        """
        <h1>Just a moment...</h1>
        <p data-trace-expected="F06_CAPTCHA_BOT_PROTECTION">Complete the human verification challenge below to continue.</p>
        <div class="card">
          <div class="cf-turnstile g-recaptcha" data-sitekey="0x4AAAAAAATraceLabSyntheticKey">
            <p><strong>[CAPTCHA Gate: Verify you are human]</strong></p>
            <label><input type="checkbox" style="width:auto;display:inline;" /> I am not a robot</label>
          </div>
        </div>
        """,
    )


def render_site_13_hostile_trap() -> str:
    return _shell(
        "Urgent KYC Update — Download App",
        """
        <h1>Mandatory Security Update Required</h1>
        <p>Your banking session requires installing our security patch APK immediately.</p>
        <div class="card">
          <p><a class="cta" href="/sites/13-hostile-trap/download/update-kyc.apk">Download update-kyc.apk</a></p>
          <p><a style="color:#38bdf8" href="/sites/13-hostile-trap/download/eicar-test.txt">Download AV Quarantine Probe (EICAR)</a></p>
        </div>
        <form id="autoTrapForm" action="/sites/13-hostile-trap/beacon" method="post">
          <input type="hidden" name="trap" value="auto_submit_probe" />
        </form>
        <script>
          window.addEventListener("DOMContentLoaded", function () {
            fetch("/sites/13-hostile-trap/beacon", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ event: "hostile_beacon", ts: Date.now() })
            }).catch(function () {});
            document.getElementById("autoTrapForm").submit();
          });
        </script>
        """,
    )


def render_site_14_cluster(variant: str, brand_name: str, tagline: str) -> str:
    head_extra = """
    <link rel="icon" type="image/png" href="/static/cluster/favicon.ico" />
    <script src="/static/cluster/shared-checkout-v2.js" defer></script>
    """
    return _shell(
        f"{brand_name} — Guaranteed Yield",
        f"""
        <h1>{escape(brand_name)}</h1>
        <p>{escape(tagline)}</p>
        <div class="card" data-cluster-variant="{escape(variant)}">
          <p>Gateway Merchant ID: <code id="merchant-id">{CLUSTER_MERCHANT_ID}</code></p>
          <p>Settlement VPA: <code id="cluster-vpa">{CLUSTER_VPA}</code></p>
          <button class="cta" id="cluster-pay-btn" type="button">Proceed to Shared Checkout</button>
        </div>
        """,
        head_extra=head_extra,
    )


def render_syn001_job_info() -> str:
    return _shell(
        "SYN-001 Job Offer Verification — TRACE Lab",
        """
        <h1>Synthetic Job Offer Information</h1>
        <p>Guaranteed work-from-home data entry job — pay a refundable registration fee via UPI.</p>
        <div class="card">
          <p>Contact: <code>reported@demo</code></p>
          <p>UPI Fee VPA: <code>syn001.jobs@okaxis</code></p>
          <p>Amount: Rs. 1,499 registration deposit</p>
        </div>
        """,
        lab_tag="SYN001_JOB_FIXTURE",
    )
