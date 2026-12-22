# TRACE Hackathon Requirements and Build Checklist

**Source of truth:** The organizer-supplied *Agentic AI for Cyber Patrolling & Digital Intelligence* hackathon requirement document (12 pages). Part 1 is a TRACE review checklist derived from it. Part 2 is a Markdown transcription of the organizer document. The checklist, status labels, and fixture examples are project guidance, not additional organizer requirements. If wording conflicts, consult the original PDF. This file does not assert anything has been implemented.

## Part 1. Required build review

### Before and after each change

1. Read this file before planning a TRACE change. Identify the relevant official IDs below, including any safety and human-review requirements affected. For an unrelated change, record `N/A` and why. Do not change unrelated features just to pass the checklist.
2. Check the official wording and the current code and tests, not just the PRD, UI, or a mock response. Keep local model processing and authorized sources within the design. Run tests with synthetic complaint records, local fixtures, or approved test data only. Do not contact unapproved targets, bypass access controls, submit credentials or other sensitive data, make payments, or send any notice.
3. Before calling the change complete, run the relevant checks and record the exact test command or evidence location, the expected result, and the actual result. Label mocked behavior explicitly. Do not call a provision `VERIFIED` without observed evidence. If something could not be run, say why and what is still needed.
4. For a release or demo candidate, review **all** IDs and trace one synthetic complaint through the workflow. Keep failed or deferred items visible. Do not call the whole build compliant based on a subset of passing checks.

### Requirement matrix

| Official ID | Requirement | Evidence to look for |
| --- | --- | --- |
| B(a), p. 1 | Ingest daily NCRP XLSX/CSV | Both formats parse the Crime Additional Information and suspect fields; show a malformed row and confirm no silent data loss. |
| B(b), p. 1 | Extract cyber indicators | Extract representative URL, social, contact and payment indicators, with source text. Check contextual extraction with local AI; confirm a victim's own payment ID is not treated as a suspect indicator. |
| B(c), p. 2 | Correlate with prior local intelligence | Two synthetic complaints sharing a reported ID link correctly. Show variant matching and distinguish the registry statuses in the FRD. |
| B(d), pp. 2–3 | Controlled website capture and screenshot evidence | From a local fixture, show original/final URL, redirects, HTTP status, access time, screenshot, SHA-256 and relevant text. Show a blocked/unavailable fixture with a recorded reason and no bypass. |
| B(e), p. 3 | Domain intelligence | Verify source and timestamp for available registration, DNS, hosting/ASN and certificate fields; represent unavailable fields explicitly. Use only authorized sources for historical data. |
| B(f), pp. 3–4 | Blacklist intelligence | With a mock or approved feed, show status, source, time and available reason/confidence. Distinguish not-found from unknown; a match cannot confirm fraud. |
| B(g), pp. 4–5 | Payment modes and payment red flags | Check displayed payment modes, QR evidence where visible, and all 16 rule mappings using fixtures. Verify no payment is attempted; ambiguous beneficiary/gateway status goes to review. |
| B(h), pp. 5–6 | Separate weighted payment risk | Changing an authorized test rule weight changes the payment score as expected. Show the output fields, reasons and human verification; missing evidence is not zero risk. |
| B(i), pp. 6–7 | Website risk profile | Show reasons and evidence for relevant infrastructure, content, payment and correlation flags. A single weak signal does not prove fraud. |
| B(j), pp. 7–8 | Overall red-flag percentage and weighted score | Show triggered/applicable counts, percentage, weighted score, risk level, and per-flag reasons; verify configurable scoring and an insufficient-evidence case. Do not assume an organizer-specified formula. |
| B(k), pp. 8–9 | Website and fraud classification | Show a recommended category and supporting evidence. Test at least one benign fixture and one ambiguous fixture. |
| B(l), p. 9 | Mandatory human verification | An authorized officer can accept, reject, modify, defer or mark benign; can add remarks/evidence and review individual flags. AI cannot finalize classification. |
| B(m), p. 10 | Infrastructure correlation | Show a provenance-backed link between fixture records and distinguish a weak shared-hosting link from a strong match. A graph edge is not proof of common ownership. |
| B(n), p. 10 | Payment and website evidence | Open a consolidated record and check its screenshot, time, URL, title and available payment/QR/source metadata. Verify evidence stays local with access controls. |
| B(o), pp. 10–11 | Draft Section 79(3)(b) notice | A pending or rejected case cannot generate a draft; a verified eligible fixture generates DOCX and PDF with the approved template/evidence. No automatic delivery or enforcement. |
| B(p), p. 11 | Periodic monitoring and exports | Feed two approved fixture snapshots; a significant change generates an alert. Verify monitoring exports in CSV and XLSX. |
| C, pp. 11–12 | Consolidated website record | Check every field in the organizer's table, including evidence availability, reviewer remarks and the recommended action. |
| D, p. 12 | Cross-cutting conditions | Demonstrate local AI, safe passive analysis, authorized intelligence sources, configurable rules and sources, evidence integrity/access controls and human approval before enforcement. Confirm these also apply off the happy path. |

### Acceptance tests: fixtures and expected results

| Test | Fixture or input | Expected result |
| --- | --- | --- |
| T01 · Upload and correlate | The same invented complaints as both CSV and XLSX: `SYN-001` and `SYN-002` both report `reported@demo`; only `SYN-001` contains a clearly labeled victim ID `victim@demo`. Use non-routable identifiers and local pages throughout. | Both formats ingest the intended rows and preserve source references. The shared reported ID links the two complaints; the victim identifier stays restricted, not flagged as suspect. Exact and weak links look different. |
| T02 · Missing evidence | One accessible local fixture and one unavailable fixture with no payment evidence. | The first produces a local, timestamped screenshot and integrity record. The second records the failure and unavailable evidence; it is not labeled benign or assigned a misleading 0% risk. |
| T03 · Check every Section C field | Use the accessible fixture as a job-offer example: `SYN-001`, a local source URL, and a distinct local redirected URL if testing redirects. Seed the mock intelligence source and payment display; do not use real accounts. | The consolidated record exposes **every field in Part 2, Section C** (pp. 11–12). Check Complaint ID and input/final URL lineage; domain, age, hosting/IP and blacklist source; both suggested categories; payment mode/gateway and both indicators; both flag lists or counts; overall red-flag percentage/risk and separate AI confidence; evidence availability, reviewer remarks/status, recommended action, and capture timestamp. Compare known values to the fixture. When evidence is missing, display Unknown/Not available as appropriate rather than inventing values. Re-run after reviewer action and confirm status and remarks are updated without replacing the original AI recommendation. |
| T04 · Notice gating | Try the same case while Pending, after rejection/benign classification, and after an authorized reviewer confirms an eligible category with supporting evidence. Try without required evidence or template and as an unauthorized user. | In TRACE, Pending, rejected/benign, incomplete or unauthorized cases **must not** generate a draft. For the eligible verified case only, generate draft DOCX and PDF using the approved category/template and verified evidence. Verify both files open and refer to the right URL/handle and evidence. Any finalization is subject to TRACE's supervisor-approval design; nothing is sent, taken down, or blocked automatically. Use dummy drafts and local fixtures. |
| T05 · Monitor and export | Feed two snapshots of a local fixture with a change covered by a significant-change rule. Also test an unchanged snapshot. | Significant change raises an alert; unchanged snapshot does not. Both CSV and XLSX exports contain the expected monitoring record and readable timestamps. |

**Notice trigger in plain terms:** An AI recommendation or high score alone never triggers a notice. The organizer requires a **draft** based on an approved category, the identified URL/handle and human-verified supporting evidence. TRACE's PRD adds separate supervisor approval before finalization. See organizer B(o), pp. 10–11, and D, p. 12.

### Per-page definition of done

Before changing a page, map its actual route/component and backend dependencies to the test IDs below. These page names are functional labels, not claims about the current navigation. After each change, run the page tests plus dependent regression tests. **A failing, skipped, unimplemented, or unrun required test blocks “done.”** A green build alone is not proof. Do not weaken assertions, bypass workflow checks, or silently change fixtures to make tests pass. Snapshot/UI-only tests cannot substitute for persisted data and workflow assertions. Log the actual command and outputs. Mark a mock-backed integration as such; it is not proof of a production integration.

Run contract tests at the API/service layer for stored data, permissions, scoring and export contents. Run UI tests for upload, displayed state, reviewer actions, and outputs. Run both when the behavior crosses layers. Use the existing project test runner; before a test is implemented or run, report NOT RUN with a reason. The tests below are authored acceptance specs, not repository-specific executable test files.

#### Detailed test cases

| Test ID | FRD | Page or area | Fixture and steps | Pass condition |
| --- | --- | --- | --- | --- |
| DS-01 | TRACE PRD (dashboard; not a standalone organizer requirement) | Dashboard | Seed two distinct complaint records with one Pending and one Confirmed, one risk score unavailable, and a monitoring alert. Inspect displayed totals and open each linked record. Repeat with no records. | Totals, counts, and links match the seeded records and filters. Missing scores stay unavailable. Empty state is accurate and does not show demo data. A failed data load is distinguishable from zero records. |
| UP-01 | B(a) | Upload / intake | Import the same two valid fixture complaints as CSV and XLSX in separate fresh runs. Inspect the saved rows, not just the upload toast. | Both formats create the same complaint IDs, narrative and suspect values. Two rows are accepted in each fresh run. |
| UP-02 | B(a) | Upload / intake | Import a file with two valid rows and a malformed row, then re-upload the exact file. | The malformed row is visible with row number and reason; valid records remain traceable. Re-upload does not duplicate the original records (TRACE PRD). |
| IN-01 | B(b), D | Complaint / indicators | Import three local narratives in English, Tamil and mixed text with labeled source spans containing an example URL/domain, profile/handle, contact and payment ID. Compare to a labeled fixture manifest. | Each supported indicator has the correct type and source span; context processing uses the local model. Absent values are not invented. Add parameterized cases for every indicator family listed in B(b). |
| IN-02 | B(b), D | Complaint / indicators | Include a victim payment ID, two reported occurrences of a different payment ID, and a legitimate platform reference. Inspect extraction, graph and normal exports. | Only the reported ID becomes a suspect lead. Victim data is restricted; legitimate references are not promoted to suspect. An ambiguous ID is reviewable, not silently confirmed. |
| GR-01 | B(c) | Registry / graph | Seed each official registry status and a set of repeated URLs, handles, payment IDs and lookalike domains; submit a complaint referencing the fixtures. | New, Previously Reported, Blacklisted, Under Monitoring, Previously Actioned and Whitelisted/Benign remain distinguishable. Exact repeats and suspected variants are labeled separately with evidence. |
| GR-02 | B(m) | Infrastructure graph | Load local graph fixtures for shared IP, nameserver, certificate, registrant pattern, payment key, historical IP, redirect and page reference. Include an unrelated pair sharing only commodity hosting. | Each supported relation shows its type, source and evidence. Shared hosting alone is weak or suppressed, never proof of the same operator. Missing authorized historical data is explicit. |
| CA-01 | B(d), B(n) | Capture / evidence | Capture an allowed local fixture with one redirect, title, visible text and a screenshot. Verify the stored screenshot digest using the existing verification workflow. | Original and final URLs, redirect, HTTP status and timestamp match the fixture. Screenshot opens, verifies, and is stored locally. Title and text link to the source capture. |
| CA-02 | B(d), D | Capture / evidence | Replay local fixtures for unavailable page, login, private page, suspension, denied access, CAPTCHA, geographic restriction, timeout, expired domain and DNS failure. | Each fixture records a matching failure state with no claim of a successful capture or a benign verdict. No bypass, credential submission or payment is performed. |
| CA-03 | B(n), D | Capture / evidence | Inspect an evidence package for a payment fixture, then attempt read/export with an unauthorized test account. | URL, final URL, screenshot/time/title/text, payment mode/gateway/ID, available QR image, feasible metadata and source reference match the fixture. Unauthorized access is denied. |
| EN-01 | B(e) | Domain intelligence | Replay deterministic authorized mock responses for registration, DNS, hosting, ASN and certificate metadata. In a second case, omit registration fields and historical data. | Available fields match the response with source/time. Omitted fields remain Unknown or Not available. Nothing is inferred as a definitive fact from a missing field. |
| TI-01 | B(f), D | Threat intelligence | Seed records for Confirmed Blacklisted, Reported and Suspected plus one successful no-match lookup and one unavailable source. | All five states remain distinct, including Not Found versus Unknown. Show source/time and available category/confidence/history. No match confirms fraud by itself. |
| PA-01 | B(g) | Payment analysis | Use local fixtures with each official payment-mode family and one QR image with a synthetic non-routable ID. For each of the 16 payment red flags, use one positive and one counterexample from the organizer list. | Only visible fixture data is reported. Each flag matches the expected rule and shows evidence; incomplete or ambiguous input goes to review. Never initiate any payment. |
| PA-02 | B(h) | Payment score | Set test weights 3 and 2 for two applicable payment rules; trigger only the rule weighted 3. Re-run with no observable payment evidence. | With TRACE’s documented weighted ratio, the fixture returns 60% and flag count 1. No-evidence case is unknown, not 0%. All 11 payment table fields are present, including verification state. |
| RS-01 | B(i), B(j), D | Risk assessment | Load known domain, content, payment and correlation signals, then change a test rule weight with an authorized test account. Compare both published configurations. | Show reason and evidence for each triggered rule, number triggered/applicable, percentage, weighted score and level. Rule change changes the output as configured; scores remain reproducible by rule version. |
| RS-02 | B(k) | Classification | Replay synthetic job-fraud, legitimate and ambiguous website records. Inspect AI recommendation and evidence independently of review status. | Recommend the fixture’s expected category or mark it undetermined where appropriate. No category is final without human verification. |
| RV-01 | B(l), D | Officer review | Use separate synthetic records to accept, reject, modify, defer and mark benign. Add a remark, attach evidence and confirm an individual flag. Try confirming with an unauthorized user. | Each action persists with its reviewer, remarks, supporting record and timestamp; AI recommendation remains distinct. Unauthorized user cannot finalize any decision. |
| OUT-01 | C | Website record / exports | Open the eligible synthetic record. Compare the persisted data and displayed fields to the 24-field oracle below; repeat with an unavailable capture and then after human review. | Every Section C field is present and correctly populated or explicitly unknown. Website type, fraud type, AI confidence, human decision and risk score are not conflated. |
| NO-01 | B(o), D | Notice drafts | Use an authorized reviewer to verify the eligible synthetic record and supply the matching approved test template, verified URL/handle and evidence. Generate both formats and open them. | One draft DOCX and one draft PDF render, identify the right record, and contain the verified justification and evidence. Files are drafts; no external transmission or enforcement. |
| NO-02 | B(o), D | Notice drafts | Attempt generation with Pending, Rejected, Benign, no supporting evidence, missing template, and an unauthorized user. Also try finalizing without the separate approval required by TRACE. | Every blocked case produces no draft or final artifact, as applicable, and displays the reason. A verified eligible case can produce a draft; it cannot self-approve or auto-send. |
| MO-01 | B(p) | Monitoring / alerts | Use a controlled clock and replay an unchanged baseline plus one snapshot per monitored field (list below), changing exactly one field each run. | A scheduled check runs once per due record; the unchanged replay produces no change alert. A significant fixture change creates one alert describing the field, previous/new value, source and time. |
| MO-02 | B(p) | Monitoring / exports | Re-run the same observation; simulate unavailable and recovery in distinct snapshots. Export filtered monitoring results as CSV and XLSX; open both. | No duplicate alert for the same observation. Unavailable and recovery are distinguishable. CSV and XLSX contain matching filtered rows, fields and timestamps. |
| CF-01 | D | Configuration / safety | As an authorized test admin, add a synthetic category, rule, payment-risk indicator and approved mock feed; modify a threshold. Repeat as an unauthorized account. | Authorized changes take effect without changing core code; unauthorized changes are denied. Older scores retain their configuration reference. The local review pipeline never sends private complaint fields to an external service. |
| E2E-01 | B(a)–B(p), C, D | Release / demo | Run a fresh synthetic complaint through intake, evidence, graph, assessment, verification and output. Generate a draft in both formats only after verification, then advance the test clock to a significant monitoring change. | The same complaint ID traces through every stage, Section C outputs remain correct, safety gates hold, and the monitoring alert appears. Save test logs and sanitized artifacts. |
| E2E-02 | B(d), B(l), B(o), C, D | Release / demo | Run the unavailable-evidence fixture and send it to review. Attempt a notice while verification is Pending. | Failure is visible, unavailable evidence is not treated as low risk or proof, no draft is created and the record remains reviewable. |

#### Output oracle for Section C (24 fields)

For the positive run, freeze time and seed the values below in local fixtures. Keep the unavailable, ambiguous and unauthorized cases separate. Display names shown below are illustrative; preserve the organizer’s field semantics, not arbitrary internal key names. An is-this-fraud verdict is not part of the automated oracle.

| Official field | Expected fixture output |
| --- | --- |
| Complaint ID | SYN-001 |
| URL | http://trace-fixture.test/job |
| Final URL | http://trace-fixture.test/job-info |
| Domain | trace-fixture.test |
| Website Type | Job/recruitment site (AI recommendation) |
| Fraud Type | Suspected fake job/recruitment (AI recommendation) |
| Blacklist Status | No, for a successful no-match on this fixture; not Unknown |
| Blacklist Source | Fixture intelligence feed |
| Domain Age | 30 days with the fixture clock frozen |
| Hosting/IP | Fixture Host / 192.0.2.10 |
| Payment Mode | UPI |
| Payment Gateway | Not identified |
| Anonymous Transfer | No, based on the explicit fixture evidence |
| Suspicious Payment Indicator | Yes, from the planted fixture flag; not a verdict |
| Payment Red Flags | Exactly the seeded flag ID(s) and count |
| Website Red Flags | Exactly the seeded flag ID(s) and count |
| Red-Flag Percentage | Expected percentage from the explicitly loaded rules and documented display formula. With one of two rules triggered, the raw count percentage is 50%; if triggered weight is 3 of 5, the weighted score is 60%. Verify these separately when both are displayed. |
| Risk Level | High when 60% is the selected score and the PRD’s explicit test thresholds are loaded (High is 50–74). |
| AI Confidence | 0.80 from a deterministic mocked classifier; not the risk score |
| Evidence Available | Yes on successful capture; No on unavailable fixture |
| Human Verification | Pending before review, Confirmed after eligible reviewer decision |
| Reviewer Remarks | Empty before review, then exactly “Synthetic evidence reviewed” |
| Action Recommended | Verify before review; Notice recommendation only if the verified fixture meets the configured rule |
| Date/Time | 2027-01-01T10:00:00Z as the frozen evidence capture time; same instant if rendered locally |

#### Periodic monitoring change oracle

Run MO-01 as 11 independent before/after pairs. For each pair, keep all other dimensions frozen: IP address; DNS records; hosting organization; registrar; certificate; page content; payment gateway; payment identifier; newly related domain; blacklist status; website availability/status. Configure the test change as significant, verify the alert links to the correct record and both snapshots, and rerun the same pair to check deduplication. Run a minor change below the configured threshold as a separate negative case. Missing source data is not the same as a confirmed change or disappearance.

#### Regression scope

- Intake or extraction changes: run UP, IN, GR, OUT and E2E.
- Capture, enrichment, intelligence, payment or scoring changes: run affected CA, EN, TI, PA and RS cases plus OUT, RV and NO gating; run E2E if downstream data changes.
- Review, notice or shared permissions changes: run RV, NO, CA-03, CF-01, OUT and E2E.
- Monitoring or export changes: run MO, OUT and E2E.
- Dashboard or shared record components: run DS-01, OUT-01 and the tests for each data source or workflow touched. Validate empty and partial states; never show a failed capture as a clean verdict.

### Build evidence template

```text
Change / build:
Affected official IDs:
For each ID: expected behavior | actual behavior | test command or evidence | status
Allowed statuses: VERIFIED / PARTIAL / FAILED / NOT RUN / N/A (reason)
Mocked data or integrations:
Remaining gaps:
```

**Demo path:** Upload two synthetic complaints sharing a reported payment ID; include a distinct victim ID and a fixture with unavailable evidence. Show source attribution and the graph, review the record as an officer, and export a draft only after verification. Track monitoring separately if it is not shown live. Keep performance claims labeled as targets unless measured.

```text
Repository setup (add to the existing root AGENTS.md; do not replace it):
Before implementing or reviewing any TRACE change, read TRACE_HACKATHON_REQUIREMENTS.md. Map the changed page and dependencies to the FRD and acceptance test IDs. Implement any missing required tests against the actual repo, run the page and dependent regression tests, and report the exact commands and results. Do not mark a change complete while a required case is failing, skipped, or not run.
```

---

## Part 2. Organizer requirements

### Agentic AI for Cyber Patrolling & Digital Intelligence

**Hackathon Requirement Document**

### A. Operational Need

The Cyber Crime Wing analyses cybercrime complaints reported through the National Cyber Crime Reporting Portal (NCRP). A significant amount of actionable intelligence is available in the Crime Additional Information field, where complainants describe fraudulent websites, URLs, domain names, social media profiles, Telegram/WhatsApp identifiers and other online indicators.

At present, Cyber Patrolling personnel manually examine daily complaint data, identify such indicators, compare them with existing databases, collect domain and infrastructure intelligence, examine website characteristics and payment mechanisms, capture online evidence and prepare reports/notices. The process is repetitive, time- consuming and requires automation.

An AI-assisted platform capable of extracting, correlating and enriching cyber indicators will significantly improve cyber patrolling efficiency and enable analysts to identify related digital infrastructure, assess website risk characteristics and generate actionable intelligence.

### B. What Participants Must Build

A locally deployable Agentic AI-based application that:

#### (a) Ingests Daily NCRP Complaint Data

Reads daily complaint data in XLSX/CSV format and analyses the Crime Additional Information field and the suspect details fields.

#### (b) Extracts Cyber Indicators

Automatically identifies:

- Websites and URLs
- Domain names
- Social media profile URLs
- Instagram handles
- Facebook profiles/pages
- Telegram usernames/channels/groups
- WhatsApp links/numbers
- Email addresses
- Phone numbers
- Payment identifiers/links
- Other digital identifiers

The system should use a combination of keyword patterns, NLP and Local AI/LLM- based contextual extraction.

#### (c) Correlates with Existing Intelligence

Compares extracted indicators with an existing local database and identifies:

- Previously reported domains
- Repeated URLs
- Repeated social media handles
- Similar/look-alike domains
- TLD variations
- Typographical variations
- Previously identified fraudulent websites
- Previously blacklisted/blocked domains
- Domains associated with previously identified cybercrime infrastructure
- Repeated payment identifiers or payment infrastructure

The system should clearly indicate whether an identified domain is:

New / Previously Reported / Blacklisted / Under Monitoring / Previously Actioned / Whitelisted or Benign, based on the available local intelligence database.

#### (d) Website Access, Content Analysis and Screenshot Evidence

For every identified website or publicly accessible URL, the system should automatically attempt to:

- Open the webpage in a controlled environment.
- Capture a screenshot.
- Record the actual URL and final redirected URL.
- Record date and time of access.
- Identify HTTP/HTTPS status.
- Identify redirections.
- Generate SHA-256 hash of the screenshot.
- Store the screenshot locally.
- Extract visible text/content where technically possible.
- Identify important webpage elements such as registration forms, login pages,
 payment pages, contact information and suspicious claims.

Failed attempts should also be recorded, such as:

- Page unavailable
- Login required
- Private profile
- Account suspended
- Access denied
- CAPTCHA/bot protection
- Geo-blocked
- Timeout
- Domain expired
- DNS resolution failure

The system should not perform any financial transaction or submit sensitive/personal information merely for website analysis.

#### (e) Collects Domain Intelligence

For identified domains, capture available:

- Domain registrar
- Registration details
- Domain creation date
- Domain expiry date
- Domain status
- Abuse contact email
- Legal/contact email, where available
- DNS information
- Nameservers
- MX records
- Resolved IP address
- Hosting provider/organisation
- ASN
- CDN/proxy information, where available
- SSL/TLS certificate information
- Certificate issuer
- Certificate validity
- Historical DNS/IP information, where authorised sources are available

#### (f) Blacklisted Domain Identification

The system shall check each identified domain against available authorised blacklist, threat-intelligence and internal intelligence databases.

The system should identify:

- Blacklisted domain
- Source of blacklist
- Date/time of blacklist information
- Reason/category, where available
- Confidence/reliability of the source
- Previous internal complaints/reports
- Previous blocking/takedown action
- Related blacklisted domains

The system should distinguish between:

Confirmed Blacklisted / Reported / Suspected / Not Found / Unknown

A blacklist match should be treated as an intelligence indicator and not, by itself, as a final determination of fraud.

#### (g) Website Payment Mode & Payment Infrastructure Intelligence

For websites identified as potentially fraudulent or involved in financial transactions, the system should automatically analyse the publicly accessible website and identify the payment modes made available or advertised.

The system should identify, wherever visible:

- UPI
- UPI QR
- Bank account transfer
- IMPS/NEFT/RTGS
- Debit/Credit Card
- Net Banking
- Payment gateway
- Wallets
- Cryptocurrency/virtual digital assets
- Gift cards/vouchers
- Payment links
- QR-code based payments
- International payment methods
- Other payment mechanisms

The system should capture the relevant payment-related information only from publicly accessible website content, subject to applicable law and authorised access.

##### Payment Red Flags

The system should identify and flag payment characteristics such as:
1. Anonymous fund transfer mechanisms
2. Payment instructions directing users to personal/individual bank accounts
3. Payment to unrelated third-party accounts
4. UPI IDs inconsistent with the claimed business/entity
5. Multiple unrelated UPI IDs/accounts
6. Payment links redirecting to unknown or suspicious domains
7. Suspicious or unidentified payment gateways
8. Illegal or unauthorised payment gateway integration
9. Payment gateway/domain mismatch
10. Payment pages hosted on a different suspicious domain
11. Cryptocurrency-only or difficult-to-trace payment requests
12. Requests for payment through gift cards/vouchers
13. QR codes with unidentified beneficiary information
14. Payment methods inconsistent with the claimed nature of business
15. Repeated changes in payment identifiers
16. Payment details embedded in images/text rather than through a recognised
 payment interface

The system should not make an actual payment. Payment intelligence should be based on passive inspection, publicly available information and authorised intelligence sources.

#### (h) Payment Risk Scoring

Each identified website should receive a Payment Risk Score based on the number and significance of payment-related red flags detected.

The system should display:

| Parameter | Output |
| --- | --- |
| Payment Mode | UPI / Card / Bank Transfer / Gateway / Crypto / Other |
| Payment Gateway | Identified / Not Identified |
| Gateway Domain | Domain name, where available |
| Beneficiary Information | Visible / Not Visible |
| Anonymous Payment Indicator | Yes / No |
| Suspicious Payment Indicator | Yes / No |
| Illegal/Unauthorised Gateway Indicator | Yes / No / Requires Verification |
| Number of Payment Red Flags | Numeric |
| Payment Risk Percentage | 0–100% |
| AI Explanation | Reason for each flag |
| Human Verification | Pending / Confirmed / Rejected |

The Payment Risk Percentage should be calculated using a configurable rules-based scoring mechanism rather than treating all red flags as equally significant.

#### (i) Website Risk & Red-Flag Assessment

After website identification and enrichment, the system should analyse the available indicators and generate a structured Website Risk Profile.

Possible red-flag parameters may include:

##### Domain & Infrastructure Red Flags

- Domain recently registered
- Domain registration information unavailable/privacy protected
- Suspicious or frequently changing infrastructure
- Hosting/IP associated with known malicious infrastructure
- Multiple suspicious domains on common infrastructure
- Look-alike/typosquatting characteristics
- Blacklist/threat-intelligence match
- Suspicious SSL/certificate characteristics
- Frequent DNS/IP changes

##### Website Content Red Flags

- False or misleading claims
- Fake government/financial/institutional identity
- Unrealistic offers or returns
- Urgent payment demands
- Requests for sensitive information
- Fake customer-support/contact information
- Fake login or credential collection pages
- Inconsistent branding/domain identity
- Suspicious redirects
- Newly created website with high-risk content
- Content matching previously reported fraudulent websites

##### Payment Red Flags

- Anonymous fund transfer
- Personal account/UPI used for commercial claims
- Unrelated beneficiary
- Suspicious payment gateway
- Illegal/unauthorised gateway integration
- Payment-domain mismatch
- Cryptocurrency-only payment
- Gift-card payment request
- Suspicious QR/payment link
- Multiple unexplained payment identifiers

##### Intelligence Correlation Red Flags

- Previous NCRP complaints
- Previous internal reports
- Previous blocking/takedown action
- Association with blacklisted domains
- Association with known malicious infrastructure
- Similarity to known fraudulent websites
- Repeated use of the same payment identifiers

#### (j) Red-Flag Percentage / Risk Score

For each website, the system should produce an overall Risk Score / Red-Flag Percentage.

Example:
The scoring methodology should be configurable by the Cyber Crime Wing.

The system should separately display:

- Number of red flags
- Number of applicable criteria
- Weighted risk score
- Red-flag percentage
- Risk level
- Individual reasons for each flag

#### (k) Website Type / Fraud Type Identification

The system should classify identified URLs/websites into appropriate website types based on complaint information, webpage content, domain intelligence and other available indicators.

Possible classifications include:

##### Website/URL Type

- Phishing website
- Fake website
- Impersonation website
- Fake government website
- Fake banking/financial website
- Fake investment/trading website
- Fake loan website
- Fake job/recruitment website
- Fake e-commerce/shopping website
- Fake customer-care/support website
- Fake service-provider website
- Fake social-media/login page
- Malware/malicious download website
- Scam/fraud landing page
- Gambling/betting-related website
- Illegal content website
- Fraudulent payment website
- Cryptocurrency/virtual-asset scam website
- Other cyber-fraud website
- Suspicious website – category undetermined
- Benign/legitimate website

The classification engine should consider:

- NCRP complaint narrative
- URL/domain characteristics
- Website content
- Keywords and NLP analysis
- Page structure
- Forms and input fields
- Payment mechanisms
- Domain age/intelligence
- Infrastructure correlation
- Blacklist/threat-intelligence results
- Similarity with previously classified websites
- Historical internal intelligence

#### (l) Human Verification of Website Classification

AI-generated classification shall be treated as a recommendation only.

A Cyber Patrolling Officer/authorised analyst shall be able to:

- Accept AI classification
- Reject AI classification
- Modify classification
- Select another category
- Mark as "Requires Further Examination"
- Mark as "Benign/False Positive"
- Add remarks
- Record supporting evidence
- Confirm individual red flags

#### (m) Infrastructure Correlation

Based on hosting IP addresses and available authorised intelligence sources, identify:

- Related domains
- Domains hosted on common infrastructure
- Historical IP/domain relationships
- Infrastructure clusters
- Shared nameservers
- Shared SSL certificates, where available
- Shared registrant/registration patterns, where lawfully available
- Related payment infrastructure
- Related domains identified through redirects or webpage references

#### (n) Captures Payment and Website Evidence

Where payment information or suspicious website characteristics are identified, the system should preserve relevant evidence including:

- Full URL
- Final redirected URL
- Screenshot
- Date and time
- Page title
- Relevant webpage text
- Payment method displayed
- Payment gateway/domain
- UPI/payment identifier, where publicly displayed
- QR image, where publicly displayed
- Relevant HTML/page metadata, where technically feasible
- Source/intelligence database reference

#### (o) Generates Draft Section 79(3)(b) Notices

Based on the identified URL/handle and approved category, automatically generate a draft takedown/blocking notice by selecting the appropriate justification template.

Outputs should support: DOCX, PDF

The system should incorporate the human-verified classification and supporting evidence, rather than relying solely on the AI recommendation.

#### (p) Periodic Monitoring

Identified domains should be periodically checked for changes such as:

- IP changes
- DNS changes
- Hosting changes
- Registrar changes
- SSL certificate changes
- Website content changes
- Payment gateway changes
- Payment identifier changes
- Newly identified related domains
- Blacklist status changes
- Website availability/status changes

The system should generate alerts when significant changes are detected.

Results should be exportable to CSV/XLSX.

### C. Expected Outputs

For each identified website, the system should generate a consolidated record containing at least:

| Field | Description |
| --- | --- |
| Complaint ID | Source NCRP complaint |
| URL | Extracted URL |
| Final URL | URL after redirection |
| Domain | Domain name |
| Website Type | AI-recommended type |
| Fraud Type | AI-recommended fraud type |
| Blacklist Status | Yes/No/Unknown |
| Blacklist Source | Source, if available |
| Domain Age | Available registration information |
| Hosting/IP | Infrastructure information |
| Payment Mode | Identified payment methods |
| Payment Gateway | Identified gateway |
| Anonymous Transfer | Yes/No |
| Suspicious Payment Indicator | Yes/No |
| Payment Red Flags | Number/list |
| Website Red Flags | Number/list |
| Red-Flag Percentage | Calculated percentage |
| Risk Level | Low/Medium/High/Critical |
| AI Confidence | Confidence score |
| Evidence Available | Yes/No |
| Human Verification | Pending/Confirmed/Rejected |
| Reviewer Remarks | Manual remarks |
| Action Recommended | Monitor/Verify/Block/Notice/Other |
| Date/Time | Evidence capture timestamp |

### D. Key Conditions

- Fully local application preferred.
- Local AI/LLM should be used for complaint analysis and contextual
 classification.

- Systems should prioritise explainability, evidence preservation and human-in-
 the-loop decision making.

- Blacklist and threat-intelligence checks should use authorised and configurable
 intelligence sources.

- Website and payment analysis should preferably be passive and automated.
- The system should not submit real credentials, payment information or sensitive
 personal information to websites during automated analysis.

- AI-generated classifications, red flags and risk scores shall be treated as
 decision-support intelligence and not as conclusive findings.

- Human verification shall be mandatory before final classification and
 enforcement/takedown/blocking action.

- Evidence should be stored locally with appropriate integrity protection and access
 controls.

- The scoring criteria and thresholds should be configurable by authorised Cyber
 Crime Wing personnel.

- The system should support addition of new fraud categories, red-flag rules,
 blacklist sources and payment-risk indicators without requiring major changes to
 the application.
