"""Durable production activities. No evidence bodies travel through Temporal."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import re
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urljoin, urlsplit
from uuid import UUID, uuid5

from sqlalchemy import delete, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from temporalio import activity
from trace_api.db.models import (
    Alert,
    Artifact,
    Assessment,
    Capture,
    Cluster,
    ConfigVersion,
    Edge,
    Indicator,
    MonitorJob,
    Observation,
)

from trace_domain import CollectResult, EnrichResult, RegistryStatus
from trace_evidence import CaptureManifest, WORMStore
from trace_extract import LookalikeEngine
from trace_graph import (
    IndicatorSignalBundle,
    compute_incremental_clusters,
    extract_infrastructure_edges,
)
from trace_scoring import RiskScoringEngine, parse_ruleset_yaml
from trace_worker_core.durable_bridge import DurableBridge, verify_capture
from trace_worker_core.monitoring import (
    MonitorSnapshot,
    compute_monitor_diff,
    tier_schedule_for_level,
)
from trace_worker_core.workflows.activities import CoreWorkflowActivities
from trace_worker_core.workflows.models import (
    CaptureOutcome,
    EnrichmentOutcome,
    HumanVerificationSignal,
    IndicatorWorkflowInput,
    RegistryResolution,
    ThreatIntelOutcome,
)

_PAGE_REF_ATTR_RE = re.compile(
    r"""(?:href|src|action)\s*=\s*["']([^"'#]+)["']""",
    re.IGNORECASE,
)


def extract_page_reference_hosts(dom_html: str, base_url: str) -> list[str]:
    """Extract normalized external host references from DOM href/src/action attributes (B(m))."""
    if not dom_html:
        return []
    base_host = (urlsplit(base_url).hostname or "").lower().rstrip(".")
    refs: set[str] = set()
    for raw in _PAGE_REF_ATTR_RE.findall(dom_html):
        stripped = raw.strip()
        if not stripped or stripped.lower().startswith(
            ("data:", "javascript:", "mailto:", "tel:", "blob:", "about:")
        ):
            continue
        abs_url = urljoin(base_url, stripped)
        parsed = urlsplit(abs_url)
        if parsed.scheme.lower() not in ("http", "https"):
            continue
        host = (parsed.hostname or "").lower().rstrip(".")
        if host and host != base_host:
            refs.add(host)
    return sorted(refs)


def hydrate(store: WORMStore, manifest: CaptureManifest, result: CollectResult) -> CaptureOutcome:
    redirects = [
        str(hop.get("url") or hop.get("location") or "")
        for hop in result.redirect_chain
        if isinstance(hop, dict) and (hop.get("url") or hop.get("location"))
    ]
    raw_refs = list(result.page_flags.get("download_links", []))
    cap = CaptureOutcome(
        bool(result.success and result.failure_code is None),
        manifest.final_url,
        result.http_status,
        failure_code=str(result.failure_code) if result.failure_code else None,
        title=str(result.title or result.page_flags.get("title") or ""),
        page_flags=result.page_flags,
        evidence_ids=[str(manifest.capture_id)],
        redirect_targets=redirects,
        page_references=[str(r) for r in raw_refs if r],
    )
    for entry in manifest.artefacts:
        kind = entry.artifact_type
        if kind not in ("dom_html", "visible_text", "favicon", "har") and not kind.startswith(
            ("screenshot", "js_")
        ):
            continue
        data = store.read_verified(entry.storage_key, entry.sha256)
        if kind in ("dom_html", "visible_text"):
            setattr(cap, kind, data.decode("utf8"))
        elif kind == "har":
            cap.har_entries = json.loads(data)["log"]["entries"]
        elif kind == "favicon":
            cap.favicon_b64 = base64.b64encode(data).decode()
        elif kind.startswith("js_"):
            cap.js_blobs_b64.append(base64.b64encode(data).decode())
        else:
            cap.images_b64.append(base64.b64encode(data).decode())
    if cap.dom_html:
        dom_hosts = extract_page_reference_hosts(
            cap.dom_html, manifest.final_url or str(result.url)
        )
        cap.page_references = list(dict.fromkeys([*cap.page_references, *dom_hosts]))
    return cap


def enrichment(result: EnrichResult) -> tuple[EnrichmentOutcome, ThreatIntelOutcome]:
    obs = {o["observation_type"]: o["payload"] for o in result.observations}
    dns = obs.get("dns", {})
    records = dns.get("records", {})
    rdap = obs.get("rdap", {})
    dom_intel_raw = obs.get("domain_intel", {})
    dom_intel = (
        dom_intel_raw.get("details")
        if isinstance(dom_intel_raw.get("details"), dict)
        else dom_intel_raw
    )
    tls_wrap = obs.get("tls", {})
    tls_info = tls_wrap.get("tls", {}) if isinstance(tls_wrap, dict) else {}
    asn_geo_list = dns.get("asn_geo") if isinstance(dns.get("asn_geo"), list) else []
    asn_first = asn_geo_list[0] if asn_geo_list and isinstance(asn_geo_list[0], dict) else {}
    asn_info = dns.get("asn", {}) if isinstance(dns.get("asn"), dict) else asn_first

    created_raw = (
        rdap.get("registration_date")
        or rdap.get("created")
        or rdap.get("created_at")
        or dom_intel.get("created_at")
    )
    exp_raw = rdap.get("expiration_date") or rdap.get("expires_at") or dom_intel.get("expires_at")
    status_raw = rdap.get("status")
    domain_status = [str(s) for s in status_raw] if isinstance(status_raw, list) else []

    lookalike_engine = LookalikeEngine()
    lookalike_matches = lookalike_engine.check_domain(result.domain)
    top_lookalike = lookalike_matches[0] if lookalike_matches else None
    matched_brand_category = (
        next(
            (
                w.category
                for w in lookalike_engine.watchlist
                if w.brand == top_lookalike.target_brand
            ),
            None,
        )
        if top_lookalike is not None
        else None
    )
    hist_ips: list[str] = []
    for o in result.observations:
        if o["observation_type"] in ("threat_intel", "domain_intel", "historical_dns"):
            payload = o.get("payload") or {}
            if isinstance(payload.get("historical_ips"), list):
                hist_ips.extend(str(ip) for ip in payload["historical_ips"] if ip)

    ips = list(records.get("A", []) or dns.get("ips", []) or dom_intel.get("ips", []))
    ns_list = list(
        records.get("NS", []) or rdap.get("nameservers", []) or dom_intel.get("nameservers", [])
    )
    mx_list = list(records.get("MX", []) or dom_intel.get("mx_records", []))
    enr = EnrichmentOutcome(
        result.domain,
        ips=ips,
        historical_ips=sorted(set(hist_ips)),
        nameservers=ns_list,
        mx_records=mx_list,
        cdn_providers=[str(dns["cdn_waf"])] if dns.get("cdn_waf") else [],
        cert_sans=list(tls_wrap.get("ct_names", []) or []),
        registrant_pattern=(
            str(rdap.get("registrant_pattern") or rdap.get("registrant_org") or "") or None
        ),
        created_at=str(created_raw) if created_raw else None,
        expiration_date=str(exp_raw) if exp_raw else None,
        domain_status=domain_status,
        registrar_abuse_email=(
            str(rdap.get("abuse_contact") or dom_intel.get("registrar_abuse_email") or "") or None
        ),
        whois_privacy_or_unavailable=not bool(created_raw),
        lookalike_checked=True,
        is_lookalike=bool(lookalike_matches),
        matched_brand=top_lookalike.target_brand if top_lookalike else None,
        brand_category=matched_brand_category,
        hosting_provider=str(
            asn_info.get("org")
            or dns.get("hosting_provider")
            or dom_intel.get("hosting_provider")
            or ""
        ),
        hosting_asn=str(
            asn_info.get("asn") or dns.get("hosting_asn") or dom_intel.get("hosting_asn") or ""
        ),
        registrar=str(rdap.get("registrar") or dom_intel.get("registrar") or ""),
        tls_issuer=str(tls_info.get("issuer") or dom_intel.get("tls_issuer") or ""),
        tls_valid_until=(
            str(tls_info.get("not_after") or dom_intel.get("tls_valid_until") or "") or None
        ),
        tls_fingerprint=str(tls_info.get("sha256") or ""),
        dns_records={str(k): list(v) for k, v in records.items() if isinstance(v, list)},
        dns_checked="dns" in obs or "domain_intel" in obs,
        rdap_checked="rdap" in obs or "domain_intel" in obs,
        tls_checked="tls" in obs or "domain_intel" in obs,
    )
    ti_obs = [
        o
        for o in result.observations
        if o["observation_type"] in ("threat_intel", "blacklist")
        and o.get("source") != "ti:mock_domain_intel"
    ]

    def _ti_details(o: dict[str, Any]) -> dict[str, Any]:
        p = dict(o.get("payload") or {})
        raw_det = p.get("details")
        det: dict[str, Any] = raw_det if isinstance(raw_det, dict) else {}
        return {**det, **p}

    hits = [
        str(_ti_details(o).get("source") or o["source"])
        for o in ti_obs
        if _ti_details(o).get("matched")
    ]
    states = [
        str(_ti_details(o).get("blacklist_state") or "").strip().lower()
        for o in ti_obs
        if _ti_details(o).get("blacklist_state")
    ]
    explicit_not_found = any(
        _ti_details(o).get("blacklist_state") == "not_found"
        or (
            not _ti_details(o).get("matched")
            and not _ti_details(o).get("error")
            and not _ti_details(o).get("stub")
            and _ti_details(o).get("blacklist_state") != "unknown"
            and o.get("source") not in ("mock_blacklist", "ti:mock_blacklist")
        )
        for o in ti_obs
    )
    if "confirmed_blacklisted" in states:
        bl_status = "confirmed_blacklisted"
    elif "reported" in states:
        bl_status = "reported"
    elif "suspected" in states:
        bl_status = "suspected"
    elif "unknown" in states and not hits:
        bl_status = "unknown"
    elif hits and not states:
        bl_status = "reported"
    elif explicit_not_found:
        bl_status = "not_found"
    else:
        bl_status = "unknown"
    return enr, ThreatIntelOutcome(
        checked=bool(ti_obs),
        matched=bool(hits),
        sources=hits,
        blacklist_status=bl_status,
    )


async def previous_signals(session: AsyncSession, ind: Indicator) -> list[IndicatorSignalBundle]:
    rows = await session.execute(
        text("""SELECT DISTINCT ON (o.indicator_id) o.signals
        FROM workflow_operation o JOIN indicator i ON i.id=o.indicator_id
        WHERE i.unit=:unit AND i.district=:district AND i.id<>:id AND o.signals IS NOT NULL
        ORDER BY o.indicator_id,o.created_at DESC"""),
        dict(unit=ind.unit, district=ind.district, id=ind.id),
    )
    return [IndicatorSignalBundle.model_validate(v) for v in rows.scalars()]


async def persist_graph(
    session: AsyncSession, ind: Indicator, signals: IndicatorSignalBundle
) -> UUID:
    # Serialize graph changes within a scope, including concurrent initial captures.
    await session.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:scope,0))"),
        dict(scope=f"{ind.unit}/{ind.district}"),
    )
    bundles = sorted([signals, *await previous_signals(session, ind)], key=lambda b: b.indicator_id)
    report = extract_infrastructure_edges(bundles)
    await session.execute(
        text("""INSERT INTO graph_suppression(unit,district,suppressed_cdn_ip_edges)
        VALUES (:unit,:district,:count)
        ON CONFLICT(unit,district) DO UPDATE SET
        suppressed_cdn_ip_edges=excluded.suppressed_cdn_ip_edges,evaluated_at=now()"""),
        {"unit": ind.unit, "district": ind.district, "count": report.suppressed_cdn_ip_edges},
    )
    graph = compute_incremental_clusters(bundles, list(report.edges))
    # Retire generated edges absent from current evidence, including newly suppressed shared IPs.
    bundle_ids = [UUID(b.indicator_id) for b in bundles]
    persisted = (
        await session.scalars(
            select(Edge).where(
                Edge.src_indicator_id.in_(bundle_ids), Edge.dst_indicator_id.in_(bundle_ids)
            )
        )
    ).all()
    current_ids = set()
    for candidate in report.edges:
        src, dst = sorted((candidate.src_indicator_id, candidate.dst_indicator_id))
        current_ids.add(uuid5(UUID(src), f"{dst}:{candidate.edge_type}"))
    stale = []
    for row in persisted:
        src, dst = sorted((str(row.src_indicator_id), str(row.dst_indicator_id)))
        generated = uuid5(UUID(src), f"{dst}:{row.edge_type}")
        if row.id == generated and row.id not in current_ids:
            stale.append(row.id)
    if stale:
        await session.execute(delete(Edge).where(Edge.id.in_(stale)))
    for group in graph.clusters:
        cid = UUID(group.cluster_id)
        await session.merge(
            Cluster(
                id=cid,
                label=group.label,
                size=group.size,
                unit=ind.unit,
                district=ind.district,
                primary_category=group.primary_category,
            )
        )
        await session.flush()
        await session.execute(
            update(Indicator)
            .where(Indicator.id.in_([UUID(x) for x in group.member_ids]))
            .values(cluster_id=cid)
        )
    for edge in report.edges:
        src, dst = sorted([edge.src_indicator_id, edge.dst_indicator_id])
        await session.merge(
            Edge(
                id=uuid5(UUID(src), f"{dst}:{edge.edge_type}"),
                src_indicator_id=UUID(src),
                dst_indicator_id=UUID(dst),
                edge_type=edge.edge_type.value,
                strength=edge.strength.value,
                weight=edge.weight,
                evidence_ref=edge.evidence,
                cluster_id=UUID(graph.indicator_cluster_map[src]),
            )
        )
    return UUID(graph.indicator_cluster_map[str(ind.id)])


class DurableActivities:
    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        bridge: DurableBridge,
        llm_client: Any = None,
    ) -> None:
        self.sessions = sessions
        self.bridge = bridge
        self.llm_client = llm_client

    async def _attempt(self, operation_id: str) -> None:
        info = activity.info()
        if info.workflow_id != f"indicator-{operation_id}":
            raise ValueError("Invalid operation")
        # Persist separately so failed activity transactions cannot erase retry history.
        async with self.sessions.begin() as session:
            await session.execute(
                text("""INSERT INTO workflow_event
                (operation_id,stage,status,attempt) VALUES (:id,:stage,:status,:attempt)"""),
                {
                    "id": UUID(operation_id),
                    "stage": info.activity_type,
                    "attempt": info.attempt,
                    "status": "retry" if info.attempt > 1 else "started",
                },
            )

    @activity.defn
    async def acquire_verified(self, inp: IndicatorWorkflowInput) -> None:
        async with self.sessions() as session:
            # A Temporal start can be polled before the dispatcher commits.
            state = await session.scalar(
                text("""SELECT state FROM workflow_operation
                WHERE id=:id AND indicator_id=:iid FOR UPDATE"""),
                dict(id=UUID(inp.operation_id), iid=UUID(inp.indicator_id)),
            )
            if state != "running":
                raise ValueError("inactive operation")
            ind = await session.get(Indicator, UUID(inp.indicator_id))
            if not ind or ind.is_whitelisted or ind.indicator_type not in ("url", "domain"):
                raise ValueError("blocked indicator")
            expected = ("https://" if ind.indicator_type == "domain" else "") + ind.canonical_value
            if (
                inp.url_or_value != expected
                or activity.info().workflow_id != f"indicator-{inp.operation_id}"
            ):
                raise ValueError("invalid target")
        if not inp.operation_id:
            raise ValueError("Missing operation")
        await self._attempt(inp.operation_id)
        await asyncio.gather(
            self.bridge.collect(inp.indicator_id, inp.url_or_value, inp.egress_profile),
            self.bridge.enrich(inp.indicator_id, urlsplit(inp.url_or_value).hostname or ""),
        )

    @activity.defn
    async def persist_verified(self, inp: IndicatorWorkflowInput) -> str:
        if not inp.operation_id:
            raise ValueError("Missing operation")
        await self._attempt(inp.operation_id)
        oid = UUID(inp.operation_id)
        async with self.sessions() as session:
            rows = (
                await session.execute(
                    text("SELECT * FROM enclave_job WHERE operation_id=:oid"), dict(oid=oid)
                )
            ).mappings()
            jobs = {j.subject: j for j in rows}
            ind = await session.get(Indicator, UUID(inp.indicator_id))
        if ind is None or ind.is_whitelisted:
            raise ValueError("Indicator unavailable")
        job = jobs["collect.result"]
        result = CollectResult.model_validate(job.result)
        info = EnrichResult.model_validate(jobs["enrich.result"].result)
        enr, ti = enrichment(info)
        capture_failed = not result.success or result.failure_code is not None
        manifest: CaptureManifest | None = None
        size = 0
        if result.manifest_uri and result.manifest_sha256:
            manifest, size = await asyncio.to_thread(
                verify_capture,
                self.bridge.store,
                result,
                job.signer,
                require_dom=not capture_failed,
            )
            cap = await asyncio.to_thread(hydrate, self.bridge.store, manifest, result)
        elif capture_failed:
            cap = CaptureOutcome(
                False,
                result.final_url or str(result.url),
                result.http_status,
                failure_code=str(result.failure_code or "F01_UNAVAILABLE"),
                title=str(result.title or ""),
                page_flags=result.page_flags,
            )
        else:
            raise ValueError("Missing manifest on successful capture")

        # Stateless per-capture calculation. Authoritative records live in PostgreSQL.
        dyn_engine = RiskScoringEngine()
        async with self.sessions() as session:
            cfg_row = (
                await session.execute(
                    select(ConfigVersion)
                    .where(ConfigVersion.config_type.in_(("ruleset", "rulesets")))
                    .order_by(ConfigVersion.published_at.desc())
                    .limit(1)
                )
            ).scalar_one_or_none()
            if cfg_row is not None and isinstance(cfg_row.payload, dict):
                yaml_txt = cfg_row.payload.get("yaml_content")
                if isinstance(yaml_txt, str) and yaml_txt.strip():
                    dyn_engine = RiskScoringEngine(parse_ruleset_yaml(yaml_txt))
        calc = CoreWorkflowActivities(
            enclave_bridge=self.bridge,
            classification_llm=self.llm_client,
            scoring_engine=dyn_engine,
        )
        async with self.sessions() as session:
            calc.state.bundles = {b.indicator_id: b for b in await previous_signals(session, ind)}
            prior_snaps = (
                await session.execute(
                    text(
                        """SELECT snapshot FROM workflow_operation
                        WHERE indicator_id=:iid AND snapshot IS NOT NULL
                        ORDER BY created_at ASC"""
                    ),
                    {"iid": ind.id},
                )
            ).scalars()
            hist_payment_obs = [
                list(s.get("payment_ids") or [])
                for s in prior_snaps
                if isinstance(s, dict) and s.get("payment_ids")
            ]
        unauth_gw = False
        unauth_gw_src: str | None = None
        for obs in info.observations:
            if obs.get("observation_type") in ("threat_intel", "blacklist"):
                p = obs.get("payload") or {}
                raw_det = p.get("details")
                det: dict[str, Any] = raw_det if isinstance(raw_det, dict) else {}
                if p.get("confirmed_unauthorised_gateway") is True or (
                    det.get("confirmed_unauthorised_gateway") is True
                ):
                    src = str(p.get("source") or det.get("source") or obs.get("source") or "")
                    if src.strip():
                        unauth_gw = True
                        unauth_gw_src = src.strip()
                        break
        if capture_failed:
            from trace_worker_core.workflows.models import ContentKitOutcome, PaymentOutcome

            pay = PaymentOutcome()
            cnt = ContentKitOutcome()
        else:
            # Sequence content/kit extraction BEFORE payment intel so P03/P04/P14/P15 receive
            # grounded claimed entity, category, and historical payment observations.
            cnt = await calc.analyze_content_kit_activity(inp, cap)
            brand_cat = str(cnt.scoring_context.get("claimed_brand_category") or "")
            claimed_cat = {
                "government": "govt_scheme_impersonation",
                "bank": "kyc_banking_phishing",
            }.get(brand_cat, brand_cat or None)
            pay = await calc.run_payment_analysis(
                inp,
                cap,
                claimed_entity=cnt.claimed_entity,
                claimed_category=claimed_cat,
                historical_payment_observations=hist_payment_obs or None,
                confirmed_unauthorised_gateway=unauth_gw,
                confirmed_unauthorised_gateway_source=unauth_gw_src,
            )
        # Gather authorized redacted complaint narrative & grounded DB graph/payment signals.
        # Victim PII fields are NEVER read or forwarded to the classifier.
        complaint_summary = ""
        graph_ctx: dict[str, Any] = {
            "infra_graph_checked": False,
            "linked_blacklisted_domains": 0,
            "linked_malicious_infra": False,
            "cohosted_suspicious_count": 0,
            "prior_ncrp_complaints": 0,
            "prior_internal_reports": 1
            if ind.registry_status in ("previously_reported", "blacklisted")
            else 0,
            "prior_takedown": ind.registry_status == "previously_actioned",
            "reused_payment_id_count": 0,
        }
        async with self.sessions() as session:
            nar_rows = (
                await session.execute(
                    text(
                        """SELECT DISTINCT c.id, c.narrative_redacted
                        FROM mention m
                        JOIN complaint c ON c.id = m.complaint_id
                        WHERE m.indicator_id = :iid
                          AND m.is_victim_pii = false
                          AND m.mention_role <> 'victim'
                          AND c.unit = :unit
                          AND c.district = :district
                        ORDER BY c.id
                        LIMIT 5"""
                    ),
                    {"iid": ind.id, "unit": ind.unit, "district": ind.district},
                )
            ).all()
            if nar_rows:
                complaint_summary = " | ".join(str(r[1])[:400] for r in nar_rows if r[1])[:1500]
            prior_cnt = await session.scalar(
                text(
                    """SELECT COUNT(DISTINCT m.complaint_id)
                    FROM mention m
                    WHERE m.indicator_id = :iid
                      AND m.is_victim_pii = false
                      AND m.mention_role <> 'victim'"""
                ),
                {"iid": ind.id},
            )
            graph_ctx["prior_ncrp_complaints"] = int(prior_cnt or 0)

            neighbor_rows = (
                await session.execute(
                    text(
                        """SELECT e.edge_type, e.strength, i2.id, i2.registry_status,
                                  i2.blacklist_status
                        FROM edge e
                        JOIN indicator i2
                          ON i2.id = CASE
                            WHEN e.src_indicator_id = :iid THEN e.dst_indicator_id
                            ELSE e.src_indicator_id
                          END
                        WHERE (e.src_indicator_id = :iid OR e.dst_indicator_id = :iid)
                          AND i2.unit = :unit
                          AND i2.district = :district"""
                    ),
                    {"iid": ind.id, "unit": ind.unit, "district": ind.district},
                )
            ).all()
            if neighbor_rows:
                graph_ctx["infra_graph_checked"] = True
                bl_neighbors = {
                    r[2]
                    for r in neighbor_rows
                    if r[3] == "blacklisted" or r[4] == "confirmed_blacklisted"
                }
                graph_ctx["linked_blacklisted_domains"] = len(bl_neighbors)
                graph_ctx["linked_malicious_infra"] = any(
                    r[1] == "exact" and r[2] in bl_neighbors for r in neighbor_rows
                )
                graph_ctx["cohosted_suspicious_count"] = len(
                    {r[2] for r in neighbor_rows if r[0] == "shared_ip"}
                )

            current_pay_ids = set(pay.vpas + pay.merchant_ids + pay.bank_accounts)
            if current_pay_ids and calc.state.bundles:
                reused_ids = sum(
                    1
                    for b in calc.state.bundles.values()
                    if (set(b.vpas) | set(b.gateway_merchant_ids)) & current_pay_ids
                )
                graph_ctx["reused_payment_id_count"] = reused_ids

        classification = await calc.run_classification(
            inp,
            cap,
            pay,
            cnt,
            ti,
            enr=enr,
            reg=RegistryResolution(
                inp.indicator_id,
                ind.canonical_value,
                ind.registry_status,
                ind.is_whitelisted,
                ind.complaint_count,
            ),
            complaint_narrative_summary=complaint_summary,
            graph_context=graph_ctx,
        )
        reg = RegistryResolution(
            inp.indicator_id,
            ind.canonical_value,
            ind.registry_status,
            ind.is_whitelisted,
            ind.complaint_count,
        )
        score = await calc.run_scoring(
            reg,
            enr,
            ti,
            pay,
            cnt,
            capture_failed=capture_failed,
            graph_context=graph_ctx,
        )
        frozen_raw = os.environ.get("TRACE_FROZEN_CLOCK_UTC", "").strip()
        if frozen_raw:
            try:
                _ref = datetime.fromisoformat(frozen_raw.replace("Z", "+00:00"))
            except ValueError:
                _ref = datetime.now(UTC)
        else:
            _ref = datetime.now(UTC)
        breakdown = calc.scoring_engine.score(score.input_snapshot, reference_time=_ref)
        capture_uuid = (
            manifest.capture_id if manifest is not None else uuid5(result.job_id, "failed-capture")
        )

        cert_refs = list(
            dict.fromkeys(
                [
                    *enr.cert_sans,
                    *([f"tls_sha256:{enr.tls_fingerprint}"] if enr.tls_fingerprint else []),
                ]
            )
        )
        signals = IndicatorSignalBundle(
            indicator_id=inp.indicator_id,
            canonical_value=ind.canonical_value,
            indicator_type=ind.indicator_type,
            primary_category=classification.primary_category,
            ips=enr.ips,
            historical_ips=enr.historical_ips,
            nameservers=enr.nameservers,
            cdn_providers=enr.cdn_providers,
            cert_fingerprints_or_sans=cert_refs,
            registrant_pattern=enr.registrant_pattern,
            gateway_merchant_ids=pay.merchant_ids,
            vpas=pay.vpas,
            redirect_targets=cap.redirect_targets,
            page_references=cap.page_references,
            favicon_mmh3=cnt.favicon_mmh3,
            dom_simhash=cnt.dom_simhash,
            screenshot_phash=cnt.screenshot_phash,
            text_embedding=cnt.text_embedding,
            evidence_ids=cap.evidence_ids,
        )
        dom_sha = (
            next((a.sha256 for a in manifest.artefacts if a.artifact_type == "dom_html"), "")
            if manifest is not None
            else ""
        )
        mon_snap = MonitorSnapshot(
            indicator_id=str(ind.id),
            domain=enr.domain,
            captured_at=(
                datetime.fromisoformat(manifest.captured_at_utc)
                if manifest is not None
                else datetime.now(UTC)
            ),
            ips=sorted(enr.ips),
            dns_records=enr.dns_records,
            hosting_provider=enr.hosting_provider,
            registrar=enr.registrar,
            tls_fingerprint=enr.tls_fingerprint,
            content_sha256=dom_sha,
            payment_gateways=list(pay.scoring_context.get("gateways", [])),
            payment_ids=sorted(
                set(pay.vpas + pay.bank_accounts + pay.crypto_addresses + pay.merchant_ids)
            ),
            related_domains=sorted(set(cap.redirect_targets + cap.page_references)),
            blacklist_status=ti.blacklist_status,
            http_status=result.http_status,
            available=not capture_failed,
            favicon_mmh3=cnt.favicon_mmh3,
            dom_simhash=cnt.dom_simhash,
        )
        snapshot = mon_snap.model_dump(mode="json")

        async with self.sessions.begin() as session:
            op = (
                (
                    await session.execute(
                        text("SELECT * FROM workflow_operation WHERE id=:id FOR UPDATE"),
                        dict(id=oid),
                    )
                )
                .mappings()
                .one()
            )
            if op.capture_id:
                return str(op.state)
            if op.state != "running" or op.indicator_id != ind.id:
                raise ValueError("closed operation")
            session.add(
                Capture(
                    id=capture_uuid,
                    job_id=result.job_id,
                    indicator_id=ind.id,
                    target_url=manifest.target_url if manifest else str(result.url),
                    final_url=manifest.final_url if manifest else result.final_url,
                    http_status=result.http_status,
                    failure_code=str(result.failure_code) if result.failure_code else None,
                    failure_detail=result.failure_detail,
                    title=str(result.title or result.page_flags.get("title") or "") or None,
                    redirect_chain=list(result.redirect_chain),
                    page_flags=dict(result.page_flags),
                    captured_at=(
                        datetime.fromisoformat(manifest.captured_at_utc)
                        if manifest
                        else datetime.now(UTC)
                    ),
                )
            )
            await session.flush()
            if manifest is not None:
                for entry in manifest.artefacts:
                    session.add(
                        Artifact(
                            capture_id=capture_uuid,
                            artifact_type=entry.artifact_type,
                            sha256=entry.sha256,
                            storage_uri=entry.storage_key,
                            size_bytes=entry.size_bytes,
                            quarantine_status="clean"
                            if entry.artifact_type.startswith(
                                (
                                    "screenshot",
                                    "dom_html",
                                    "visible_text",
                                    "har",
                                    "warc",
                                    "favicon",
                                    "qr_",
                                    "ocr_",
                                )
                            )
                            else "pending",
                        )
                    )
                session.add(
                    Artifact(
                        capture_id=capture_uuid,
                        artifact_type="manifest",
                        sha256=str(result.manifest_sha256),
                        storage_uri=str(result.manifest_uri),
                        size_bytes=size,
                        ed25519_sig_hex=manifest.signature_hex,
                        quarantine_status="clean",
                    )
                )
            for obs in info.observations:
                session.add(
                    Observation(
                        indicator_id=ind.id,
                        source=obs["source"],
                        observation_type=obs["observation_type"],
                        payload=obs["payload"],
                    )
                )
            if ti.blacklist_status != "unknown":
                ind.blacklist_status = ti.blacklist_status
                if ti.blacklist_status == "confirmed_blacklisted" and not ind.is_whitelisted:
                    ind.registry_status = RegistryStatus.BLACKLISTED.value
            cid = await persist_graph(session, ind, signals)
            assessment_id = None
            state = "review"
            if op.monitor_id:
                state = "completed"
                monitor = await session.get(MonitorJob, op.monitor_id, with_for_update=True)
                if monitor is None:
                    raise ValueError("Missing monitor")
                previous = (
                    (
                        await session.execute(
                            text("""SELECT snapshot,capture_id FROM workflow_operation
                   WHERE indicator_id=:iid AND snapshot IS NOT NULL
                   ORDER BY created_at DESC LIMIT 1"""),
                            dict(iid=ind.id),
                        )
                    )
                    .mappings()
                    .first()
                )
                if (
                    previous
                    and isinstance(previous.snapshot, dict)
                    and "domain" in previous.snapshot
                ):
                    prev_snap = MonitorSnapshot.model_validate(previous.snapshot)
                    diff_outcome = compute_monitor_diff(
                        prev_snap,
                        mon_snap,
                        actioned=(ind.registry_status == RegistryStatus.PREVIOUSLY_ACTIONED.value),
                    )
                    if diff_outcome.changed_dimensions:
                        top_sev = "medium"
                        if any(a.severity == "critical" for a in diff_outcome.mandated_alerts):
                            top_sev = "critical"
                        elif (
                            any(a.severity == "high" for a in diff_outcome.mandated_alerts)
                            or "payment_identifiers" in diff_outcome.changed_dimensions
                        ):
                            top_sev = "high"
                        # Deduplicate replayed observations (identical diffs -> 0 duplicates).
                        latest_alert = (
                            (
                                await session.execute(
                                    select(Alert)
                                    .where(
                                        Alert.monitor_job_id == monitor.id,
                                        Alert.indicator_id == ind.id,
                                    )
                                    .order_by(Alert.created_at.desc())
                                    .limit(1)
                                )
                            )
                            .scalars()
                            .first()
                        )
                        is_dup_alert = False
                        if latest_alert is not None and isinstance(latest_alert.details, dict):
                            prev_cap_ref = latest_alert.details.get("previous_capture")
                            prev_diff_ref = latest_alert.details.get("diff")
                            if prev_cap_ref == str(previous.capture_id) and (
                                latest_alert.details.get("capture") == str(capture_uuid)
                                or prev_diff_ref == diff_outcome.diff
                            ):
                                is_dup_alert = True
                        if not is_dup_alert:
                            primary_dim = diff_outcome.changed_dimensions[0]
                            primary_diff = diff_outcome.diff.get(primary_dim, {})
                            session.add(
                                Alert(
                                    id=oid,
                                    monitor_job_id=monitor.id,
                                    indicator_id=ind.id,
                                    title=(
                                        diff_outcome.mandated_alerts[0].title
                                        if diff_outcome.mandated_alerts
                                        else "Monitored evidence changed"
                                    ),
                                    severity=top_sev,
                                    details=dict(
                                        changed_dimensions=list(diff_outcome.changed_dimensions),
                                        unavailable_dimensions=list(
                                            diff_outcome.unavailable_dimensions
                                        ),
                                        suppressed_dimensions=list(
                                            diff_outcome.suppressed_dimensions
                                        ),
                                        old_value=primary_diff.get("old_value"),
                                        new_value=primary_diff.get("new_value"),
                                        source=primary_diff.get("source"),
                                        timestamp=primary_diff.get("timestamp"),
                                        diff=diff_outcome.diff,
                                        previous_capture=str(previous.capture_id),
                                        capture=str(capture_uuid),
                                        pending_reassessment=True,
                                        reassessment_required_since=datetime.now(UTC).isoformat(),
                                    ),
                                )
                            )
                        existing_reassess = await session.scalar(
                            text(
                                """SELECT 1 FROM workflow_operation
                                WHERE indicator_id=:iid AND monitor_id IS NULL
                                AND state IN ('queued','running','review','signalling','finalizing')
                                LIMIT 1"""
                            ),
                            dict(iid=ind.id),
                        )
                        if not existing_reassess:
                            await session.execute(
                                text(
                                    """INSERT INTO workflow_operation
                                    (id,logical_key,indicator_id,provenance,profile)
                                    VALUES (
                                        gen_random_uuid(),:lkey,:iid,'monitor_reassess','in-mobile'
                                    )
                                    ON CONFLICT (logical_key) DO NOTHING"""
                                ),
                                dict(lkey=f"reassess:{oid}", iid=ind.id),
                            )
                elif previous and isinstance(previous.snapshot, dict):
                    delta = {
                        k: {"old": previous.snapshot.get(k), "new": v}
                        for k, v in snapshot.items()
                        if previous.snapshot.get(k) != v
                    }
                    if delta:
                        session.add(
                            Alert(
                                id=oid,
                                monitor_job_id=monitor.id,
                                indicator_id=ind.id,
                                title="Monitored evidence changed",
                                severity="high" if "payment_ids" in delta else "medium",
                                details=dict(
                                    diff=delta,
                                    previous_capture=str(previous.capture_id),
                                    capture=str(capture_uuid),
                                ),
                            )
                        )
                monitor.last_run_at = datetime.now(UTC)
                monitor.next_run_at = monitor.last_run_at + timedelta(
                    seconds=tier_schedule_for_level(monitor.tier)[2]
                )
            else:
                assessment_id = oid
                rationale = {
                    **asdict(score),
                    "classification": asdict(classification),
                    "payment": breakdown.payment.model_dump(mode="json"),
                    "overall": breakdown.overall.model_dump(mode="json"),
                    "capture_id": str(capture_uuid),
                    "capture_failure": str(result.failure_code) if result.failure_code else None,
                    "failure_detail": result.failure_detail,
                    "evidence_analysis": {
                        "qr_decoded": bool(pay.scoring_context.get("qr_decoded")),
                        "ocr_detected": bool(pay.scoring_context.get("ocr_detected")),
                        "qr_payloads": list(pay.scoring_context.get("qr_payloads") or []),
                        "ocr_text_excerpt": pay.scoring_context.get("ocr_text_excerpt"),
                    },
                    "operation_id": str(oid),
                }
                session.add(
                    Assessment(
                        id=oid,
                        indicator_id=ind.id,
                        capture_id=capture_uuid,
                        cluster_id=cid,
                        unit=ind.unit,
                        district=ind.district,
                        ruleset_version=score.ruleset_version,
                        fraud_category=classification.primary_category,
                        risk_score=score.overall_percentage,
                        rationale=rationale,
                    )
                )
            await session.flush()
            await session.execute(
                text("""UPDATE workflow_operation SET state=:state,capture_id=:cap,
              signals=CAST(:signals AS jsonb),snapshot=CAST(:snapshot AS jsonb),assessment_id=:aid
              WHERE id=:id"""),
                dict(
                    state=state,
                    cap=capture_uuid,
                    signals=signals.model_dump_json(),
                    snapshot=json.dumps(snapshot),
                    aid=assessment_id,
                    id=oid,
                ),
            )
            return state

    @activity.defn
    async def finish_review(
        self, inp: IndicatorWorkflowInput, signal: HumanVerificationSignal
    ) -> str:
        if not inp.operation_id:
            raise ValueError("Missing operation")
        await self._attempt(inp.operation_id)
        oid = UUID(inp.operation_id)
        async with self.sessions.begin() as session:
            op = (
                (
                    await session.execute(
                        text("SELECT * FROM workflow_operation WHERE id=:id FOR UPDATE"),
                        dict(id=oid),
                    )
                )
                .mappings()
                .one()
            )
            if op.state == "completed":
                return str(op.decision["decision"])
            if op.decision != asdict(signal) or op.state != "finalizing":
                raise ValueError("Verification does not match persisted decision")
            assessment = await session.get(Assessment, op.assessment_id)
            if assessment is None:
                raise ValueError("Missing assessment")
            if (
                assessment.verified_by != signal.verifier_id
                or assessment.verification_status != signal.decision
            ):
                raise ValueError("Review changed after dispatch")
            if signal.decision == "confirmed":
                ind_row = await session.get(Indicator, op.indicator_id, with_for_update=True)
                if ind_row is not None and ind_row.registry_status not in (
                    RegistryStatus.BLACKLISTED.value,
                    RegistryStatus.PREVIOUSLY_ACTIONED.value,
                    RegistryStatus.WHITELISTED_BENIGN.value,
                ):
                    ind_row.registry_status = RegistryStatus.UNDER_MONITORING.value
                tier, cron, seconds = tier_schedule_for_level(assessment.rationale["final_level"])
                await session.merge(
                    MonitorJob(
                        id=uuid5(op.indicator_id, "monitor"),
                        indicator_id=op.indicator_id,
                        tier=tier,
                        cadence_cron=cron,
                        enabled=True,
                        next_run_at=datetime.now(UTC) + timedelta(seconds=seconds),
                    )
                )
            elif signal.decision == "benign_false_positive":
                await session.execute(
                    update(MonitorJob)
                    .where(MonitorJob.indicator_id == op.indicator_id)
                    .values(enabled=False)
                )
            await session.execute(
                text("UPDATE workflow_operation SET state='completed' WHERE id=:id"), dict(id=oid)
            )
            return signal.decision

    @activity.defn
    async def mark_failed(self, oid: str, stage: str) -> None:
        async with self.sessions.begin() as session:
            if stage == "acquire_verified":
                await session.execute(
                    text("""UPDATE enclave_job SET error_code='result_timeout'
                  WHERE operation_id=:id AND received_at IS NULL"""),
                    dict(id=UUID(oid)),
                )
            await session.execute(
                text("""UPDATE workflow_operation SET state='failed',error_code=:stage
                WHERE id=:id AND state NOT IN ('completed','review')"""),
                dict(id=UUID(oid), stage=stage),
            )
