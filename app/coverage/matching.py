"""Coverage matching contracts.

The matching engine will compare Lansweeper baseline assets against normalized
tool assets and emit auditable match evidence.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from sqlalchemy.orm import Session

from app.models import CoverageResult, CoverageToolMatch, NormalizedAsset


@dataclass(slots=True)
class MatchEvidence:
    matched: bool
    confidence: str = ""
    matched_on: str = ""
    matched_asset_id: str = ""
    match_type: str = ""


def build_coverage_results(session: Session, coverage_run_id: int, selected_tools: list[str]) -> None:
    session.query(CoverageToolMatch).filter(
        CoverageToolMatch.coverage_result_id.in_(
            session.query(CoverageResult.id).filter(CoverageResult.coverage_run_id == coverage_run_id)
        )
    ).delete(synchronize_session=False)
    session.query(CoverageResult).filter(
        CoverageResult.coverage_run_id == coverage_run_id
    ).delete(synchronize_session=False)

    baseline = (
        session.query(NormalizedAsset)
        .filter(
            NormalizedAsset.coverage_run_id == coverage_run_id,
            NormalizedAsset.source_name == "lansweeper",
        )
        .all()
    )
    tool_assets = {
        tool: session.query(NormalizedAsset)
        .filter(
            NormalizedAsset.coverage_run_id == coverage_run_id,
            NormalizedAsset.source_name == tool,
        )
        .all()
        for tool in selected_tools
        if tool != "lansweeper"
    }
    indexes = {tool: _build_indexes(assets) for tool, assets in tool_assets.items()}

    for asset in baseline:
        matches: dict[str, MatchEvidence] = {}
        for tool, idx in indexes.items():
            matches[tool] = _match_asset(asset, idx)

        included_tools = [tool for tool in selected_tools if tool != "lansweeper"]
        missing = [tool for tool in included_tools if not matches.get(tool, MatchEvidence(False)).matched]
        covered_count = len(included_tools) - len(missing)
        score = round((covered_count / len(included_tools)) * 100, 2) if included_tools else 100.0

        result = CoverageResult(
            coverage_run_id=coverage_run_id,
            lansweeper_asset_id=asset.source_asset_id,
            hostname=asset.hostname,
            ip_address=asset.ip_address,
            asset_type=asset.asset_type,
            covered_by_trendmicro=bool(matches.get("trendmicro", MatchEvidence(False)).matched),
            covered_by_rapid7=bool(matches.get("rapid7", MatchEvidence(False)).matched),
            coverage_score=score,
            missing_tools=json.dumps(missing),
            match_summary=json.dumps(
                {
                    tool: {
                        "matched": evidence.matched,
                        "confidence": evidence.confidence,
                        "matched_on": evidence.matched_on,
                        "matched_asset_id": evidence.matched_asset_id,
                        "match_type": evidence.match_type,
                    }
                    for tool, evidence in matches.items()
                }
            ),
        )
        session.add(result)
        session.flush()
        for tool, evidence in matches.items():
            if not evidence.matched:
                continue
            session.add(
                CoverageToolMatch(
                    coverage_result_id=result.id,
                    tool_name=tool,
                    matched_asset_id=evidence.matched_asset_id,
                    match_type=evidence.match_type,
                    confidence=evidence.confidence,
                    matched_on=evidence.matched_on,
                )
            )
    session.commit()


def _build_indexes(assets: list[NormalizedAsset]) -> dict[str, dict[str, NormalizedAsset]]:
    indexes = {
        "serial": {},
        "fqdn": {},
        "hostname": {},
        "ip": {},
        "mac": {},
    }
    for asset in assets:
        if asset.serial_key:
            indexes["serial"].setdefault(asset.serial_key, asset)
        if asset.fqdn_key:
            indexes["fqdn"].setdefault(asset.fqdn_key, asset)
        if asset.hostname_key:
            indexes["hostname"].setdefault(asset.hostname_key, asset)
        if asset.ip_key:
            indexes["ip"].setdefault(asset.ip_key, asset)
        if asset.mac_key:
            indexes["mac"].setdefault(asset.mac_key, asset)
    return indexes


def _match_asset(asset: NormalizedAsset, indexes: dict[str, dict[str, NormalizedAsset]]) -> MatchEvidence:
    checks = [
        ("serial", asset.serial_key, "high"),
        ("fqdn", asset.fqdn_key, "high"),
        ("hostname", asset.hostname_key, "medium"),
        ("ip", asset.ip_key, "medium"),
        ("mac", asset.mac_key, "medium"),
    ]
    for matched_on, key, confidence in checks:
        if not key:
            continue
        matched = indexes[matched_on].get(key)
        if matched:
            return MatchEvidence(
                matched=True,
                confidence=confidence,
                matched_on=matched_on,
                matched_asset_id=matched.source_asset_id,
                match_type="exact",
            )
    return MatchEvidence(matched=False)
