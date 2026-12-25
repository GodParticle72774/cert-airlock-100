"""CA/B Forum Ballot SC-081v3 validity and DCV reuse reduction schedule."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, timezone


@dataclass(frozen=True, kw_only=True)
class SchedulePhase:
    """Single CA/B Forum Ballot SC-081v3 enforcement phase."""

    phase_id: str
    effective_date: str
    label: str
    max_validity_days: int
    safe_ca_validity_days: int
    max_dcv_reuse_days: int
    max_ov_ev_reuse_days: int
    max_duration_hours: int


SC081_PHASES: dict[str, SchedulePhase] = {
    "baseline": SchedulePhase(
        phase_id="baseline",
        effective_date="2020-09-01",
        label="Pre-SC-081v3 Baseline (398-day max)",
        max_validity_days=398,
        safe_ca_validity_days=397,
        max_dcv_reuse_days=398,
        max_ov_ev_reuse_days=825,
        max_duration_hours=398 * 24,
    ),
    "phase_1_200d": SchedulePhase(
        phase_id="phase_1_200d",
        effective_date="2026-03-15",
        label="Phase 1: March 15, 2026 (200-day max / 200-day DCV reuse)",
        max_validity_days=200,
        safe_ca_validity_days=199,
        max_dcv_reuse_days=200,
        max_ov_ev_reuse_days=398,
        max_duration_hours=200 * 24,
    ),
    "phase_2_100d": SchedulePhase(
        phase_id="phase_2_100d",
        effective_date="2027-03-15",
        label="Phase 2: March 15, 2027 (100-day max / 100-day DCV reuse)",
        max_validity_days=100,
        safe_ca_validity_days=99,
        max_dcv_reuse_days=100,
        max_ov_ev_reuse_days=398,
        max_duration_hours=100 * 24,
    ),
    "phase_3_47d": SchedulePhase(
        phase_id="phase_3_47d",
        effective_date="2029-03-15",
        label="Phase 3: March 15, 2029 (47-day max / 10-day DCV reuse)",
        max_validity_days=47,
        safe_ca_validity_days=46,
        max_dcv_reuse_days=10,
        max_ov_ev_reuse_days=398,
        max_duration_hours=47 * 24,
    ),
}

PHASE_ORDER: tuple[str, ...] = ("baseline", "phase_1_200d", "phase_2_100d", "phase_3_47d")
DCV_10D_CLIFF_DATE = "2029-03-15"
MARCH_15_2027_CLIFF_DATE = "2027-03-15"


def parse_as_of_utc(as_of: str | datetime | date | None = None) -> datetime:
    """Normalize an optional ISO date/datetime string into a UTC-aware datetime."""
    if as_of is None:
        return datetime.now(timezone.utc)
    if isinstance(as_of, datetime):
        return as_of if as_of.tzinfo is not None else as_of.replace(tzinfo=timezone.utc)
    if isinstance(as_of, date):
        return datetime(as_of.year, as_of.month, as_of.day, tzinfo=timezone.utc)
    text = str(as_of).strip()
    if not text:
        return datetime.now(timezone.utc)
    normalized = text.replace("Z", "+00:00")
    if "T" not in normalized and " " not in normalized:
        parsed_date = date.fromisoformat(normalized)
        return datetime(parsed_date.year, parsed_date.month, parsed_date.day, tzinfo=timezone.utc)
    dt = datetime.fromisoformat(normalized)
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def get_phase(phase_id: str = "phase_2_100d") -> SchedulePhase:
    """Look up an SC-081v3 schedule phase by identifier."""
    if phase_id not in SC081_PHASES:
        raise ValueError(f"Unsupported target_phase '{phase_id}'. Expected one of {list(SC081_PHASES)}.")
    return SC081_PHASES[phase_id]


def schedule_snapshot() -> dict[str, object]:
    """Return a JSON-serializable summary of the full SC-081v3 timeline."""
    return {
        "ballot": "CA/B Forum SC-081v3",
        "primary_cliff_date": MARCH_15_2027_CLIFF_DATE,
        "dcv_10_day_cliff_date": DCV_10D_CLIFF_DATE,
        "phases": [
            {
                "phase_id": SC081_PHASES[pid].phase_id,
                "effective_date": SC081_PHASES[pid].effective_date,
                "label": SC081_PHASES[pid].label,
                "max_validity_days": SC081_PHASES[pid].max_validity_days,
                "safe_ca_validity_days": SC081_PHASES[pid].safe_ca_validity_days,
                "max_dcv_reuse_days": SC081_PHASES[pid].max_dcv_reuse_days,
                "max_ov_ev_reuse_days": SC081_PHASES[pid].max_ov_ev_reuse_days,
                "max_duration_hours": SC081_PHASES[pid].max_duration_hours,
            }
            for pid in PHASE_ORDER
        ],
    }


def evaluate_validity_against_schedule(
    validity_days: float,
    *,
    target_phase: str = "phase_2_100d",
    dcv_reuse_days: float | None = None,
    source_path: str = "inline",
) -> list[dict[str, object]]:
    """Evaluate certificate validity and DCV reuse windows against SC-081v3."""
    target = get_phase(target_phase)
    phase_47 = SC081_PHASES["phase_3_47d"]
    findings: list[dict[str, object]] = []

    if validity_days > target.max_validity_days:
        findings.append(
            {
                "rule_id": "SC081_VALIDITY_EXCEEDS_TARGET_PHASE",
                "severity": "error",
                "path": source_path,
                "target_phase": target.phase_id,
                "message": (
                    f"Certificate validity ({validity_days:.1f}d) exceeds SC-081v3 "
                    f"{target.phase_id} limit ({target.max_validity_days}d, safe CA ceiling {target.safe_ca_validity_days}d)."
                ),
            }
        )
    elif validity_days > target.safe_ca_validity_days:
        findings.append(
            {
                "rule_id": "SC081_VALIDITY_NO_CA_BUFFER",
                "severity": "warning",
                "path": source_path,
                "target_phase": target.phase_id,
                "message": (
                    f"Certificate validity ({validity_days:.1f}d) sits inside the 1-day CA buffer "
                    f"above {target.safe_ca_validity_days}d for {target.phase_id}."
                ),
            }
        )

    if target.phase_id != "phase_3_47d" and validity_days > phase_47.max_validity_days:
        findings.append(
            {
                "rule_id": "SC081_VALIDITY_EXCEEDS_47D_ROADMAP",
                "severity": "warning",
                "path": source_path,
                "target_phase": "phase_3_47d",
                "message": (
                    f"Certificate validity ({validity_days:.1f}d) exceeds the March 15, 2029 "
                    f"SC-081v3 47-day tier roadmap limit ({phase_47.max_validity_days}d)."
                ),
            }
        )

    if dcv_reuse_days is not None:
        if dcv_reuse_days > target.max_dcv_reuse_days:
            findings.append(
                {
                    "rule_id": "SC081_DCV_REUSE_EXCEEDS_TARGET_PHASE",
                    "severity": "error",
                    "path": source_path,
                    "target_phase": target.phase_id,
                    "message": (
                        f"DCV reuse window ({dcv_reuse_days:.1f}d) exceeds {target.phase_id} "
                        f"limit ({target.max_dcv_reuse_days}d)."
                    ),
                }
            )
        if dcv_reuse_days > phase_47.max_dcv_reuse_days:
            findings.append(
                {
                    "rule_id": "SC081_DCV_REUSE_EXCEEDS_10D_CLIFF",
                    "severity": "warning" if target.phase_id != "phase_3_47d" else "error",
                    "path": source_path,
                    "target_phase": "phase_3_47d",
                    "message": (
                        f"DCV reuse window ({dcv_reuse_days:.1f}d) exceeds the 10-day DCV reuse cliff "
                        f"(SC-081v3 Phase 3, March 15, 2029). Automate ACME http-01/dns-01 validation."
                    ),
                }
            )

    return findings
