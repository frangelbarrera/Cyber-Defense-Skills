"""Attack chain construction: entry -> movement -> impact.

Chain roles are DATA, not hardcoded ID lists: every technique in the
knowledge base declares ``chain_role`` (entry | movement | impact) and this
module selects candidates from the loaded KB. Roles are not free-form:
``scripts/review_knowledge.py`` derives the expected role from each
technique's tactic and state effects (#141 item 5), so identical upstream
tactics cannot split across roles and chain output stays reproducible from
data. A chain is only reported when
the model shows the full story: an entry technique gives a foothold on asset
A, a path over allowed connections reaches asset B, and an impact technique
lands on B (Loss of View / Control / Safety). Every hop cites the modeled
evidence: the entry finding, the intermediate movement techniques matched
along the path, the path assets with their service endpoints, and the
resulting impact categories.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from twin.models import DigitalTwin

if TYPE_CHECKING:  # pragma: no cover
    from engine.kb import KnowledgeBase


@dataclass(frozen=True)
class Chain:
    name: str
    entry_technique: str
    entry_assets: tuple[str, ...]
    impact_technique: str
    impact_assets: tuple[str, ...]
    path_assets: tuple[str, ...]
    movement_techniques: tuple[str, ...]
    impact_categories: tuple[str, ...]
    evidence: tuple[str, ...] = field(default_factory=tuple)

    def render_path(self, twin: DigitalTwin) -> str:
        return " -> ".join(f"{aid} [{twin.zones[twin.assets[aid].zone].kind}]" for aid in self.path_assets)


@dataclass
class _TechResult:
    """Minimal view of a simulated technique used for chain building."""

    technique_id: str
    matched_assets: tuple[str, ...]
    impact_categories: tuple[str, ...]


def _role_ids(kb: "KnowledgeBase | None", role: str) -> set[str]:
    if kb is None:  # pragma: no cover - KB always provided by the orchestrator
        return set()
    return {t.id for t in kb.techniques.values() if t.chain_role == role}


def build_chains(
    twin: DigitalTwin,
    technique_results: list,
    kb: "KnowledgeBase | None" = None,
    max_chains: int = 12,
) -> list[Chain]:
    """Assemble modeled chains from simulated technique results + twin paths.

    ``kb`` supplies the technique roles (entry/movement/impact). Passing an
    empty KB yields no chains: roles must come from the knowledge base.
    """
    entry_ids = _role_ids(kb, "entry")
    movement_ids = _role_ids(kb, "movement")
    impact_ids = _role_ids(kb, "impact")

    results = [
        _TechResult(
            technique_id=t.technique_id,
            matched_assets=t.matched_assets,
            impact_categories=t.impact_categories,
        )
        for t in technique_results
    ]
    entries = [r for r in results if r.technique_id in entry_ids]
    impacts = [r for r in results if r.technique_id in impact_ids]

    chains: list[Chain] = []
    for entry in entries:
        for impact in impacts:
            for entry_asset in entry.matched_assets:
                for impact_asset in impact.matched_assets:
                    if entry_asset == impact_asset:
                        continue
                    path = twin.asset_path_between(entry_asset, impact_asset)
                    if not path:
                        continue
                    # movement techniques matched on assets inside the path
                    movement = tuple(
                        r.technique_id
                        for r in results
                        if r.technique_id in movement_ids
                        and set(r.matched_assets) & (set(path) - {entry_asset})
                    )
                    evidence: list[str] = []
                    twin_asset = twin.assets[entry_asset]
                    evidence.append(
                        f"entry {entry.technique_id} on {entry_asset} "
                        f"({twin_asset.service_summary()})"
                    )
                    evidence.append(f"path over allowed connections: {' -> '.join(path)}")
                    for hop in path:
                        hop_asset = twin.assets[hop]
                        if hop != entry_asset:
                            primary_service = hop_asset.primary_service()
                            protocol = primary_service.protocol if primary_service is not None else None
                            evidence.append(
                                f"hop {hop} [{twin.zones[hop_asset.zone].kind}] "
                                f"reachable at {hop_asset.endpoint(protocol)}"
                            )
                    evidence.append(
                        f"impact {impact.technique_id} on {impact_asset} "
                        f"({', '.join(impact.impact_categories) or 'n/a'})"
                    )
                    if movement:
                        evidence.append(f"movement techniques matched en route: {', '.join(movement)}")
                    chains.append(
                        Chain(
                            name=f"{entry_asset} -> {impact_asset} "
                                 f"[{impact.technique_id}: "
                                 f"{', '.join(impact.impact_categories[:1]) or 'impact'}]",
                            entry_technique=entry.technique_id,
                            entry_assets=(entry_asset,),
                            impact_technique=impact.technique_id,
                            impact_assets=(impact_asset,),
                            path_assets=tuple(path),
                            movement_techniques=movement,
                            impact_categories=impact.impact_categories,
                            evidence=tuple(evidence),
                        )
                    )
                    if len(chains) >= max_chains:
                        chains.sort(key=lambda c: (-len(c.impact_categories), c.name))
                        return chains
    chains.sort(key=lambda c: (-len(c.impact_categories), c.name))
    return chains
