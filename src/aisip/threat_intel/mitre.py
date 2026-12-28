"""Defensive MITRE ATT&CK tactic and technique mapping utilities."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from enum import Enum
from typing import Any, Iterable, Sequence


class AttackTactic(str, Enum):
    """High-level ATT&CK Enterprise tactics used for alert categorization."""

    INITIAL_ACCESS = "initial-access"
    EXECUTION = "execution"
    PERSISTENCE = "persistence"
    PRIVILEGE_ESCALATION = "privilege-escalation"
    DEFENSE_EVASION = "defense-evasion"
    CREDENTIAL_ACCESS = "credential-access"
    DISCOVERY = "discovery"
    LATERAL_MOVEMENT = "lateral-movement"
    COLLECTION = "collection"
    EXFILTRATION = "exfiltration"
    COMMAND_AND_CONTROL = "command-and-control"
    IMPACT = "impact"


@dataclass(frozen=True, slots=True)
class TechniqueEntry:
    """Metadata for a single parent ATT&CK technique."""

    technique_id: str
    name: str
    tactic: AttackTactic
    keywords: tuple[str, ...]
    description: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize the technique entry to a dictionary."""
        return {
            "technique_id": self.technique_id,
            "name": self.name,
            "tactic": self.tactic.value,
            "description": self.description,
        }


@dataclass(frozen=True, slots=True)
class MappingResult:
    """Result linking a security signal or alert label to a technique."""

    signal: str
    technique: TechniqueEntry
    confidence: float
    matched_terms: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the mapping result to a dictionary."""
        return {
            "signal": self.signal,
            "technique_id": self.technique.technique_id,
            "technique_name": self.technique.name,
            "tactic": self.technique.tactic.value,
            "confidence": round(self.confidence, 3),
            "matched_terms": list(self.matched_terms),
        }


@dataclass(frozen=True, slots=True)
class TacticCoverage:
    """Aggregated mapping counts per tactic for reporting and gap analysis."""

    counts_by_tactic: dict[str, int]
    unique_techniques: tuple[str, ...]
    uncovered_tactics: tuple[str, ...]


DEFAULT_TECHNIQUE_CATALOG: tuple[TechniqueEntry, ...] = (
    TechniqueEntry(
        technique_id="T1078",
        name="Valid Accounts",
        tactic=AttackTactic.INITIAL_ACCESS,
        keywords=("valid account", "impossible travel", "anomalous login", "credential misuse"),
        description="Abuse of legitimate credentials to gain or maintain access.",
    ),
    TechniqueEntry(
        technique_id="T1110",
        name="Brute Force",
        tactic=AttackTactic.CREDENTIAL_ACCESS,
        keywords=("brute force", "password spray", "credential stuffing", "repeated failure"),
        description="Repeated authentication attempts to discover valid credentials.",
    ),
    TechniqueEntry(
        technique_id="T1059",
        name="Command and Scripting Interpreter",
        tactic=AttackTactic.EXECUTION,
        keywords=("script execution", "shell command", "encoded command", "interpreter"),
        description="Execution of commands via system shells or scripting engines.",
    ),
    TechniqueEntry(
        technique_id="T1098",
        name="Account Manipulation",
        tactic=AttackTactic.PERSISTENCE,
        keywords=("role change", "policy modified", "key added", "account manipulation"),
        description="Modification of account permissions or credentials to retain access.",
    ),
    TechniqueEntry(
        technique_id="T1562",
        name="Impair Defenses",
        tactic=AttackTactic.DEFENSE_EVASION,
        keywords=("logging disabled", "audit stopped", "sensor tampered", "alert muted"),
        description="Disabling or weakening security monitoring and logging controls.",
    ),
    TechniqueEntry(
        technique_id="T1046",
        name="Network Service Discovery",
        tactic=AttackTactic.DISCOVERY,
        keywords=("port scan", "service sweep", "network scan", "host enumeration"),
        description="Scanning internal or external networks to enumerate active services.",
    ),
    TechniqueEntry(
        technique_id="T1021",
        name="Remote Services",
        tactic=AttackTactic.LATERAL_MOVEMENT,
        keywords=("lateral ssh", "remote desktop", "remote service", "east west"),
        description="Movement between hosts using legitimate remote administration protocols.",
    ),
    TechniqueEntry(
        technique_id="T1041",
        name="Exfiltration Over C2 Channel",
        tactic=AttackTactic.EXFILTRATION,
        keywords=("exfiltration", "large egress", "bulk upload", "data transfer spike"),
        description="Unauthorized outbound transfer of sensitive data.",
    ),
    TechniqueEntry(
        technique_id="T1071",
        name="Application Layer Protocol",
        tactic=AttackTactic.COMMAND_AND_CONTROL,
        keywords=("beaconing", "dns tunnel", "periodic callback", "c2 channel"),
        description="Control traffic carried over standard application protocols.",
    ),
    TechniqueEntry(
        technique_id="T1486",
        name="Data Encrypted for Impact",
        tactic=AttackTactic.IMPACT,
        keywords=("ransomware", "mass encryption", "file tamper spike", "service disruption"),
        description="Destructive encryption or disruption affecting system availability.",
    ),
)


class MitreMapper:
    """Map normalized alert descriptions or rule labels to ATT&CK techniques."""

    def __init__(self, catalog: Sequence[TechniqueEntry] | None = None) -> None:
        self._catalog: list[TechniqueEntry] = list(catalog if catalog is not None else DEFAULT_TECHNIQUE_CATALOG)
        self._by_id: dict[str, TechniqueEntry] = {entry.technique_id.upper(): entry for entry in self._catalog}

    def get(self, technique_id: str) -> TechniqueEntry | None:
        """Look up a technique entry by its canonical ID."""
        return self._by_id.get(technique_id.strip().upper())

    def register(self, entry: TechniqueEntry) -> None:
        """Add or replace a technique entry in the mapper catalog."""
        key = entry.technique_id.upper()
        self._by_id[key] = entry
        self._catalog = list(self._by_id.values())

    def map_signal(self, signal: str, *, max_results: int = 3) -> list[MappingResult]:
        """Match a free-text alert signal to the highest-confidence techniques."""
        normalized = " ".join(signal.lower().replace("_", " ").replace("-", " ").split())
        if not normalized:
            return []

        results: list[MappingResult] = []
        for entry in self._catalog:
            matched = tuple(term for term in entry.keywords if term in normalized)
            if not matched:
                continue
            confidence = min(0.95, 0.55 + 0.15 * len(matched))
            results.append(
                MappingResult(
                    signal=signal,
                    technique=entry,
                    confidence=confidence,
                    matched_terms=matched,
                )
            )
        results.sort(key=lambda item: (-item.confidence, item.technique.technique_id))
        return results[: max(1, max_results)]

    def summarize_coverage(self, mappings: Iterable[MappingResult]) -> TacticCoverage:
        """Compute tactic frequency and identify uncovered tactics."""
        counts: Counter[str] = Counter()
        techniques: set[str] = set()
        for mapping in mappings:
            counts[mapping.technique.tactic.value] += 1
            techniques.add(mapping.technique.technique_id)

        uncovered = tuple(tactic.value for tactic in AttackTactic if tactic.value not in counts)
        return TacticCoverage(
            counts_by_tactic=dict(counts),
            unique_techniques=tuple(sorted(techniques)),
            uncovered_tactics=uncovered,
        )
