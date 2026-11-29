"""MITRE ATT&CK technique -> tactic mapping used to order evidence along the kill chain.

Only the techniques emitted by ``core.findings`` need to be listed. Lookup is by longest prefix, so a
sub-technique (``T1059.001``) falls back to its parent (``T1059``). Each technique gets ONE primary tactic
(many techniques belong to several); this is a deliberate simplification documented in ``docs/chainrank.md``.
"""

from __future__ import annotations

from typing import Optional

# Canonical left-to-right order of the ATT&CK enterprise tactics.
TACTIC_ORDER = [
    "initial-access", "execution", "persistence", "privilege-escalation", "defense-evasion",
    "credential-access", "discovery", "lateral-movement", "collection", "command-and-control",
    "exfiltration", "impact",
]
STAGE = {t: i for i, t in enumerate(TACTIC_ORDER)}

TECHNIQUE_TACTIC = {
    "T1189": "initial-access",
    "T1059": "execution", "T1204": "execution", "T1047": "execution", "T1106": "execution",
    "T1055": "defense-evasion", "T1036": "defense-evasion", "T1014": "defense-evasion",
    "T1218": "defense-evasion", "T1562": "defense-evasion", "T1070": "defense-evasion",
    "T1003": "credential-access", "T1556": "credential-access",
    "T1105": "command-and-control", "T1071": "command-and-control", "T1571": "command-and-control",
    "T1490": "impact",
}


def tactic_of(technique: str) -> Optional[str]:
    """Primary tactic of a technique id such as ``T1059.001`` (None when unknown)."""
    t = (technique or "").strip().upper()
    while t:
        if t in TECHNIQUE_TACTIC:
            return TECHNIQUE_TACTIC[t]
        if "." not in t:
            return None
        t = t.rsplit(".", 1)[0]
    return None
