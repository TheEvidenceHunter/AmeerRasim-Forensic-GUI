# ChainRank — cross-artifact attack-chain correlation

Standalone module (no Qt, no Volatility import). Input: parsed plugin tables + rule findings. Output: ranked
*campaigns* (attack chains) with per-process explanations.

```python
from forensic_gui.core import findings
from forensic_gui.core.correlation import correlate, Params

fs = findings.analyze(results)                 # results: {plugin_name: ResultTable}
corr = correlate(results, fs, Params(threshold=0.35))
for c in corr.campaigns:
    print(c.id, c.score, c.tactics, c.consistency, c.pids, [p.label for p in c.pivots])
```

## Why
Rule-based triage scores each artifact alone. Intrusions are chains (document → PowerShell → injected
process → C2 beacon). ChainRank joins artifacts from different plugins into one provenance graph and asks
which processes are *jointly* explained by the evidence.

## Method
1. **Graph** (`graph.py`): processes (pslist/pstree/psscan), remote endpoints (netscan/netstat/sockstat),
   IPs and dropped-file paths quoted in command lines (cmdline/bash/psaux). Typed edges: `spawn`, `connect`,
   `reference`, each with direction-dependent weights (a hostile parent taints children more than the reverse).
   A netscan row and a command-line quote of the same IP resolve to the **same node** — that is the
   cross-artifact join.
2. **Seed**: finding severity → evidence strength; several findings on one process combine by noisy-OR.
3. **Spread** (`chainrank.py: propagate`): noisy-OR message passing with *echo suppression* (a node's message
   to a neighbour excludes what that neighbour told it) and *hub damping* (`1/sqrt(out-degree)`, so
   `services.exe` with 60 children does not taint them). Converges (monotone, bounded).
4. **Explain**: each node keeps its strongest contributor → a path back to the seed evidence.
5. **Chains**: connected components of nodes above `threshold`; endpoints/files join when they bridge ≥ 2
   suspicious processes. Each chain reports noisy-OR score, ATT&CK tactics spanned, **tactic-order
   consistency** (do process creation times agree with kill-chain order of their tactics?) and **pivot leads**
   (processes with no detection of their own but linked to the chain).

## Limits (be honest in the paper)
* Weights (`EDGE_WEIGHTS`, `SEVERITY_WEIGHT`, `threshold`) are expert defaults, **not yet calibrated**.
  They must be evaluated on labelled public memory images and reported with sensitivity analysis.
* Each technique maps to one primary tactic (`tactics.py`).
* It only re-ranks/groups evidence plugins produced; it cannot find what no plugin saw.
* Loopy graphs give an approximate (not exact) posterior.

## Suggested evaluation (for the JOSS paper / README)
Compare against the flat severity ranking on public images (e.g. MemLabs, CTF/DFIR challenge images with
published solutions): rank of the true malicious processes (MRR / top-k), number of false-positive processes
in the top-k, effect of removing hub damping / echo suppression / each edge type (ablation).
