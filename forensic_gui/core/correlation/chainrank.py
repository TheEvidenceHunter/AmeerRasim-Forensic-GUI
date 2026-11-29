"""ChainRank - evidence propagation over a memory-forensics provenance graph.

Problem
    Rule-based triage (``core.findings``) scores every artifact in isolation. A real intrusion is a *chain*:
    a document spawns PowerShell, which injects into another process, which beacons to an IP that a second
    process also quotes on its command line. Each hop alone may be only "medium"; together they are one story.

Method (all steps deterministic, no training data)
    1. SEED   Each finding becomes evidence with strength ``s = SEVERITY_WEIGHT[sev]`` attached to its process
              node. Evidence on one node is combined with noisy-OR:  p0(v) = 1 - prod_i (1 - s_i).
    2. SPREAD Suspicion is propagated over the typed provenance graph by noisy-OR message passing,
                  p(v) = 1 - (1 - p0(v)) * prod_{u->v} (1 - tau(u->v) * m(u->v))
              where m(u->v) is u's belief *without* the echo of what v told u, and
              tau(u->v) = alpha * edge_weight / sqrt(outdeg_kind(u)) ("hub damping": a service host with 60
              children must not taint all of them). Messages grow monotonically and are bounded by 1, so the
              iteration converges; it stops when the largest change is below ``epsilon``.
    3. EXPLAIN For every node we keep the neighbour that contributes most (``argmax alpha*tau*p(u)``);
              following these pointers gives a human-readable *why-suspicious* path ending at the seed
              evidence, so a score is never an opaque number.
    4. CHAIN  Nodes with p >= ``threshold`` form candidate campaigns (connected components; an endpoint/file
              node is kept when it bridges >= 2 suspicious processes or is itself above the threshold).
              Each campaign reports its noisy-OR score, the ATT&CK tactics it spans and a
              *tactic-consistency* value: the share of comparable process pairs whose creation-time order
              agrees with the canonical kill-chain order of their earliest tactic.

Findings are leads, not verdicts: ChainRank re-ranks and groups them, it never creates evidence that no
plugin reported.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from ..findings import Finding
from ..results import ResultTable
from .graph import EDGE_WEIGHTS, Node, ProvenanceGraph, build_graph, proc_id
from .tactics import STAGE, tactic_of

SEVERITY_WEIGHT = {"critical": 0.90, "high": 0.60, "medium": 0.30, "low": 0.10, "info": 0.02}


@dataclass
class Params:
    alpha: float = 0.85       # global propagation decay
    epsilon: float = 1e-6     # convergence tolerance
    max_iter: int = 200
    threshold: float = 0.35   # minimum score for a node to join a campaign
    pivot_threshold: float = 0.12  # unflagged neighbours at or above this become "pivot leads"
    hub_damping: bool = True  # divide edge weight by sqrt(out-degree of its kind)


@dataclass(eq=False)
class NodeScore:
    id: str
    kind: str
    label: str
    pid: Optional[int]
    prior: float                    # p0: direct evidence only
    score: float                    # p : after propagation
    rules: List[str] = field(default_factory=list)       # rule ids that seeded this node
    tactics: List[str] = field(default_factory=list)     # ATT&CK tactics of those rules (kill-chain order)
    because: List[str] = field(default_factory=list)     # explanation path of node labels, seed last
    created: Optional[str] = None


@dataclass
class Campaign:
    id: int
    score: float
    members: List[NodeScore]                  # processes first, ordered by creation time then PID
    infrastructure: List[NodeScore]           # shared endpoints / dropped files
    links: List[Tuple[str, str, str]]         # (src label, dst label, edge kind) inside the campaign
    tactics: List[str]
    consistency: Optional[float]              # None when fewer than two comparable processes
    pivots: List[NodeScore] = field(default_factory=list)  # processes with NO own finding next to the campaign

    @property
    def pids(self) -> List[int]:
        return [m.pid for m in self.members if m.pid is not None]


@dataclass
class Correlation:
    campaigns: List[Campaign]
    scores: Dict[str, NodeScore]
    iterations: int
    graph_stats: Dict[str, int]
    unattached: int  # findings with no PID (cannot be placed on the graph)


# ------------------------------------------------------------------ core
def _noisy_or(ps: Iterable[float]) -> float:
    q = 1.0
    for p in ps:
        q *= 1.0 - p
    return 1.0 - q


def propagate(g: ProvenanceGraph, prior: Dict[str, float], params: Params
              ) -> Tuple[Dict[str, float], Dict[str, Optional[str]], int]:
    """Noisy-OR message passing with echo suppression. Returns (score, best_predecessor, iterations).

    One message m(u->v) per directed edge. The message u sends to v is u's belief *excluding what v itself
    told u*, so evidence cannot bounce back and forth between neighbours and inflate an isolated finding:

        Q(u)      = (1 - p0(u)) * prod_{w->u} (1 - tau(w->u) * m(w->u))        # "not suspicious" mass
        m(u->v)   = 1 - Q(u) / (1 - tau(v->u) * m(v->u))                        # leave v's own echo out
        p(v)      = 1 - Q(v)

    Messages start at 0 and can only grow (induction on the iteration count) and are bounded by 1, so the
    schedule converges. On tree-shaped provenance the result is exact; with cycles it is the usual loopy
    approximation.
    """
    deg: Dict[Tuple[str, str], int] = {}
    for e in g.edges():
        deg[(e.src, e.kind)] = deg.get((e.src, e.kind), 0) + 1

    def tau(e) -> float:
        w = e.weight
        if params.hub_damping:
            w /= math.sqrt(max(1, deg[(e.src, e.kind)]))
        return params.alpha * w

    edges = list(g.edges())
    t = {(e.src, e.dst, e.kind): tau(e) for e in edges}
    msg = {(e.src, e.dst, e.kind): 0.0 for e in edges}
    it = 0
    for it in range(1, params.max_iter + 1):
        q = {nid: 1.0 - prior.get(nid, 0.0) for nid in g.nodes}
        for e in edges:
            q[e.dst] *= 1.0 - t[(e.src, e.dst, e.kind)] * msg[(e.src, e.dst, e.kind)]
        delta = 0.0
        new = {}
        for e in edges:
            back = 1.0 - t.get((e.dst, e.src, e.kind), 0.0) * msg.get((e.dst, e.src, e.kind), 0.0)
            m = 1.0 - q[e.src] / back
            new[(e.src, e.dst, e.kind)] = m
            delta = max(delta, abs(m - msg[(e.src, e.dst, e.kind)]))
        msg = new
        if delta < params.epsilon:
            break

    q = {nid: 1.0 - prior.get(nid, 0.0) for nid in g.nodes}
    best_c: Dict[str, float] = {}
    best: Dict[str, Optional[str]] = {nid: None for nid in g.nodes}
    for e in edges:
        c = t[(e.src, e.dst, e.kind)] * msg[(e.src, e.dst, e.kind)]
        q[e.dst] *= 1.0 - c
        if c > best_c.get(e.dst, 0.0):
            best_c[e.dst], best[e.dst] = c, e.src
    for nid in g.nodes:  # a node is its own best explanation when direct evidence outweighs what it inherits
        if best[nid] is not None and best_c[nid] <= prior.get(nid, 0.0):
            best[nid] = None
    return {nid: 1.0 - q[nid] for nid in g.nodes}, best, it


def _explain(nid: str, best: Dict[str, Optional[str]], g: ProvenanceGraph, limit: int = 8) -> List[str]:
    path, seen, cur = [], set(), nid
    while cur is not None and cur not in seen and len(path) < limit:
        seen.add(cur)
        path.append(g.nodes[cur].label)
        cur = best.get(cur)
    return path


def _consistency(members: Sequence[NodeScore]) -> Optional[float]:
    """Share of comparable process pairs whose time order agrees with kill-chain order (None if < 1 pair)."""
    pts = []
    for m in members:
        stages = [STAGE[t] for t in m.tactics if t in STAGE]
        if m.created and stages:
            pts.append((m.created, min(stages)))
    agree = total = 0
    for i in range(len(pts)):
        for j in range(i + 1, len(pts)):
            (ta, sa), (tb, sb) = pts[i], pts[j]
            if ta == tb or sa == sb:
                continue
            total += 1
            agree += (ta < tb) == (sa < sb)
    return agree / total if total else None


def correlate(results: Dict[str, ResultTable], findings: Sequence[Finding],
              params: Optional[Params] = None) -> Correlation:
    """Run ChainRank. Never raises on sparse input; returns an empty result when nothing is correlated."""
    params = params or Params()
    g = build_graph(results)

    seeds: Dict[str, List[Finding]] = {}
    unattached = 0
    for f in findings:
        nid = proc_id(f.pid) if f.pid is not None else None
        if nid is None:
            unattached += 1
            continue
        if nid not in g.nodes:  # finding about a process absent from every listing
            g.add_node(Node(nid, "proc", f"{f.process or '?'} ({f.pid})", f.pid))
        seeds.setdefault(nid, []).append(f)

    prior = {nid: _noisy_or(SEVERITY_WEIGHT.get(f.severity, 0.0) for f in fs) for nid, fs in seeds.items()}
    score, best, iters = propagate(g, prior, params)

    scores: Dict[str, NodeScore] = {}
    for nid, node in g.nodes.items():
        fs = seeds.get(nid, [])
        tactics = sorted({t for f in fs if (t := tactic_of(f.mitre))}, key=lambda t: STAGE[t])
        scores[nid] = NodeScore(
            nid, node.kind, node.label, node.pid, prior.get(nid, 0.0), score[nid],
            sorted({f.rule for f in fs}), tactics, _explain(nid, best, g) if best.get(nid) else [],
            node.created.isoformat(sep=" ") if node.created else None)

    # ---- campaigns: connected components of the suspicious sub-graph
    procs_in = {nid for nid, s in scores.items() if s.kind == "proc" and s.score >= params.threshold}
    infra_in: Set[str] = set()
    for nid, s in scores.items():
        if s.kind == "proc":
            continue
        linked = {n for n in g.neighbours(nid) if n in procs_in}
        if linked and (s.score >= params.threshold or len(linked) >= 2):
            infra_in.add(nid)
    keep = procs_in | infra_in

    seen: Set[str] = set()
    comps: List[List[str]] = []
    for start in sorted(keep):
        if start in seen:
            continue
        stack, comp = [start], []
        seen.add(start)
        while stack:
            cur = stack.pop()
            comp.append(cur)
            for nb in g.neighbours(cur):
                if nb in keep and nb not in seen:
                    seen.add(nb)
                    stack.append(nb)
        comps.append(comp)

    campaigns: List[Campaign] = []
    for comp in comps:
        procs = [scores[n] for n in comp if scores[n].kind == "proc"]
        infra = [scores[n] for n in comp if scores[n].kind != "proc"]
        if not procs:
            continue
        procs.sort(key=lambda s: (s.created or "9999", s.pid if s.pid is not None else 1 << 30))
        cs = set(comp)
        links = sorted({(g.nodes[e.src].label, g.nodes[e.dst].label, e.kind)
                        for n in comp for e in g.out.get(n, [])
                        if e.dst in cs and _forward(e)})
        tactics = sorted({t for s in procs for t in s.tactics}, key=lambda t: STAGE[t])
        pivots = sorted(
            {scores[nb] for n in comp for nb in g.neighbours(n)
             if nb not in cs and scores[nb].kind == "proc" and scores[nb].prior == 0.0
             and scores[nb].score >= params.pivot_threshold},
            key=lambda s: (-s.score, s.pid if s.pid is not None else 1 << 30))
        campaigns.append(Campaign(0, _noisy_or(s.score for s in procs), procs, infra, links, tactics,
                                  _consistency(procs), pivots))
    campaigns.sort(key=lambda c: (-c.score, -len(c.tactics), c.pids[:1]))
    for i, c in enumerate(campaigns, 1):
        c.id = i
    return Correlation(campaigns, scores, iters, g.stats(), unattached)


def _forward(e) -> bool:
    """One direction per undirected pair (the strong one) so a link is listed once."""
    return e.weight == EDGE_WEIGHTS[e.kind][0] and (EDGE_WEIGHTS[e.kind][0] != EDGE_WEIGHTS[e.kind][1] or e.src < e.dst)
