"""Cross-artifact provenance graph built from Volatility plugin tables.

Nodes
    ``proc:<pid>``           a process (pslist / pstree / psscan)
    ``net:<ip>``             a remote endpoint (netscan / netstat / sockstat) *or* an IP quoted in a command line
    ``file:<path>``          an executable/script path in a user-writable location quoted in a command line

Edges are typed and directed; every edge is stored in both directions with different transmission weights
(see ``EDGE_WEIGHTS``) because suspicion flows differently down the process tree than up it.

The graph is the substrate of ChainRank (``chainrank.py``); it has no Qt or Volatility dependency.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, Iterator, List, Optional, Tuple

from ..results import ResultTable, get

SPAWN, CONNECT, REFERENCE = "spawn", "connect", "reference"

# (forward, backward) transmission weight of a suspicion signal along an edge of each type.
#   spawn      parent -> child  : a hostile parent taints what it launches (strong);
#              child -> parent  : a hostile child says less about its parent (weak).
#   connect    process <-> endpoint : symmetric, an IP is only as bad as the processes talking to it.
#   reference  process <-> IOC quoted in its command line (IP / dropped file): symmetric.
EDGE_WEIGHTS: Dict[str, Tuple[float, float]] = {
    SPAWN: (0.55, 0.25),
    CONNECT: (0.50, 0.50),
    REFERENCE: (0.50, 0.50),
}

_IP_RX = re.compile(r"(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})(?![\d.])")
_FILE_RX = re.compile(
    r"([A-Za-z]:\\(?:users\\public|programdata|users\\[^\\\s\"']+\\appdata\\[^\\\s\"']+|windows\\temp)"
    r"\\[^\s\"']+\.(?:exe|dll|bat|ps1|vbs|js|scr|hta))|((?:/tmp|/dev/shm|/var/tmp)/[^\s\"']+)", re.I)


@dataclass
class Node:
    id: str
    kind: str  # proc | net | file
    label: str
    pid: Optional[int] = None
    created: Optional[datetime] = None
    exited: bool = False


@dataclass
class Edge:
    src: str
    dst: str
    kind: str
    weight: float  # raw transmission weight src -> dst (before hub damping)


@dataclass
class ProvenanceGraph:
    nodes: Dict[str, Node] = field(default_factory=dict)
    out: Dict[str, List[Edge]] = field(default_factory=dict)
    inn: Dict[str, List[Edge]] = field(default_factory=dict)

    def add_node(self, node: Node) -> Node:
        return self.nodes.setdefault(node.id, node)

    def add_edge(self, a: str, b: str, kind: str) -> None:
        """Add the typed pair a->b / b->a (no duplicates, no self loops)."""
        if a == b or a not in self.nodes or b not in self.nodes:
            return
        fw, bw = EDGE_WEIGHTS[kind]
        for s, d, w in ((a, b, fw), (b, a, bw)):
            if any(e.dst == d and e.kind == kind for e in self.out.get(s, [])):
                continue
            e = Edge(s, d, kind, w)
            self.out.setdefault(s, []).append(e)
            self.inn.setdefault(d, []).append(e)

    def edges(self) -> Iterator[Edge]:
        for lst in self.out.values():
            yield from lst

    def neighbours(self, nid: str) -> List[str]:
        return sorted({e.dst for e in self.out.get(nid, [])})

    def stats(self) -> Dict[str, int]:
        kinds: Dict[str, int] = {}
        for n in self.nodes.values():
            kinds[n.kind] = kinds.get(n.kind, 0) + 1
        return {"nodes": len(self.nodes), "edges": sum(len(v) for v in self.out.values()) // 2, **kinds}


def proc_id(pid: int) -> str:
    return f"proc:{pid}"


def _parse_time(v) -> Optional[datetime]:
    if not v:
        return None
    s = str(v).strip().replace("Z", "+00:00")
    try:
        d = datetime.fromisoformat(s)
    except ValueError:
        return None
    return d.replace(tzinfo=None) if d.tzinfo else d


def _to_int(v) -> Optional[int]:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _public_ip(addr: str) -> Optional[str]:
    try:
        ip = ipaddress.ip_address(addr.strip("[]"))
    except ValueError:
        return None
    return str(ip) if ip.is_global and not ip.is_multicast else None


def _tables(ctx: Dict[str, ResultTable], suffix: str) -> Iterator[ResultTable]:
    for name, t in ctx.items():
        if name.lower().split(".")[-1] == suffix:
            yield t


def build_graph(results: Dict[str, ResultTable]) -> ProvenanceGraph:
    """Assemble the provenance graph from whatever plugin tables are available (missing ones are fine)."""
    g = ProvenanceGraph()

    # --- processes (earlier plugin wins, mirrors findings._collect_processes) ---
    ppids: Dict[int, int] = {}
    for suffix in ("pslist", "pstree", "psscan"):
        for t in _tables(results, suffix):
            for row in t.rows:
                pid = _to_int(get(row, "PID", "Pid"))
                if pid is None or proc_id(pid) in g.nodes:
                    continue
                name = str(get(row, "ImageFileName", "Name", "COMM", "Process") or "")
                g.add_node(Node(proc_id(pid), "proc", f"{name} ({pid})", pid,
                                _parse_time(get(row, "CreateTime", "Created", "Create Time")),
                                bool(get(row, "ExitTime", "Exit Time"))))
                ppid = _to_int(get(row, "PPID"))
                if ppid is not None:
                    ppids[pid] = ppid
    for pid, ppid in ppids.items():
        if proc_id(ppid) in g.nodes:
            g.add_edge(proc_id(ppid), proc_id(pid), SPAWN)

    def ensure_proc(pid: Optional[int], name: str = "") -> Optional[str]:
        if pid is None:
            return None
        nid = proc_id(pid)
        if nid not in g.nodes:  # a plugin saw a process the process listings did not
            g.add_node(Node(nid, "proc", f"{name or '?'} ({pid})", pid))
        return nid

    # --- network endpoints ---
    for suffix in ("netscan", "netstat", "sockstat"):
        for t in _tables(results, suffix):
            for row in t.rows:
                ip = _public_ip(str(get(row, "ForeignAddr", "Destination Addr", default="") or ""))
                pid = _to_int(get(row, "PID"))
                if not ip or pid is None:
                    continue
                pnode = ensure_proc(pid, str(get(row, "Owner", "Process Name", default="") or ""))
                g.add_node(Node(f"net:{ip}", "net", ip))
                g.add_edge(pnode, f"net:{ip}", CONNECT)

    # --- IOCs quoted in command lines / shell history ---
    for suffix, cols in (("cmdline", ("Args",)), ("bash", ("Command",)), ("psaux", ("ARGS",)), ("pstree", ("Cmd",))):
        for t in _tables(results, suffix):
            for row in t.rows:
                text = " ".join(str(get(row, c, default="") or "") for c in cols)
                pid = _to_int(get(row, "PID", "Pid"))
                if not text.strip() or pid is None:
                    continue
                pnode = ensure_proc(pid, str(get(row, "Process", "ImageFileName", "Name", "COMM", default="") or ""))
                for m in _IP_RX.findall(text):
                    ip = _public_ip(m)
                    if ip:
                        g.add_node(Node(f"net:{ip}", "net", ip))
                        g.add_edge(pnode, f"net:{ip}", REFERENCE)
                for m in _FILE_RX.finditer(text):
                    path = (m.group(1) or m.group(2)).lower()
                    g.add_node(Node(f"file:{path}", "file", path))
                    g.add_edge(pnode, f"file:{path}", REFERENCE)
    return g
