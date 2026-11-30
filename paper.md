---
title: 'Forensic Studio 2.0: A Graphical Workbench and Cross-Artifact Attack-Chain Correlation for Volatility 3'
tags:
  - Python
  - memory forensics
  - Volatility 3
  - digital forensics
  - incident response
  - MITRE ATT&CK
authors:
  - name: Ameer Rasim
    affiliation: 1
affiliations:
 - name: Independent Security Researcher, Iraq
   index: 1
date: 30 November 2026
bibliography: paper.bib
---

# Summary

Forensic Studio 2.0 is an open-source graphical workbench built on the Volatility 3 memory forensics framework [@volatility3]. It guides an examiner from raw memory image ingestion to a final report without command-line syntax: case and evidence management with cryptographic hashing, a catalogue of about 100 curated plugins with a sequential job queue, sortable result tables and process trees, rule-based findings mapped to MITRE ATT&CK [@mitre_attack], an append-only audit log, and bilingual (English and Arabic, right-to-left) HTML reports. Version 2.1 adds *ChainRank*, a standalone module that joins findings from different plugins into a provenance graph and ranks the resulting attack chains.

# Statement of need

Volatility 3 is a widely used open-source framework for memory forensics, but its command-line interface has a steep learning curve and each plugin reports in isolation. During an incident, an examiner must run many plugins, keep a record of every step for chain of custody, and manually connect evidence across their outputs: a document that spawned PowerShell, a memory region injected into another process, and a network connection from that process to an address that a third process quotes on its command line. Existing rule-based triage scores each artifact separately, so a chain of individually weak signals can be missed and a noisy single signal can be over-weighted. Forensic Studio targets investigators, incident responders and educators, in particular those without access to commercial suites or who need Arabic-language reporting.

# State of the field

Volatility 3 [@volatility3] is the analysis engine and exposes plugins through a command line and a library API. Graphical front ends exist: Volatility Workbench [@volworkbench] is a closed-source Windows application, and VolWeb [@volweb] is an open-source web platform for collaborative analysis. MemProcFS [@memprocfs] exposes memory as a virtual file system. To our knowledge none of these combine, in one offline desktop tool, a chain-of-custody audit trail, MITRE ATT&CK-mapped findings with per-rule verification notes, Arabic right-to-left reports, and graph-based correlation of evidence across plugins. We built a separate application rather than contributing to these projects because the workflow (offline, single examiner, bilingual reporting) and the correlation layer operate above the plugin API and do not map onto an upstream plugin.

# Software design

Forensic Studio is a Python application with a Qt-independent engine (`forensic_gui/core`) and a PySide6 interface (`forensic_gui/ui`), so the engine can be tested and reused without a display.

1. **Case and evidence management.** Case metadata, streaming MD5/SHA-1/SHA-256 hashing with progress and cancel, OS detection. The image is only read.
2. **Analysis and job queue.** Curated plugin catalogue with bilingual descriptions, presets, and a non-blocking sequential queue that runs Volatility as a subprocess and parses its JSON renderer output.
3. **Findings.** Heuristic rules (injected code, masquerading names, wrong parentage, encoded PowerShell, hidden processes, hooks and others) each mapped to a MITRE ATT&CK technique and shipped with a false-positive note. Findings are leads for the examiner, not verdicts.
4. **ChainRank correlation.** The findings are re-scored on a provenance graph (module `forensic_gui/core/correlation`, no Qt or Volatility dependency):
    - *Graph.* Nodes are processes (pslist, pstree, psscan), remote endpoints (netscan, netstat, sockstat) and IP addresses or dropped-file paths quoted in command lines (cmdline, bash). Typed edges are `spawn`, `connect` and `reference`; spawn edges carry a stronger weight from parent to child than the reverse. A netscan row and a command-line quote of the same address resolve to the same node, which is the cross-artifact join.
    - *Seeding.* Each finding contributes evidence of strength set by its severity; several findings on one process combine by noisy-OR.
    - *Propagation.* Suspicion spreads by noisy-OR message passing in which the message a node sends to a neighbour excludes what that neighbour told it (echo suppression), and edge weights are divided by the square root of the source node's out-degree (hub damping), so that a service host with many children does not taint them. Messages grow monotonically and are bounded by one, so the iteration converges; on tree-shaped provenance the result is exact and on graphs with cycles it is the usual loopy approximation. Each node keeps its strongest contributor, giving a path that explains the score.
    - *Chains.* Connected components of nodes above a threshold form campaigns. Each is reported with its score, the ATT&CK tactics it spans, a *tactic-order consistency* value (the share of comparable process pairs whose creation-time order agrees with the kill-chain order of their earliest tactics), and *pivot leads*, which are processes with no detection of their own that are linked to the chain.
5. **Reporting and integrity.** Self-contained HTML report (including the chains), append-only audit log, results saved in the case folder.

# Research impact statement

Forensic Studio has been released publicly (v2.0.0 to v2.1.0) with continuous integration, documentation, and 37 automated tests covering the engine, the report generator, bilingual strings and an offscreen end-to-end GUI test with a simulated Volatility. The ChainRank unit tests check the algorithmic properties claimed above: reconstruction of a chain and its time order, surfacing of pivot leads, convergence and boundedness of scores, hub damping, absence of echo inflation for an isolated finding, and robustness to sparse input.

We do not yet have a quantitative evaluation. The edge weights, severity weights and threshold in ChainRank are expert defaults and are not calibrated. Planned work is to compare ChainRank with a flat severity ranking on public memory images with published solutions (rank of the true malicious processes, false positives in the top-k) and to report an ablation of hub damping, echo suppression and each edge type. Evidence of use by third parties is not yet available and will be reported when it exists.

# AI usage disclosure

Generative AI tools (Claude, Anthropic) were used for English language editing of this manuscript and the documentation and, for the ChainRank module (`forensic_gui/core/correlation`) and its tests, for design discussion and for generating code. The author reviewed that code, ran the test suite, and takes responsibility for it. [AUTHOR: state here, truthfully, whether AI tools were also used for other parts of the software.]

# Acknowledgements

We acknowledge the Volatility Foundation for developing and maintaining Volatility 3, which is the analytical engine behind Forensic Studio.

# References
