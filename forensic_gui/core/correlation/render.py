"""HTML rendering of ChainRank output (shared by the Findings page and the exported report)."""

from __future__ import annotations

from html import escape
from typing import Callable

from .chainrank import Correlation


def chains_html(corr: Correlation, tr: Callable[..., str]) -> str:
    if corr is None or not corr.campaigns:
        return f"<p>{escape(tr('chains.none'))}</p>"
    out = []
    for c in corr.campaigns:
        cons = tr("chains.na") if c.consistency is None else f"{c.consistency:.0%}"
        out.append(f"<h3>{escape(tr('chains.campaign'))} #{c.id} &mdash; {escape(tr('chains.score'))} {c.score:.2f}</h3>")
        out.append(f"<p><b>{escape(tr('chains.tactics'))}:</b> "
                   f"{' &rarr; '.join(escape(t) for t in c.tactics) if c.tactics else escape(tr('chains.na'))}"
                   f" &nbsp; <b>{escape(tr('chains.consistency'))}:</b> {cons}</p>")
        out.append("<table border=1 cellspacing=0 cellpadding=4 style='border-collapse:collapse;width:100%'><tr>"
                   + "".join(f"<th>{escape(tr(k))}</th>" for k in
                             ("chains.process", "chains.prior", "chains.final", "chains.rules", "chains.created"))
                   + "</tr>")
        for m in c.members:
            out.append(f"<tr><td>{escape(m.label)}</td><td>{m.prior:.2f}</td><td>{m.score:.2f}</td>"
                       f"<td>{escape(', '.join(m.rules))}</td><td>{escape(m.created or '')}</td></tr>")
        out.append("</table>")
        if c.infrastructure:
            out.append(f"<p><b>{escape(tr('chains.shared'))}:</b> "
                       + escape(", ".join(i.label for i in c.infrastructure)) + "</p>")
        if c.links:
            out.append(f"<p><b>{escape(tr('chains.links'))}:</b><br>"
                       + "<br>".join(f"<code>{escape(a)} &rarr; {escape(b)}</code> ({escape(k)})"
                                     for a, b, k in c.links) + "</p>")
        if c.pivots:
            out.append(f"<p><b>{escape(tr('chains.pivots'))}:</b> "
                       + escape(", ".join(f"{p.label} [{p.score:.2f}]" for p in c.pivots)) + "</p>")
    return "".join(out)
