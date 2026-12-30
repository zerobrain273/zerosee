"""Static HTML presentation of release decisions. No scripts or external assets."""
from collections import Counter
from html import escape
from pathlib import Path


def render(series, digest, entries, changes, synthetic=False):
    css = Path(__file__).with_name("release.css").read_text(encoding="utf-8")
    counts = Counter(entry.verdict for entry in entries)
    latest = entries[-1]
    mode = "Synthetic replay" if synthetic else "Local journal"
    col = "Scenario · HTTP · flags" if synthetic else "Recorded (UTC)"
    note = ("S = Secure &nbsp; H = HttpOnly &nbsp; / = another Set-Cookie. Synthetic inputs only."
            if synthetic else "Exit codes supplied by the caller. Ordered by insertion time.")
    stats = "".join(f'<div class="{status}"><strong>{counts[status]}</strong>{status}</div>'
                    for status in ("PASS", "FAIL", "UNKNOWN"))
    strip = []
    rows = []
    for index, (entry, change) in enumerate(zip(entries, changes), 1):
        verdict = escape(entry.verdict)
        build = escape(entry.build)
        strip.append(f'<a href="#r{index}" class="{verdict}" title="{build} · {verdict}">'
                     f'<span>{index:02}</span></a>')
        rows.append(f"""<tr id="r{index}"><td>{index:02}</td><th scope="row">{build}</th>
            <td><b class="{verdict}">{verdict}</b></td><td>{escape(change)}</td>
            <td>{escape(entry.detail or entry.recorded)}</td></tr>""")
    return f"""<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'">
<title>zerosee · {escape(series)} · Release history</title><style>{css}</style>
<body><main><header><strong><i aria-hidden="true"></i>zerosee</strong><small>{mode}</small></header>
<section><div><small>Cookie policy / {escape(series)}</small><h1>Release history</h1></div>
<aside>{stats}</aside></section>
<article><div>Latest &nbsp; {escape(latest.build)} &nbsp; <b class="{escape(latest.verdict)}">{escape(latest.verdict)}</b>
 &nbsp; {escape(changes[-1])}</div><nav aria-label="Jump to a release">{''.join(strip)}</nav></article>
<div class="table"><table><thead><tr><th>#</th><th>Build</th><th>Decision</th><th>Change</th><th>{col}</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table></div>
<p>{note}<br>UNKNOWN preserves the previous confirmed decision for comparison.</p>
<footer>Policy SHA-256 &nbsp; {escape(digest)}</footer></main></body></html>"""
