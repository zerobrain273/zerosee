"""Deterministic, self-contained SVG for the synthetic release history."""
from html import escape

COLORS = {"PASS": "#65dcb0", "FAIL": "#ff856e", "UNKNOWN": "#f0c775"}
COLUMNS = (34, 96, 358, 478, 670, 867)


def render(rows):
    height = 172 + 48 * len(rows)
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 940 {height}" '
             'font-family="DejaVu Sans Mono,monospace" font-size="19" fill="#e9eef2">',
             '<title>zerosee · synthetic release history</title>',
             '<rect width="100%" height="100%" fill="#11171d"/>']

    def label(x, y, value, color="#e9eef2", size=19):
        parts.append(f'<text x="{x}" y="{y}" fill="{color}" font-size="{size}">{escape(value)}</text>')

    muted = "#a0b0bf"
    label(32, 44, "zerosee", "#65dcb0", 26)
    label(182, 44, "GET /login", size=23)
    label(670, 43, "SYNTHETIC REPLAY", muted, 16)
    for x, name in zip(COLUMNS, ("#", "RELEASE", "HTTP", "SESSION", "RESULT", "EXIT")):
        label(x, 92, name, muted, 16)
    for i, row in enumerate(rows):
        y = 110 + i * 48
        parts.append(f'<path d="M32 {y}H908" stroke="#303b44"/>')
        for j, (x, value) in enumerate(zip(COLUMNS, row)):
            label(x, y + 32, value, COLORS.get(value, muted if j == 0 else "#e9eef2"))
    label(34, height - 19, "S = Secure     H = HttpOnly     / = another Set-Cookie", muted, 16)
    return "\n".join(parts + ["</svg>", ""])
