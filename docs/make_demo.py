#!/usr/bin/env python3
"""Regenerate docs/demo.svg from a real run of the triage script.

    python3 docs/make_demo.py

Standard library only. The SVG shows exactly what the command prints.
"""
import os
import subprocess
import sys
from xml.sax.saxutils import escape

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CMD = ["scripts/phish_triage.py", "examples/phish-sample.eml"]
RED, AMBER, MUTED2, GREEN, BLUE = "#ff7b72", "#e3b341", "#8b949e", "#56d364", "#79c0ff"
FG, MUTED, BG, BAR = "#e6edf3", "#8b949e", "#0d1117", "#161b22"
CHAR_W, LINE_H, PAD, FONT = 8.1, 20, 18, 13.5
WRAP = 104


def colour_for(line):
    s = line.strip()
    if s.startswith("VERDICT:"):
        return RED if "likely phishing" in s else (AMBER if "suspicious" in s else GREEN)
    if s.startswith("[!]"):
        return RED
    if s.startswith("[*]"):
        return AMBER
    if s.startswith("[.]"):
        return MUTED2
    if s.endswith(":") or s in ("Signals:", "IOCs (defanged):"):
        return BLUE
    return None


def wrap(line):
    out, indent = [], "      "
    while len(line) > WRAP:
        cut = line.rfind(" ", 0, WRAP)
        cut = cut if cut > 24 else WRAP
        out.append(line[:cut])
        line = indent + line[cut:].lstrip()
    out.append(line)
    return out


def main():
    rows = [("$ python3 " + " ".join(CMD), None, True)]
    res = subprocess.run([sys.executable] + CMD, cwd=ROOT, capture_output=True, text=True)
    for raw in res.stdout.rstrip("\n").split("\n"):
        col = colour_for(raw)
        for i, piece in enumerate(wrap(raw)):
            rows.append((piece, col if i == 0 else None, False))

    width = int(PAD * 2 + CHAR_W * max(len(r[0]) for r in rows))
    top = 44
    height = top + LINE_H * len(rows) + PAD
    out = [
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" role="img" '
        'aria-label="phish_triage.py scoring a sample phishing email: verdict, signals and defanged IOCs">' % (width, height, width),
        '<rect width="100%%" height="100%%" rx="10" fill="%s"/>' % BG,
        '<rect width="100%%" height="32" rx="10" fill="%s"/><rect y="20" width="100%%" height="12" fill="%s"/>' % (BAR, BAR),
        '<circle cx="20" cy="16" r="6" fill="#ff5f56"/><circle cx="40" cy="16" r="6" fill="#ffbd2e"/><circle cx="60" cy="16" r="6" fill="#27c93f"/>',
        '<g font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,\'Liberation Mono\',monospace" font-size="%g" xml:space="preserve">' % FONT,
    ]
    for i, (text, col, prompt) in enumerate(rows):
        y = top + LINE_H * i + FONT
        if prompt:
            out.append('<text x="%d" y="%d" fill="%s" font-weight="bold">%s</text>' % (PAD, y, FG, escape(text)))
        elif col:
            bold = ' font-weight="bold"' if text.strip().startswith("VERDICT:") else ""
            out.append('<text x="%d" y="%d" fill="%s"%s>%s</text>' % (PAD, y, col, bold, escape(text)))
        elif text:
            out.append('<text x="%d" y="%d" fill="%s">%s</text>' % (PAD, y, FG, escape(text)))
    out.append("</g></svg>")
    path = os.path.join(ROOT, "docs", "demo.svg")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(out) + "\n")
    print("wrote %s (%d rows, %dx%d)" % (os.path.relpath(path, ROOT), len(rows), width, height))


if __name__ == "__main__":
    main()
