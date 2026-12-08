#!/usr/bin/env python3
"""Triage a suspect email: score the phishing signals and pull out the IOCs.

Offline, standard library only. Reads a raw RFC 822 message (.eml, or headers
plus body on stdin), checks the signals a SOC analyst checks by hand, and prints
a verdict, the evidence behind it, and the indicators of compromise, defanged so
the output is safe to paste into a ticket.

Usage:
    python3 scripts/phish_triage.py suspect.eml
    python3 scripts/phish_triage.py suspect.eml --json
    cat suspect.eml | python3 scripts/phish_triage.py -

This weighs evidence; it does not make a network call and never visits a URL.
Confirm anything it flags before you act on it.
"""
import argparse
import email
import email.policy
import ipaddress
import json
import re
import sys
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from urllib.parse import urlparse

FREEMAIL = {
    "gmail.com", "googlemail.com", "yahoo.com", "ymail.com", "outlook.com",
    "hotmail.com", "live.com", "aol.com", "proton.me", "protonmail.com",
    "icloud.com", "mail.ru", "yandex.ru", "gmx.com", "zoho.com",
}
SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc",
}
BRANDS = {
    "paypal", "microsoft", "office365", "apple", "amazon", "netflix", "google",
    "facebook", "instagram", "linkedin", "docusign", "dropbox", "chase",
    "wellsfargo", "bankofamerica", "coinbase", "fedex", "ups", "usps", "dhl",
    "irs", "hmrc", "adobe",
}
DANGEROUS_EXT = {
    "exe", "scr", "com", "pif", "cpl", "js", "jse", "vbs", "vbe", "wsf", "wsh",
    "hta", "bat", "cmd", "ps1", "msi", "jar", "lnk", "iso", "img", "vhd",
    "docm", "xlsm", "pptm", "dotm", "xlam",
}
ARCHIVE_EXT = {"zip", "rar", "7z", "gz", "tar", "cab", "ace"}
LURE = [
    "verify your account", "verify your identity", "confirm your account",
    "account suspended", "account has been suspended", "unusual activity",
    "suspicious activity", "password expire", "password will expire",
    "update your payment", "payment information", "confirm your payment",
    "unauthorized", "has been locked", "action required", "final notice",
    "within 24 hours", "within 48 hours", "immediately", "wire transfer",
    "gift card", "invoice attached", "reset your password", "validate your",
    "re-activate", "limited access", "click the link below",
]
URL_RE = re.compile(r"""https?://[^\s"'<>)\]]+""", re.I)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


class _Anchors(HTMLParser):
    """Collect (href, visible text) pairs so we can spot anchor/href mismatch."""

    def __init__(self):
        super().__init__()
        self.pairs = []
        self._href = None
        self._text = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href")
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.pairs.append((self._href, "".join(self._text).strip()))
            self._href = None


def reg_domain(host):
    """A cheap effective-second-level-domain: last two labels (last three for known 2-level TLDs)."""
    if not host:
        return ""
    host = host.lower().strip(".")
    labels = host.split(".")
    two_level = {"co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "co.jp", "com.br", "co.in"}
    if len(labels) >= 3 and ".".join(labels[-2:]) in two_level:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:]) if len(labels) >= 2 else host


def defang(s):
    return s.replace("http://", "hxxp://").replace("https://", "hxxps://").replace(".", "[.]")


def host_of(url):
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


class Finding:
    __slots__ = ("severity", "signal", "evidence", "weight")

    def __init__(self, severity, signal, evidence, weight):
        self.severity = severity
        self.signal = signal
        self.evidence = evidence
        self.weight = weight

    def as_dict(self):
        return {"severity": self.severity, "signal": self.signal, "evidence": self.evidence}


def _auth_results(msg):
    """Return dict of spf/dkim/dmarc result strings (or None), from Authentication-Results."""
    out = {"spf": None, "dkim": None, "dmarc": None}
    blob = " ".join(msg.get_all("Authentication-Results", []))
    blob += " " + " ".join(msg.get_all("Received-SPF", []))
    low = blob.lower()
    for mech in out:
        m = re.search(mech + r"=(\w+)", low)
        if m:
            out[mech] = m.group(1)
    return out


def analyse(raw_bytes):
    msg = email.message_from_bytes(raw_bytes, policy=email.policy.default)
    findings = []
    iocs = {"sender_domain": None, "urls": [], "domains": set(), "ips": set(), "attachments": []}

    # --- addresses ---
    from_name, from_addr = parseaddr(msg.get("From", ""))
    from_dom = reg_domain(from_addr.split("@")[-1]) if "@" in from_addr else ""
    iocs["sender_domain"] = from_dom or None
    _, reply_addr = parseaddr(msg.get("Reply-To", ""))
    reply_dom = reg_domain(reply_addr.split("@")[-1]) if "@" in reply_addr else ""
    _, rp_addr = parseaddr(msg.get("Return-Path", ""))
    rp_dom = reg_domain(rp_addr.split("@")[-1]) if "@" in rp_addr else ""

    # --- authentication ---
    auth = _auth_results(msg)
    for mech, label in (("spf", "SPF"), ("dkim", "DKIM"), ("dmarc", "DMARC")):
        r = auth[mech]
        if r in ("fail", "softfail"):
            findings.append(Finding("high", f"{label} {r}",
                                    f"{label} authentication returned {r} for the sender", 25 if r == "fail" else 15))
        elif r in ("none", "neutral", "permerror", "temperror") and mech != "dkim":
            findings.append(Finding("medium", f"{label} {r}",
                                    f"{label} result was '{r}' (no clear pass)", 10))
    if all(auth[m] is None for m in auth):
        findings.append(Finding("low", "No authentication headers",
                                "No SPF/DKIM/DMARC results present; can't confirm the sender", 8))

    # --- from / reply-to / return-path mismatches ---
    if reply_dom and from_dom and reply_dom != from_dom:
        findings.append(Finding("high", "Reply-To differs from From",
                                f"From is @{from_dom} but replies go to @{reply_dom}", 20))
    if rp_dom and from_dom and rp_dom != from_dom:
        findings.append(Finding("medium", "Return-Path differs from From",
                                f"From @{from_dom}, envelope sender @{rp_dom}", 12))
    if from_dom in FREEMAIL and from_name:
        # a display name impersonating an org while sending from free webmail
        nm = from_name.lower()
        if any(b in nm for b in BRANDS) or any(w in nm for w in ("support", "team", "security", "service", "billing", "admin", "ceo", "payroll")):
            findings.append(Finding("high", "Org display name on free webmail",
                                    f'"{from_name}" sent from a {from_dom} address', 20))

    # --- display name contains a brand the domain doesn't match ---
    nm = (from_name or "").lower()
    for b in BRANDS:
        if b in nm and from_dom and b not in from_dom:
            findings.append(Finding("high", "Brand impersonation in display name",
                                    f'Display name mentions "{b}" but sender domain is {from_dom}', 22))
            break

    # --- sender-domain lookalikes ---
    if from_dom:
        if "xn--" in from_dom:
            findings.append(Finding("high", "Punycode sender domain",
                                    f"Sender domain {from_dom} is an internationalized (punycode) domain", 22))
        base = from_dom.split(".")[0]
        for b in BRANDS:
            if b in base and base != b and b not in FREEMAIL:
                findings.append(Finding("high", "Lookalike sender domain",
                                        f'Sender domain {from_dom} embeds the brand "{b}"', 22))
                break

    # --- subject / body lure language ---
    subject = str(msg.get("Subject", ""))
    body_text, body_html = _bodies(msg)
    hay = (subject + "\n" + body_text + "\n" + body_html).lower()
    hits = [p for p in LURE if p in hay]
    if hits:
        sev = "medium" if len(hits) < 3 else "high"
        findings.append(Finding(sev, "Urgency / lure language",
                                "Phrases: " + ", ".join(sorted(set(hits))[:6]), min(6 + 4 * len(hits), 22)))

    # --- URLs ---
    urls = []
    for m in URL_RE.finditer(body_text + "\n" + body_html):
        u = m.group(0).rstrip(".,);]")
        if u not in urls:
            urls.append(u)
    for u in urls:
        h = host_of(u)
        if not h:
            continue
        iocs["urls"].append(defang(u))
        iocs["domains"].add(h)
        bad = []
        if IPV4_RE.fullmatch(h):
            bad.append("points at a raw IP address")
        if "xn--" in h:
            bad.append("uses a punycode host")
        if "@" in u.split("://", 1)[-1].split("/", 1)[0]:
            bad.append("has an @ in the authority (credential-in-URL trick)")
        if reg_domain(h) in SHORTENERS:
            bad.append("is a link shortener (hides the real destination)")
        low = u.lower()
        if any(k in low for k in ("login", "signin", "verify", "secure", "account", "update", "confirm", "webscr", "wp-admin")):
            bad.append("path looks like a credential page")
        rd = reg_domain(h)
        base = rd.split(".")[0]
        for b in BRANDS:
            if b in base and base != b:
                bad.append(f'host embeds the brand "{b}"')
                break
        if bad:
            findings.append(Finding("high" if len(bad) > 1 else "medium", "Suspicious link",
                                    defang(u) + " — " + "; ".join(bad), min(10 + 6 * len(bad), 24)))

    # --- anchor text vs href mismatch (HTML) ---
    if body_html:
        p = _Anchors()
        try:
            p.feed(body_html)
        except Exception:
            pass
        for href, text in p.pairs:
            th = host_of(href)
            if not th:
                continue
            # does the visible text claim a different domain than the link goes to?
            claimed = IPV4_RE.sub("", text)
            m = re.search(r"\b([a-z0-9-]+\.[a-z]{2,}(?:\.[a-z]{2,})?)\b", claimed.lower())
            if m and reg_domain(m.group(1)) and reg_domain(m.group(1)) != reg_domain(th):
                findings.append(Finding("high", "Link text disguises destination",
                                        f'Link says "{m.group(1)}" but goes to {defang(th)}', 22))
                break

    # --- attachments ---
    for part in msg.walk():
        fn = part.get_filename()
        if not fn:
            continue
        name = str(fn)
        exts = name.lower().rsplit(".", 2)[1:]
        last = exts[-1] if exts else ""
        iocs["attachments"].append(name)
        if last in DANGEROUS_EXT:
            findings.append(Finding("high", "Dangerous attachment",
                                    f"{name} — executable/macro file type .{last}", 24))
        elif last in ARCHIVE_EXT:
            findings.append(Finding("medium", "Archive attachment",
                                    f"{name} — archive may hide an executable", 12))
        if len(exts) == 2 and exts[0] in ("pdf", "doc", "xls", "txt", "jpg", "png") and last in DANGEROUS_EXT | {"zip"}:
            findings.append(Finding("high", "Double extension",
                                    f"{name} — disguised with a double extension", 20))

    # --- received chain: originating IP ---
    received = msg.get_all("Received", [])
    if received:
        for ip in IPV4_RE.findall(received[-1]):
            try:
                addr = ipaddress.ip_address(ip)
                if not (addr.is_private or addr.is_loopback):
                    iocs["ips"].add(ip)
            except ValueError:
                pass

    # --- score & verdict ---
    score = min(sum(f.weight for f in findings), 100)
    highs = sum(1 for f in findings if f.severity == "high")
    if score >= 45 or highs >= 2:
        verdict = "likely phishing"
    elif score >= 20 or highs == 1:
        verdict = "suspicious - review"
    else:
        verdict = "no strong phishing signals"

    findings.sort(key=lambda f: (-{"high": 2, "medium": 1, "low": 0}[f.severity], -f.weight))
    return {
        "verdict": verdict,
        "score": score,
        "subject": subject,
        "from": msg.get("From", ""),
        "findings": [f.as_dict() for f in findings],
        "iocs": {
            "sender_domain": iocs["sender_domain"],
            "urls": iocs["urls"],
            "domains": sorted(defang(d) for d in iocs["domains"]),
            "ips": sorted(defang(ip) for ip in iocs["ips"]),
            "attachments": iocs["attachments"],
        },
    }


def _bodies(msg):
    text, html = [], []
    for part in msg.walk():
        if part.get_content_maintype() != "text":
            continue
        if part.get_filename():
            continue
        try:
            payload = part.get_content()
        except Exception:
            try:
                payload = part.get_payload(decode=True).decode("utf-8", "replace")
            except Exception:
                continue
        if part.get_content_subtype() == "html":
            html.append(payload)
        else:
            text.append(payload)
    return "\n".join(text), "\n".join(html)


def render(report):
    sev_mark = {"high": "[!]", "medium": "[*]", "low": "[.]"}
    lines = []
    lines.append(f"VERDICT: {report['verdict']}  (score {report['score']}/100)")
    lines.append(f"From:    {report['from']}")
    lines.append(f"Subject: {report['subject']}")
    lines.append("")
    if report["findings"]:
        lines.append("Signals:")
        for f in report["findings"]:
            lines.append(f"  {sev_mark[f['severity']]} {f['signal']}: {f['evidence']}")
    else:
        lines.append("Signals: none found")
    lines.append("")
    i = report["iocs"]
    lines.append("IOCs (defanged):")
    lines.append(f"  sender domain: {i['sender_domain'] or '-'}")
    if i["urls"]:
        lines.append("  urls:")
        lines.extend("    " + u for u in i["urls"])
    if i["ips"]:
        lines.append("  originating ip: " + ", ".join(i["ips"]))
    if i["attachments"]:
        lines.append("  attachments: " + ", ".join(i["attachments"]))
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description="Triage a suspect email for phishing signals.")
    ap.add_argument("email", help="path to a .eml file, or - for stdin")
    ap.add_argument("--json", action="store_true", help="print the full report as JSON")
    args = ap.parse_args(argv)
    raw = sys.stdin.buffer.read() if args.email == "-" else open(args.email, "rb").read()
    if not raw.strip():
        ap.error("empty input")
    report = analyse(raw)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        sys.stdout.write(render(report))
    # exit non-zero when it looks bad, so it can gate an automated pipeline
    return 1 if report["verdict"] == "likely phishing" else 0


if __name__ == "__main__":
    raise SystemExit(main())
