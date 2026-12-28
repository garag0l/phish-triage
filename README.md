# Phish Triage

Is this email phishing? Get a verdict, the signals behind it, and defanged IOCs ready for a ticket. Offline, and it never opens a link.

[![CI](https://github.com/garag0l/phish-triage/actions/workflows/ci.yml/badge.svg)](https://github.com/garag0l/phish-triage/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/readme-dark.svg">
  <img src="docs/readme-light.svg" width="760" alt="A link that says www.paypal.com and goes to a raw IP address, from a sender domain spelled with a digit one. Verdict: likely phishing">
</picture>

```bash
npx skills add garag0l/phish-triage
```

That adds it to Claude Code and other coding agents as a skill. [Other ways to install](#install)

A Claude skill for the "is this phishing?" moment. It reads the raw message, checks the signals a SOC analyst checks by hand, and lays them out with the evidence — so you decide, and have something to paste into a ticket.

## Why this exists

Deciding whether an email is phishing is a checklist: did SPF/DKIM/DMARC pass, does the Reply-To match the From, is the link's real host the brand it claims, is that `.pdf` actually a `.pdf.exe`. The checklist is quick once you know it and tedious every single time, and the parts that matter most — the authentication results, the true link destination, the originating IP — live in headers a screenshot doesn't show.

Ask a language model to eyeball an email and it will miss the `@` in the URL authority, invent an SPF result, or call a raw-IP link safe. This skill runs the checklist in code: the analyzer parses the message with Python's `email` library, scores each signal deterministically, and defangs the IOCs so the output is safe to paste. Claude does the judgement around it — how certain to be, how to explain it, what to tell the person to do next.

## What it checks

- **Authentication** — SPF, DKIM, DMARC results from the headers; missing auth.
- **Identity** — From vs Reply-To vs Return-Path mismatch; an org/brand display name sent from free webmail.
- **Lookalike domains** — punycode (`xn--`), and brand-embedded domains (`paypa1-secure.com`).
- **Links** — raw-IP URLs, credential paths (`/login`, `/verify`), credential-in-URL (`@` trick), shorteners, and anchor-text that disguises the real href.
- **Attachments** — executable/macro types, double extensions (`invoice.pdf.exe`), archives.
- **Lure language** — urgency, threats, payment and credential bait.

It outputs a calibrated verdict (`likely phishing` / `suspicious - review` / `no strong phishing signals`), the scored signals with evidence, and the **IOCs** — sender domain, URLs, hosting IPs, attachment names — all defanged.

## Install

The skill sits at the repository root, so a clone drops straight into your skills directory.

### Claude Code

```bash
# all projects
git clone https://github.com/garag0l/phish-triage.git ~/.claude/skills/phish-triage
# one project, from inside it
git clone https://github.com/garag0l/phish-triage.git .claude/skills/phish-triage
```

### Claude.app and Claude Desktop

Download this repository as a ZIP (**Code → Download ZIP**) and upload it as a skill under **Settings → Capabilities → Skills**.

### Other agents

Open Agent Skills format: a folder with `SKILL.md`, a Markdown reference and one dependency-free Python script. Copy it into your agent's skills directory.

## Usage

Forward or paste the email and ask:

```
Is this phishing? <paste the email, or attach the .eml>
```

For the real signals, give it the **original** message (in most clients: "Show original" / "View source" / "Save as .eml"), not a screenshot — authentication and the true links live in the headers.

The analyzer also runs on its own, with Python 3 and no packages (CI tests 3.11 and 3.13):

```bash
python3 scripts/phish_triage.py suspect.eml          # human-readable report; exit 1 if likely phishing
python3 scripts/phish_triage.py suspect.eml --json    # full report for a ticket or pipeline
cat suspect.eml | python3 scripts/phish_triage.py -
```

The non-zero exit on a phishing verdict lets it gate a mail-processing pipeline.

## What's inside

| File | Purpose |
|---|---|
| [`SKILL.md`](SKILL.md) | The workflow: get the raw message, run it, confirm, report to the right audience |
| [`references/phishing-indicators.md`](references/phishing-indicators.md) | What each signal means and how to confirm it without clicking |
| [`scripts/phish_triage.py`](scripts/phish_triage.py) | The offline analyzer |
| [`examples/`](examples) | Three fictional sample emails (two phish, one legit) and what they score |

## How it's tested

27 tests run the analyzer against the three bundled sample emails and assert the right signals fire: SPF/DMARC fails, brand impersonation, Reply-To mismatch, raw-IP and anchor-disguise links, dangerous and double-extension attachments, lure language — and that a clean, authenticated message scores zero with no false positives. Unit tests cover domain parsing (including `.co.uk`), defanging, punycode and shortener detection. CI runs the suite on Linux and Windows, then smoke-tests the CLI exit codes on the samples.

```bash
python3 -m unittest discover -s tests
```

Limits: this weighs evidence, it does not rule. A clean score means "no strong signals in what I could see," not "safe" — a targeted spearphish can pass every automated check. A sloppy-but-legitimate sender can score high; read the evidence, don't just forward the verdict. Detection is pattern-based and header-dependent: a screenshot or a forwarded copy that lost its original headers limits what it can see.

## Authorized use only

This analyzes mail you are authorized to review. It makes **no network connections**, visits no link, and opens no attachment — it only reads the message you give it. The sample emails are fictional. It defends; it does not send mail or build phishing content.

## Contributing

Issues and pull requests welcome: a signal it misses, a false positive on a legitimate sender, a brand or shortener to add. Keep the script standard-library-only and offline.

## More from Murat Bekgi

- [sigma-rule-writer](https://github.com/garag0l/sigma-rule-writer): plain English to Sigma rule
- [agent-cred-audit](https://github.com/garag0l/agent-cred-audit): credentials on a dev machine
- [jwt-security-tester](https://github.com/garag0l/jwt-security-tester): JWT weaknesses

I'm a penetration tester and write about security at [muratbekgi.com](https://muratbekgi.com).

## License

[MIT](LICENSE). By [Murat Bekgi](https://muratbekgi.com).

If this saves you a few minutes every time something lands in the abuse mailbox, a star helps other people find it.
