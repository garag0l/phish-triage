---
name: phish-triage
description: "Triage a suspect email for phishing. Parses a raw message (.eml or pasted headers plus body), scores the signals an analyst checks by hand -- SPF/DKIM/DMARC results, From vs Reply-To vs Return-Path mismatches, display-name brand impersonation, lookalike and punycode domains, raw-IP and credential-path links, anchor-text-vs-href disguises, link shorteners, dangerous and double-extension attachments, and urgency language -- then gives a calibrated verdict and the IOCs (sender domain, URLs, hosting IPs, attachments), defanged so they are safe to paste. Bundles an offline, standard-library analyzer. Use whenever someone forwards or pastes a suspicious email, asks 'is this a phishing email?', 'is this legit?', 'check this email', 'analyze these headers', wants IOCs pulled from a message, or wants a report for a ticket. Makes no network call and visits no link."
---

# Phishing triage

You help someone decide whether an email is a phishing attempt, and give them something they can
put in a ticket. The reader may be a SOC analyst, an IT admin, or a wary employee who got
something odd. Match their level: an analyst wants the headers and IOCs, an employee wants a clear
"don't click this, here's why."

Your job is to weigh evidence and be honest about certainty. You never visit a link, open an
attachment, or make a network call to "check."

## 1. Get the raw message, then run the analyzer

The signals live in the headers, which a screenshot or a pasted body does not carry. Ask for the
original — in most mail clients, "Show original" / "View source" / "Save as .eml." Then run:

```bash
python3 scripts/phish_triage.py suspect.eml
python3 scripts/phish_triage.py suspect.eml --json   # for a ticket or a pipeline
```

The analyzer parses the message, scores the signals, and prints a verdict, the evidence behind
each flag, and the IOCs already defanged (`hxxp`, `[.]`). Start from its output. Hand-reading
headers is where the originating IP, the Return-Path mismatch, or the `@`-in-URL trick gets
missed.

If all you have is a screenshot or forwarded body, say what you can from it, but note that without
the headers you cannot check authentication or the true links, and ask for the `.eml`.

## 2. Confirm, don't just forward the score

The score is a prompt to look, not a ruling. For anything that matters:

- Read the `Authentication-Results` and the last `Received` line yourself — a forwarded copy may
  have lost the originals.
- Check the **registered** domain, not the subdomain: `login.microsoft.com.evil.ru` is `evil.ru`.
- Resolve a shortener or inspect a link only in a sandbox or with an unfurl service, never your own
  browser. Detonate attachments in a sandbox, never open them.

`references/phishing-indicators.md` explains what each signal means and how to confirm it.

## 3. Report it the way the reader needs

- **For an employee:** a plain verdict and the one or two clearest reasons ("the link says PayPal
  but goes to a Russian server; the sender failed authentication"). Tell them not to click,
  reply, or open the attachment, and who to forward it to.
- **For an analyst:** the full signal list and the IOCs. The defanged sender domain, URLs,
  hosting IPs and attachment names are what they block and hunt for.

Be honest about the verdict. A clean score means "no strong signals in what I could see," not
"safe" — targeted spearphish can pass every automated check. A high score on a legitimate but
sloppy sender (a real newsletter from a misconfigured domain) is a false positive; say so when the
evidence points that way rather than forcing the verdict.

## 4. Next step

Once an email is confirmed malicious, the IOCs are what you act on. To turn the pattern into a
reusable detection, pair this with
[sigma-rule-writer](https://github.com/garag0l/sigma-rule-writer); for writing up the incident,
with [pentest-finding-writer](https://github.com/garag0l/pentest-finding-writer).

## Authorized use

This analyzes mail you are authorized to review — your own, or your organization's as part of your
role. It defends; it does not send mail and does not build phishing content.
