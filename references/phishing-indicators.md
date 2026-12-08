# Phishing indicators, and how to confirm them

The triage script weighs the signals below. None is proof on its own; two or more high-severity
signals is where "suspicious" becomes "likely phishing." Always confirm before you act.

## Sender authentication (headers)

- **SPF fail / softfail** — the sending server is not one the From domain authorized. `fail` is
  strong; `softfail` is weaker but still worth noting.
- **DKIM none / fail** — the message was not signed by the domain, or the signature did not verify.
- **DMARC fail** — SPF and DKIM both failed to align with the From domain. This is the headline
  signal: a real domain with DMARC enforcement rarely fails it.
- **No auth headers at all** — you can't confirm the sender. Common on forwarded samples; get the
  original if you can.

Confirm: read the full `Authentication-Results` and `Received` headers yourself. A forwarded
copy loses the original results.

## Identity mismatches

- **Reply-To ≠ From** — replies are steered to a different (often free-mail or foreign) domain.
- **Return-Path ≠ From** — the envelope sender differs from the visible sender.
- **Org name on free webmail** — "IT Support" or "PayPal Security" sending from a `gmail.com`
  address.
- **Brand in display name, not in domain** — the name says a brand the sending domain doesn't match.

## Lookalike domains

- **Punycode (`xn--`)** — an internationalized domain that renders as a familiar brand
  (`xn--pple-43d.com` shows as `аpple.com` with a Cyrillic а).
- **Brand embedded** — `paypa1-secure.com`, `dhl-express-invoices.com`: the brand is a substring,
  the registered domain is not the brand's.

Confirm: look at the **registered** domain (the last two labels), not the subdomain.
`login.microsoft.com.evil.ru` is `evil.ru`.

## Links

- **Raw IP URL** — `http://185.220.101.47/...` instead of a hostname.
- **Credential path** — `/login`, `/verify`, `/secure`, `/account`, `/webscr`.
- **Credential-in-URL** — an `@` in the authority: `http://paypal.com@evil.ru/`. Everything before
  the `@` is ignored by the browser.
- **Link shortener** — hides the real destination (`bit.ly`, `t.co`).
- **Anchor text ≠ href** — the visible text reads `www.paypal.com`, the link goes somewhere else.

Confirm: hover, or read the `href` in the HTML source. Never click to check. If you must resolve a
shortener, use a sandbox or an unfurl service, not your own browser.

## Attachments

- **Executable / macro types** — `.exe .scr .js .vbs .hta .lnk .iso .docm .xlsm` and friends.
- **Double extension** — `invoice.pdf.exe` relies on hidden extensions to look like a PDF.
- **Archive** — `.zip .rar .7z` can hide any of the above; detonate in a sandbox, don't open.

## Lure language

Urgency and threat ("account suspended", "within 24 hours", "final notice"), payment and
credential bait ("verify your payment", "reset your password"), and authority pressure (a CEO or
payroll request) are social-engineering tells. On their own they are weak; combined with an auth
failure or a bad link they are strong.

## Turning this into a detection

Once you've confirmed an email is malicious, the IOCs this script pulls — sender domain, URLs,
hosting IPs, attachment names — are what you block and hunt for. To write a reusable detection
from the pattern, pair this with [sigma-rule-writer](https://github.com/garag0l/sigma-rule-writer).
