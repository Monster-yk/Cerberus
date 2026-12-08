# DAST: rules of engagement

`cerberus scan dast` sends HTTP requests to a running application. Pointed
at the wrong host, that is unauthorised access in most countries (the US
CFAA, the UK Computer Misuse Act, and their equivalents), however
harmless the requests are. The scanner is built so that the safe thing is
the default, and the unsafe thing is impossible or at least deliberate.

## What it will not do

- **Scan a host you have not proven you control.** Non-loopback targets
  need a verification token published either at
  `https://<host>/.well-known/cerberus-verification.txt` or as a DNS TXT
  record `cerberus-verification=<token>` on `_cerberus.<host>` (or
  `<host>`). The token is `HMAC-SHA256(server secret, org | host)`, so one
  org's token cannot authorise another's scan. Only `localhost` and
  loopback addresses are exempt, for the local lab.
- **Leave the allow-list.** Every request — including each redirect hop,
  which is never followed automatically — is checked against the scope
  (hosts, optional path prefix). Off-scope links are ignored, not fetched.
- **Click "logout", "delete", "reset"...** Paths with those segments are
  excluded by default; add your own with `--exclude`.
- **Submit forms or send non-GET requests.** Forms are discovered and
  reported as inputs, never submitted. Active probes only change query
  string values of GET requests that the crawler already saw.
- **Send destructive payloads.** The probes are a random marker
  (`cerb1a2b3c4d"'<cerb1a2b3c4d>`), one or two single quotes, and a
  redirect to an `.invalid` host (RFC 2606: it cannot resolve). No
  `DROP`, no `sleep()`, no script execution, no brute force, no fuzzing.
- **Go fast.** 5 requests per second by default (`--rps`), one at a time,
  with a hard request budget (`--max-requests`, default 2000).

## Kill switch

Any of these stops the scan at once, cancelling requests in flight:

- Ctrl-C (SIGINT);
- creating the `--kill-file` path (useful from another terminal or a
  cron job: `touch /tmp/stop-dast`);
- the request budget running out.

Findings gathered so far are still reported.

## Identification

Every request carries `User-Agent: Cerberus-DAST/1.0 (+<link to this
page>)`, so the target's operators can see who is scanning and why.

## Confidence

Each alert says how sure it is:

| Confidence | Meaning |
|---|---|
| certain | the response proves it (a header is missing; the redirect went to our `.invalid` host) |
| firm | strong evidence (the marker came back as live markup; a quote caused a SQL error and two quotes did not) |
| tentative | plausible, verify by hand (quotes reflected in an attribute; SQL error not confirmed). Severity is capped at medium |

## The lab

`deploy/dast-lab/compose.yaml` runs OWASP Juice Shop and DVWA bound to
127.0.0.1. Use them to see what the scanner finds; never publish their
ports.

## If you are asked to scan something

Get written permission from the system's owner that names the hosts, the
time window and a contact. Publish the verification token from their
side, not yours. If in doubt, do not scan.
