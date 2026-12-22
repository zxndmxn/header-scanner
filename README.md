# header-scanner

Scan a URL and grade its HTTP security headers, A to F, with the exact fix for each miss.

**Language:** Go · **Interface:** CLI only · **Status:** v0.2.1

## Usage

```
header-scanner [flags] URL...
  --json              emit JSON
  --file PATH         read URLs from a file (one per line, # comments), - for stdin
  --min-grade B       lowest passing grade, A to F
  --timeout 10s       per-request timeout
  --follow=false      grade the first response instead of the redirect target
  --no-color          disable colour (also off when piped, with NO_COLOR set, or TERM=dumb)
  --version
```

A URL without a scheme is treated as https. Redirects are followed (max 10) and the final response is graded. Only response headers are read; the body is never downloaded.

Output is coloured only on a terminal. `--json` is never coloured.

**Exit codes:** `0` every URL at or above `--min-grade`, `1` at least one below it, `2` usage or fetch error.

## What is graded (100 points)

| Header | Pts | Full marks | Half marks |
|---|---|---|---|
| Content-Security-Policy | 25 | script/default-src set, no unsafe-inline, unsafe-eval or wildcard | policy present but weak |
| Strict-Transport-Security | 20 | HTTPS final URL, max-age >= 1 year | max-age >= 180 days |
| X-Frame-Options / frame-ancestors | 15 | DENY, SAMEORIGIN or a restricted frame-ancestors | none |
| X-Content-Type-Options | 10 | nosniff | none |
| Referrer-Policy | 10 | no-referrer, same-origin, strict-origin, strict-origin-when-cross-origin | origin, origin-when-cross-origin, no-referrer-when-downgrade |
| Permissions-Policy | 10 | present | none |
| Cross-Origin-Opener-Policy | 5 | same-origin | same-origin-allow-popups |
| Cross-Origin-Resource-Policy | 5 | same-origin, same-site | cross-origin |

| Set-Cookie flags | 10 | every cookie has Secure, HttpOnly, SameSite=Lax/Strict | some cookies weak (averaged) |

The cookie check only counts when the response sets cookies; the score is normalised to 100 either way.

Not scored, warn only: `Server` and `X-Powered-By` headers that carry a version number (for example `nginx/1.18.0`).

CSP quality: a policy that allows `'unsafe-inline'`, `'unsafe-eval'` or a wildcard (`*`, `https:`, `http:`, `data:`) in script-src (or default-src when there is no script-src) gets half marks. The same in style-src or object-src costs a quarter.

Grades: A 90+, B 80+, C 65+, D 50+, F below.

## Example

```
$ header-scanner https://kamas.dev
https://kamas.dev
Grade A  (94/100)  HTTP 200

  [PASS] Strict-Transport-Security          20/20
  [WARN] Content-Security-Policy            18.75/25
         why: style-src allows 'unsafe-inline'
         fix: remove 'unsafe-inline' from style-src (use nonces or hashes)
  [PASS] X-Frame-Options / frame-ancestors  15/15
  [PASS] X-Content-Type-Options             10/10
  [PASS] Referrer-Policy                    10/10
  [PASS] Permissions-Policy                 10/10
  [PASS] Cross-Origin-Opener-Policy         5/5
  [PASS] Cross-Origin-Resource-Policy       5/5
```

## Rules
- Small, single-purpose, works end to end before it grows.
- Tests use local httptest servers only. No telemetry.
- Use only on systems you own or are authorized to test.

## Build

```
go build -o header-scanner .
go test ./...
```
