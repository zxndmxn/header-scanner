# header-scanner

Scan a URL and grade its HTTP security headers, A to F, with the exact fix for each miss.

**Language:** Go · **Interface:** CLI only · **Status:** v0.1

## Usage

```
header-scanner [flags] URL...
  --json              emit JSON
  --file PATH         read URLs from a file (one per line, # comments), - for stdin
  --min-grade B       lowest passing grade, A to F
  --timeout 10s       per-request timeout
  --version
```

A URL without a scheme is treated as https. Redirects are followed (max 10) and the final response is graded. Only response headers are read; the body is never downloaded.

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

Grades: A 90+, B 80+, C 65+, D 50+, F below.

## Rules
- Small, single-purpose, works end to end before it grows.
- Tests use local httptest servers only. No telemetry.
- Use only on systems you own or are authorized to test.

## Build

```
go build -o header-scanner .
go test ./...
```
