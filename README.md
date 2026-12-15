# header-scanner

Scan a URL and grade its HTTP security headers.

**Language:** Go · **Interface:** CLI only · **Status:** planned

## MVP (v0.1)
- Fetch headers (follow redirects), grade HSTS, CSP, XFO, nosniff, Referrer-Policy, Permissions-Policy, COOP/CORP
- A-F grade with why + the fix for each miss
- Batch mode from a file, JSON output

## Rules
- Small, single-purpose, works end to end before it grows.
- Tests for the core logic. No telemetry.
- Use only on systems you own or are authorized to test.
