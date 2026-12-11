# Security policy

## Reporting a vulnerability

Email **security@cryptokey.im** (or `contact@cryptokey.im` if that bounces) with:

- affected component (SDK / protocol / docs / reference server)
- reproduction steps or a failing test vector
- impact assessment (what an attacker gains)

Please do **not** open a public issue, and do not test against third-party deployments.

## What to expect

- Acknowledgement within 48 hours, on a best-effort basis (this is a small team).
- No bug bounty programme. We credit reporters in the changelog unless you ask otherwise.
- Coordinated disclosure: we aim to ship a fix within 30 days for protocol/SDK issues.

## Scope

In scope: `sdk/`, `tools/`, `sample/`, and the protocol documents in `docs/`.
Out of scope: the hosted site at cryptokey.im (report to the same address), and any paid
component (USBKey hardware, signed tier, white-label) which is not published here.
