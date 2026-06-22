# Clean Service

A small, well-maintained HTTP API.

## Security

Security updates are released monthly; see [SECURITY.md](SECURITY.md) to report vulnerabilities.
All traffic is encrypted in transit (TLS 1.3 at the load balancer). Update process: dependabot
PRs are reviewed weekly and patch releases are tagged from main.

## Setup

Copy `.env.example` to `.env` and fill in your own values, then `npm ci && npm start`.
