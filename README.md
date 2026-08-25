# TenantAudit

**A zero-trust security posture scanner for Microsoft 365 — turns raw tenant data into a single grade a CISO can actually act on.**

Most security review is either a spreadsheet nobody updates or a paid platform that takes a quarter to onboard. TenantAudit is neither: point it at a tenant, get back a scored, prioritized list of exactly what's wrong and how to fix it, in minutes.

## What it actually checks

- **Email authentication posture** — SPF and DMARC records, flagged by how much they actually enforce (not just whether they exist). A DMARC record set to `p=none` looks fine on paper but stops nothing — this catches that distinction.
- **SSO / shadow IT inventory** — apps in active use with no real SSO configured, the gap that lets an app slip in without ever going through the identity provider.
- **Overprivileged apps** — OAuth apps holding broad write/delete scopes (`Mail.ReadWrite`, `Directory.ReadWrite.All`, etc.), the kind of grant that turns "app got compromised" into "tenant got compromised."
- **Stale account access** — disabled or departed accounts that still hold an active role or resource permission, the gap left behind when offboarding only handles group membership.

## See it in action

<img src="docs/screenshots/cli-scan.svg" alt="tenantaudit scan output" width="750">

[View a full sample HTML report](https://htmlpreview.github.io/?https://github.com/Devin19910/-tenantaudit/blob/main/docs/sample-report.html) — real output from the demo tenant, not a mockup. The CLI can also export the same report as a clean, shareable PDF (`--pdf report.pdf`).

## Architecture

```mermaid
flowchart LR
    Source[TenantSource] --> EmailAuth[email_auth]
    Source --> SsoInventory[sso_inventory]
    Source --> Overprivileged[overprivileged_apps]
    Source --> StaleAccounts[stale_accounts]
    EmailAuth --> Scoring[run_audit]
    SsoInventory --> Scoring
    Overprivileged --> Scoring
    StaleAccounts --> Scoring
    Scoring --> Report[HTML, PDF, or JSON report]
```

Every check is a small, independent function that takes a `TenantSource` and returns a list of findings — adding a new check means writing one function and registering it in `scoring.ALL_CHECKS`, nothing else changes.

## Quickstart (no real tenant required)

```bash
git clone https://github.com/Devin19910/-tenantaudit.git
cd tenantaudit
docker-compose up
# then: curl http://localhost:8000/audit/report
```

Or run the CLI directly:

```bash
pip install -e ".[pdf]"

tenantaudit scan                              # print findings to the terminal
tenantaudit scan --html report.html           # also write a full HTML report
tenantaudit scan --pdf report.pdf             # also write a shareable PDF
```

The demo tenant has four findings planted on purpose, each modeled on a real incident class — softfail SPF, monitor-only DMARC, an overprivileged mail app, and a disabled account still holding access.

## Tech stack

Python · FastAPI · Typer · Jinja2 · WeasyPrint · Microsoft Graph · Docker

## Why I built this

The email-auth check specifically comes from a real incident: a company's SPF was set to softfail and DMARC to monitor-only, so a phishing email that failed every authentication check still landed straight in an employee's inbox — spoofed to look like it came from her own address. Nobody had actually turned on enforcement; the records existed, they just didn't do anything. That gap is invisible until you go looking for it, which is exactly what this tool automates.

## Companion project

**[IdentityOps](https://github.com/Devin19910/identityops)** — where TenantAudit finds the *stale accounts* problem, IdentityOps actually fixes it, plus handles the full onboarding/offboarding lifecycle with the same governance-first approach.

## Wiring up a real tenant

`GraphConnector` is a real, working app-only Graph client — see `docs/architecture.md` for what's needed to point it at an actual tenant (it's intentionally not wired in by default, so nobody points this at production by accident).

## License

MIT
