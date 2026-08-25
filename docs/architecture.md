# Architecture

## Why checks are independent functions, not a class hierarchy

Each check in `checks/` takes a `TenantSource` and returns `list[Finding]` —
no shared base class, no inheritance. Adding a fifth check means writing one
function and adding it to `scoring.ALL_CHECKS`; nothing else in the codebase
needs to know it exists. The cost of this simplicity is some duplicated
severity-scope logic between `overprivileged_apps.py` and IdentityOps'
`risk_rules.py` — a deliberate tradeoff explained in that file's docstring:
these are two standalone tools, not a shared library.

## Wiring `GraphConnector` into a real tenant

1. Register an Azure AD app with `Application.Read.All` and `User.Read.All`
   (Graph, application permissions, admin-consented).
2. Set `TENANTAUDIT_TENANT_ID`, `TENANTAUDIT_CLIENT_ID`, `TENANTAUDIT_CLIENT_SECRET`,
   and `TENANTAUDIT_DOMAIN` (your primary mail domain, for the SPF/DMARC lookup).
3. Install the `real-tenant` extra: `pip install -e ".[real-tenant]"` (adds `dnspython`).
4. In `cli/main.py`, swap `_get_source()` to return `GraphConnector()`.

## What `list_saas_apps()` doesn't do yet on the real connector

`GraphConnector.list_saas_apps` currently returns an empty `granted_scopes`
list for every app — pulling the real OAuth grants requires a second call to
`/oauth2PermissionGrants` per service principal and stitching the scope
strings back onto the right app. Left as a clearly-marked gap rather than
implemented half-correctly; see the `overprivileged_apps` and `sso_inventory`
checks for what they'd do once that data is populated.

## Report rendering

Both HTML and PDF reports render from the *same* Jinja2 template
(`report/templates/report.html.j2`) — the PDF is just that HTML piped through
WeasyPrint. Keeping one template means the two output formats can never
visually drift apart from each other.
