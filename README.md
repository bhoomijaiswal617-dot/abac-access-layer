# Secure Data Access Layer with Attribute-Based Access Control (ABAC)

A data access layer for a multi-tenant analytics platform. Every request is checked against attribute-based policies before any data is returned, and every decision is written to an audit log.

## Problem

A platform that serves several companies (tenants) and internal teams cannot give everyone the same view of the data. Fixed roles such as "admin" or "analyst" are too coarse: they do not say which company's data, how sensitive it is, or whether the request comes from a safe context. ABAC decides using attributes of the user, the resource, the action and the environment, so no role needs to be hard-coded.

## Architecture

```
Request -> Data layer (PEP) -> Policy Decision Point (PDP) -> ALLOW / DENY
                |                                                  |
                +-> SQLite tables (data returned only if allowed)  +-> Audit log (every decision)
```

- **PDP** (`src/pdp.py`): evaluates the policies and returns a decision. It never touches the data.
- **PEP** (`src/data_layer.py`): asks the PDP first, then fetches the data and applies column masking.
- **Audit** (`src/audit.py`): writes one JSON line per decision to `logs/audit.log`.
- **CLI** (`src/cli.py`): runs the demo, single queries and shows the audit log.

## ABAC model

| Category | Attributes |
|---|---|
| Subject (user) | `tenant`, `user_type`, `department`, `clearance`, `pii_access` |
| Resource (table) | `tenant`, `sensitivity_level`, `contains_pii`, `pii_columns` |
| Action | `read`, `export` |
| Environment | `hour`, `network`, `mfa_verified` |

Users are in `config/users.json`, tables in `config/resources.json`, and policies in `policies/policies.json`.

## Policies

| ID | Effect | Rule |
|---|---|---|
| P1 | permit | Read data of your own tenant if your clearance is at least the table's sensitivity |
| P2 | permit | Export your own tenant's data with clearance 2 or higher, from a corporate or VPN network |
| D1 | deny | Partner users cannot access data outside 9:00-18:00 |
| D2 | deny | Tables with sensitivity 3 need MFA |
| D3 | deny | Exporting a table with PII requires `pii_access` |
| O1 | obligation | Users without `pii_access` see PII columns as `***` |

Decision logic: **deny overrides permit**, and if no permit matches the result is **deny (default deny)**. If a deny policy needs an attribute that is missing from the request, it is treated as matching (**fail closed**).

## Personas

| User | Tenant | Department | Clearance | PII access |
|---|---|---|---|---|
| alice | acme | analytics | 1 | no |
| bob | acme | finance | 3 | yes |
| dave | acme | engineering | 2 | no |
| carol | globex (partner) | sales | 1 | no |

## How to run

```
pip install -r requirements.txt
python src/seed.py                 # creates data/analytics.db
python src/cli.py demo             # runs 13 sample scenarios
python src/cli.py query --user dave --table customers
python src/cli.py query --user carol --table globex_orders --hour 22
python src/cli.py audit --last 5
python -m pytest -v                # 18 tests
```

## Demo

Run all sample scenarios:

```
python src/cli.py demo
```

Output:
```
USER   ACTION  TABLE          ENVIRONMENT        RESULT REASON
alice  read    sales_orders   default            ALLOW  permitted by P1-read-own-tenant
alice  read    customers      default            DENY   no policy permits this request (default deny)
alice  read    hr_salaries    default            DENY   no policy permits this request (default deny)
dave   read    customers      default            ALLOW  permitted by P1-read-own-tenant (PII masked)
dave   export  customers      default            DENY   denied by D3-no-pii-export-without-pii-access
dave   export  sales_orders   default            ALLOW  permitted by P2-export-own-tenant
bob    read    customers      default            ALLOW  permitted by P1-read-own-tenant
bob    read    hr_salaries    default            ALLOW  permitted by P1-read-own-tenant
bob    read    hr_salaries    mfa_verified=False DENY   denied by D2-restricted-needs-mfa
bob    export  customers      network=public     DENY   no policy permits this request (default deny)
carol  read    globex_orders  default            ALLOW  permitted by P1-read-own-tenant
carol  read    globex_orders  hour=22            DENY   denied by D1-partner-business-hours
carol  read    sales_orders   default            DENY   no policy permits this request (default deny)

...
13/13 scenarios behaved as expected
```

## Audit log

Each decision is one JSON line with the request ID, timestamp, user, tenant, resource, action, environment, decision, reason, matching policies, obligations, rows returned and masked columns. This makes it possible to answer who accessed what, when, and which policy decided.

```
2026-12-13T13:54:06 carol  read    globex_orders  ALLOW permitted by P1-read-own-tenant
2026-12-13T13:54:06 carol  read    globex_orders  DENY  denied by D1-partner-business-hours
2026-12-13T13:54:06 carol  read    sales_orders   DENY  no policy permits this request (default deny)
```

## Design decisions

- **Policies are data, not code:** rules live in a JSON file, so they can change without editing Python.
- **Policy attributes can refer to each other** (`$resource.tenant`), which allows comparing a user attribute with a resource attribute.
- **Only catalogued tables can be queried**, and values are passed as parameters, which prevents SQL injection.
- **Denied requests return no rows** and are logged just like allowed ones.

## Problems I faced

(Write this in your own words.)

## Limitations and future work

- Policies are loaded from a local file. A real system would use a policy engine such as OPA and a central policy store.
- User and resource attributes come from JSON files, not from an identity provider or data catalog.
- Masking is column-level only. Row-level filtering is not implemented.
- The audit log is a local file. It should go to tamper-resistant storage.
