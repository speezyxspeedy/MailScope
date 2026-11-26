# MailScope

**Understand Your Email Domain. Detect Misconfigurations Before Attackers Do.**

MailScope is an email-domain authentication and DNS security auditing platform. It executes live, read-only public DNS queries to inspect **SPF**, **DKIM**, **DMARC**, **MX**, and apex DNS consistency, flagging misconfigurations with RFC references and actionable DNS record fixes.

---

## What MailScope Inspects

- **SPF (RFC 7208)**
  - Single-record enforcement (detects multiple `v=spf1` PermError)
  - Full mechanism parsing (`include`, `a`, `mx`, `ip4`, `ip6`, `exists`, `ptr`, `redirect`, `all`)
  - Recursive `include:` / `redirect=` expansion with circular-loop detection
  - DNS lookup ceiling tracking (`10` max) and void lookup tracking (`2` max)
  - Permissive (`+all`), neutral (`?all`), missing `all`, and deprecated `ptr` detection
- **DKIM (RFC 6376 / RFC 8301)**
  - Probes 20 common selectors plus user-supplied custom selectors
  - Follows CNAME delegations (e.g., Microsoft 365, SendGrid, Mailchimp)
  - Decodes ASN.1 SubjectPublicKeyInfo (`p=`) to report exact RSA modulus bit lengths (flags weak `<2048`-bit keys), revoked keys (`p=`), and testing mode (`t=y`)
- **DMARC (RFC 7489)**
  - Parses `_dmarc.<domain>` tags (`v`, `p`, `sp`, `pct`, `adkim`, `aspf`, `rua`, `ruf`, `fo`, `ri`)
  - Flags missing records, duplicate records, monitor-only `p=none`, partial `pct`, and unprotected `sp=none`
  - Verifies external aggregate reporting authorization records (`<domain>._report._dmarc.<report-domain>`)
- **MX & DNS Consistency (RFC 5321 / RFC 7505 / RFC 2181)**
  - Resolves MX records sorted by priority, identifies common mail providers, and checks IPv4 (`A`) and IPv6 (`AAAA`) reachability
  - Detects RFC 7505 Null MX (`0 .`), CNAME MX target violations, unresolvable MX hosts, single-MX lack of redundancy, and apex CNAME conflicts

---

## Scope & Security Boundaries

- Inspects **only publicly available DNS records** (`TXT`, `MX`, `CNAME`, `A`, `AAAA`).
- Never accesses private email accounts or infrastructure.
- Never sends emails or performs SMTP authentication probes.
- Never modifies DNS zones.
- Clean DNS authentication records improve domain trust and reduce spoofing risk, but do not by themselves guarantee inbox placement or prevent all forms of display-name or lookalike-domain spoofing.

---

## Architecture

```text
├── server.ts                 # Express API server + Vite dev middleware / static serving
├── src/
│   ├── engine/               # Standalone DNS analysis engine (decoupled from Express & React)
│   │   ├── auditor.ts        # Top-level audit orchestrator
│   │   ├── dnsProvider.ts    # node:dns/promises resolver + MockDnsProvider for tests
│   │   ├── spfAnalyzer.ts    # RFC 7208 parser & recursive lookup tree
│   │   ├── dkimAnalyzer.ts   # RFC 6376 selector discovery & key bit-length inspector
│   │   ├── dmarcAnalyzer.ts  # RFC 7489 parser & external RUA verification
│   │   ├── mxAnalyzer.ts     # MX, Null MX, provider detection, and apex DNS checks
│   │   ├── validation.ts     # Zod schemas & RFC 1035/1123 public domain validation
│   │   └── types.ts          # Shared TypeScript report & analysis types
│   ├── db/
│   │   ├── migrations.ts     # Versioned SQLite migrations (schema_migrations)
│   │   └── database.ts       # better-sqlite3 repository (parameterized queries, WAL mode)
│   ├── cli.ts                # Commander CLI entry point
│   ├── lib/api.ts            # Typed frontend API client
│   ├── components/           # Dark infrastructure dashboard UI (React + Tailwind + Recharts)
│   └── App.tsx               # Workspace shell & routing
└── tests/
    ├── engine.test.ts        # Unit tests for validation, SPF, DKIM, DMARC, MX, and auditor
    └── database.test.ts      # SQLite migration & persistence integration tests
```

---

## Getting Started

### Prerequisites

- Node.js 20+
- npm

### Install & Run

```bash
npm install
npm run dev
```

The application and API start on `http://localhost:3000`.

### Production Build

```bash
npm run build
npm start
```

---

## CLI Usage

MailScope includes a Commander-based CLI sharing the exact same DNS engine and SQLite database as the web UI.

```bash
# Run a live public DNS audit
npm run cli -- audit example.com

# Probe additional custom DKIM selectors and persist to SQLite
npm run cli -- audit example.com --selectors 20230601,mandrill --save

# Output structured JSON and exit with code 1 on High/Critical findings (for CI/CD)
npm run cli -- audit example.com --json --fail-on high

# View persisted SQLite audit history
npm run cli -- history --limit 20
```

---

## REST API Endpoints

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Server health and applied SQLite migration count |
| `GET` | `/api/overview` | Aggregate domain posture, protocol coverage, and severity totals |
| `POST` | `/api/audits` | Run a live DNS audit (`{ "domain": "example.com", "dkimSelectors": [] }`) and persist it |
| `GET` | `/api/audits` | List persisted audits (`?search=`, `?posture=`, `?domain=`, `?limit=`) |
| `GET` | `/api/audits/:id` | Fetch a full stored audit report by ID |
| `DELETE` | `/api/audits/:id` | Delete a stored audit record |
| `GET` | `/api/domains/:domain/history` | Retrieve chronological audit history for a specific domain |

---

## Testing & Type-Checking

```bash
# Run Vitest unit & SQLite integration tests
npm test

# Run TypeScript type check
npm run lint
```

---

## Tech Stack

- **Frontend**: React, TypeScript, Tailwind CSS, Lucide React, Recharts
- **Backend**: Node.js, Express, TypeScript (`node:dns/promises`)
- **Database**: SQLite (`better-sqlite3`) with versioned migrations
- **Validation**: Zod
- **CLI**: Commander
- **Testing**: Vitest
