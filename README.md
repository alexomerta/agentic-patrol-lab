# Agentic Patrol

Agentic Patrol is a portfolio lab for investigating identity lifecycle risk with
deterministic controls around an AI-assisted workflow. It combines live,
read-only Microsoft Entra evidence with explicitly synthetic SailPoint data and
produces a typed, advisory investigation report.

The current implementation is a security-focused prototype, not a production
IAM platform. It cannot modify users, groups, roles, credentials, or access.

## The IAM problem

An identity marked as terminated in a lifecycle system may still have an enabled
directory account. That mismatch deserves investigation, but an AI model should
not be trusted to choose identities, establish authoritative facts, or perform
remediation.

Agentic Patrol addresses that problem in two stages:

1. A deterministic rule correlates a local MOCK SailPoint identity with a live
   Microsoft Entra inventory and creates a structured finding.
2. One OpenAI Agents SDK investigator can refresh narrowly scoped evidence through
   three read-only, finding-bound tools. Application code validates authorization,
   tracks evidence completeness, creates the authoritative observed facts, and
   keeps human approval mandatory.

## What is implemented

- Interactive MSAL public-client authentication with delegated `User.Read` and
  `User.Read.All`; no client secret or application permission.
- A paginated, read-only Microsoft Graph user inventory.
- Deterministic lifecycle-state detection with exact normalized-UPN correlation.
- Strict saved-finding parsing and registry-backed authorization.
- One AI investigator with no handoffs or remediation tools.
- Finding-bound Entra account-status and direct-group evidence tools.
- A finding-bound local synthetic provisioning-history tool.
- Typed, minimized evidence; bounded Graph retrieval; per-investigation caching;
  and sanitized process-local audit events.
- Fail-closed evidence completeness and application-generated observed facts.
- A tool-less, network-free report-format demonstration and a separate frozen
  offline evaluation foundation.
- Mocked and synthetic automated tests that require no paid API calls.

## Data provenance at a glance

| Evidence | Source | Status |
|---|---|---|
| Entra user inventory | Microsoft Graph | Live in inventory and detection commands |
| Refreshed account status | Microsoft Graph | Live in investigation mode |
| Direct group count | Microsoft Graph | Live, read-only, bounded, and count-only to the model |
| SailPoint identity and lifecycle | Local `mock_sailpoint.py` | MOCK; no SailPoint connection |
| Provisioning history | Local JSON fixture | MOCK/SYNTHETIC; no SailPoint connection |
| Observed facts in the final report | Application code | Deterministically derived from validated typed evidence |
| Risk narrative and recommendations | AI model | Advisory and subject to human review |

`confirmed_rule_match` means that the detector matched its rule against simulated
lifecycle evidence and an Entra account snapshot. It does **not** prove an actual
employee termination or establish an authoritative HR fact. Direct group counts
also do not establish effective access.

See [Data provenance](docs/data-provenance.md) for the complete matrix.

## Architecture summary

```text
Live Entra inventory + local MOCK identity
                    |
                    v
         deterministic detector
                    |
                    v
          structured saved finding
                    |
                    v
 validation + registry authorization
                    |
                    v
 one investigator + three bound read-only tools
                    |
         +----------+----------+
         |                     |
 sanitized audit      typed evidence state
                               |
                               v
 application facts + advisory model narrative
                               |
                               v
       report requiring human review and approval
```

Detection and investigation are separate CLI stages. Saved findings are treated
as untrusted input and must resolve against the application-owned MOCK registry
before Microsoft authentication, evidence access, or model invocation.

Detailed documentation:

- [Architecture and data flows](docs/architecture.md)
- [Security model](docs/security-model.md)
- [Data provenance](docs/data-provenance.md)
- [Architectural decisions](docs/decisions.md)

## Quick start

Create a virtual environment, install dependencies, and create local
configuration:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
cp .env.example .env
```

Replace the placeholders in `.env` with the tenant and public-client application
identifiers for your own lab. Add `OPENAI_API_KEY` only when running live AI
investigation. Never add an access token or client secret.

The Entra application registration must allow public-client interactive
authentication and have the delegated Microsoft Graph permissions `User.Read`
and `User.Read.All`. Consent requirements depend on tenant policy.

### Read-only user inventory

```bash
python graph_inventory.py
python graph_inventory.py --timeout 15
```

The command opens interactive Microsoft sign-in and prints the selected local
inventory fields and enabled/disabled totals. It does not print the access token.

### Deterministic lifecycle detection

```bash
python detect_lifecycle_risk.py
python detect_lifecycle_risk.py --json > findings.json
```

This command reads live Entra inventory and local MOCK SailPoint identities. It
detects only; it never changes an account or access assignment.

### Live investigation

```bash
python investigate_findings.py --input findings.json
python investigate_findings.py --input findings.json --json
```

Optional live arguments are `--model MODEL` and `--graph-timeout SECONDS`. Live
mode requires an OpenAI API key and another interactive Microsoft sign-in. If no
model override is supplied, the code uses `OPENAI_INVESTIGATOR_MODEL` or its
current `gpt-6-luna` default. Live execution may incur OpenAI API usage.

### Offline report-format demonstration

```bash
python investigate_findings.py --offline-demo
python investigate_findings.py --offline-demo --json
```

This is a deterministic, network-free demonstration of finding parsing and final
report shape. It does **not** construct the AI investigator, call OpenAI or Graph,
invoke the three evidence tools, read the provisioning fixture, exercise caching,
or emit tool-audit events.

### End-to-end offline investigation simulation

```bash
python offline_investigation_demo.py
python offline_investigation_demo.py --json
```

This separate deterministic CLI executes the production `IdentityInvestigator`,
constructs the real Agents SDK `Agent`, authorizes the canonical synthetic
finding, invokes all three real zero-argument evidence tools, reads the real local
fixture, delivers process-local audit events, demonstrates a cache hit, enforces
tool completeness, replaces simulated model-authored facts with application facts,
and validates the final typed report.

Only external dependencies are simulated: Microsoft Graph uses a strict
in-memory GET transport, and model execution uses a scripted deterministic runner.
It is **not** an LLM execution and makes no network, MSAL, OpenAI, or SailPoint API
call. Audit delivery remains process-local rather than durable or tamper-evident.

In this offline mode, an audit event with `access_kind="graph_request"` means the
real `GraphClient` invoked the in-memory simulated transport. Likewise,
`graph_request_performed=true` does **not** mean an external Microsoft Graph HTTP
request occurred. Raw audit events alone do not prove external Graph access; retain
the CLI's simulation metadata whenever offline audit output is presented or
interpreted. The production audit schema and its live-mode semantics are unchanged.

### Offline evaluation foundation

```bash
python evaluate_reports.py --reports saved-evaluation-reports.json
```

The frozen Milestone 5 dataset separates architecture-neutral candidate inputs
from its grading oracle and checks exact machine-verifiable invariants without an
LLM judge. It does not implement specialist agents or demonstrate that a
multi-agent design is superior.

## Security boundaries

- All production evidence tools are zero-argument closures bound to an authorized
  finding context; the model cannot choose an identity or fixture path.
- Saved findings are bounded, typed, assigned deterministic IDs, and checked
  against the local MOCK registry. This allowlist is not cryptographic provenance.
- Graph operations are GET-only. Targeted requests use selected fields, bounded
  timeouts, redirect refusal, and bounded group pagination.
- Group names, object IDs, UPNs, access tokens, raw Graph responses, raw fixture
  errors, and fixture paths are excluded from model-visible tool evidence.
- Each enabled evidence source must have an application-observed outcome. Skipped
  tools prevent completion; failures are not reinterpreted as successful evidence.
- Audit events are emitted by application code before evidence is accepted or
  cached. The configured sink confirms a process-local write and flush only; it is
  not durable or tamper-evident storage.
- The model cannot author authoritative observed facts. Free-form explanations,
  hypotheses, and recommendations remain advisory and require semantic review.
- Every report requires `human_approval_required=true`; no remediation operation
  exists in the codebase.

See [Security model](docs/security-model.md) for threats, mitigations, and residual
limitations.

## Run the offline tests

```bash
PYTHONPATH=. pytest -q
```

The suite mocks Graph, authentication, and model execution and uses synthetic
fixtures. It does not require Microsoft credentials, an OpenAI API key, live
SailPoint access, network access, or paid API calls.

## Publication status and deferred work

This milestone documents implemented behavior; it does not claim production
readiness. Publication tasks intentionally deferred to later work include:

- supported Python-version and dependency-lock documentation;
- CI automation;
- `LICENSE` and `SECURITY.md` files;
- durable acknowledged audit transport;
- a complete historical Git secret and identifier review; and
- final repository-visibility and release checks.

Replacing current configuration examples with placeholders does not remove any
identifier that may exist in Git history. Historical review remains required
before publication.
