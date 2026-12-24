# Agentic Patrol

[![Offline CI](https://github.com/alexomerta/agentic-patrol-lab/actions/workflows/offline-ci.yml/badge.svg?branch=main)](https://github.com/alexomerta/agentic-patrol-lab/actions/workflows/offline-ci.yml)
[![Python 3.13](https://img.shields.io/badge/Python-3.13-3776AB?logo=python&logoColor=white)](#quick-start)
[![Tests](https://img.shields.io/badge/tests-177%20passed%20%7C%2096%20subtests-brightgreen)](#run-the-offline-tests)
[![Microsoft Graph](https://img.shields.io/badge/Microsoft%20Graph-read--only-0078D4?logo=microsoft&logoColor=white)](#security-boundaries)
[![Proprietary](https://img.shields.io/badge/license-proprietary-lightgrey)](COPYRIGHT.md)

**A security-focused IAM investigation lab that places deterministic
authorization, evidence provenance, and fail-closed controls around an
AI-assisted workflow.**

Identity offboarding failures are both common and high impact: a lifecycle
source can say that a person is terminated while the corresponding directory
account remains enabled. Agentic Patrol demonstrates how to investigate that
condition without allowing an AI model to choose identities, establish
authoritative facts, or execute remediation.

The project combines delegated, read-only Microsoft Graph access with explicitly
MOCK SailPoint lifecycle data. Deterministic application code controls identity
binding, evidence retrieval, audit delivery, completeness, and final observed
facts; one OpenAI Agents SDK investigator contributes advisory risk analysis and
recommended next steps.

The current implementation is a security-focused prototype, not a production
IAM platform. It cannot modify users, groups, roles, credentials, or access.

## The IAM problem

An identity marked as terminated in a lifecycle system may still have an enabled
directory account. That mismatch deserves investigation, but an AI model should
not be trusted to choose identities, establish authoritative facts, or perform
remediation.

Agentic Patrol addresses that problem in two stages:

1. A deterministic rule attempts to correlate a local MOCK SailPoint identity
   with a live Microsoft Entra inventory by exact normalized UPN and creates a
   structured finding.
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
- A network-free end-to-end simulation that exercises the production
  investigator and all three evidence tools without cloud credentials or a live
  model.
- **177 passing tests and 96 passing subtests**, using mocked and synthetic
  dependencies with no paid API calls.

## Run the full investigation offline

After the one-time [Quick start](#quick-start), the most complete demonstration
is one command:

```bash
python offline_investigation_demo.py
```

Add `--json` for machine-readable report output. This deterministic,
network-free simulation uses the real production `IdentityInvestigator`, all
three real finding-bound tools, the local synthetic provisioning fixture, and
the real completeness and report-finalization controls. Its Graph transport is
in memory and its runner is scripted: it is **not** a live Microsoft Graph or
LLM execution. See [End-to-end offline investigation
simulation](#end-to-end-offline-investigation-simulation) for the exact
boundaries.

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

The checked-in MOCK identity uses `jdoe@example.invalid`. The `.invalid` domain is
intentionally non-routable, so this identity cannot match a real Microsoft Entra
account. Real Graph inventory remains available to the live inventory and
detection commands, but a live detector run with the checked-in identity will
normally produce a missing-match result rather than `confirmed_rule_match`.

`confirmed_rule_match` means that the detector matched its rule against simulated
lifecycle evidence and an Entra account snapshot. It does **not** prove an actual
employee termination or establish an authoritative HR fact. Direct group counts
also do not establish effective access.

See [Data provenance](docs/data-provenance.md) for the complete matrix.

## Architecture summary

```mermaid
flowchart TB
    subgraph Detection["1. Deterministic detection"]
        GraphInventory["Microsoft Graph inventory<br/>delegated and read-only"] --> Rule["AISL-ENTRA-001 rule<br/>exact normalized-UPN correlation"]
        Registry["Local MOCK SailPoint registry"] --> Rule
        Rule --> Finding["Structured saved finding"]
    end

    subgraph Investigation["2. Finding-bound investigation"]
        Finding --> Authorization["Bounded parsing + registry authorization"]
        Authorization --> Agent["One Agents SDK investigator<br/>no handoffs or remediation"]
        Agent -. invokes .-> Status["Entra account-status tool"]
        Agent -. invokes .-> Groups["Direct-group-count tool"]
        Agent -. invokes .-> History["Synthetic provisioning-history tool"]
        Status --> GraphEvidence["Minimized typed Graph evidence"]
        Groups --> GraphEvidence
        History --> SyntheticEvidence["Minimized typed synthetic evidence"]
        GraphEvidence --> Prepared["Prepared evidence outcome"]
        SyntheticEvidence --> Prepared
        Prepared --> Audit["Sanitized process-local audit delivery"]
        Audit --> Accepted["Accept + cache + track completeness"]
        Accepted -. minimized tool result .-> Agent
        Accepted --> Facts["Application-owned observed facts"]
        Agent --> Narrative["Advisory model narrative"]
        Facts --> Report["Validated typed report"]
        Narrative --> Report
        Report --> Review["Human review and approval required"]
    end

    subgraph Offline["Separate network-free end-to-end simulation"]
        Scripted["Scripted runner<br/>not a live LLM"] --> OfflinePath["Production IdentityInvestigator + real tools"]
        MemoryGraph["In-memory Graph transport"] --> OfflinePath
        LocalFixture["Local synthetic fixture"] --> OfflinePath
    end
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

Python 3.13 is the initially supported and tested version. From a fresh clone,
create a virtual environment and install the exact hash-locked dependency set:

```bash
python3.13 -m venv .venv
source .venv/bin/activate
python -m pip --isolated install --only-binary=:all: \
  --require-hashes -r requirements.txt
```

The offline tests and demonstrations require no `.env`, Microsoft
authentication, OpenAI API key, or SailPoint tenant. For live commands only,
copy `.env.example` to `.env`, replace the placeholders with the tenant and
public-client application identifiers for your own lab, and add
`OPENAI_API_KEY` when running live AI investigation. Never add an access token or
client secret.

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

This command reads real, read-only Microsoft Graph inventory from the authorized
lab tenant and compares it with local MOCK SailPoint identities. The checked-in
`jdoe@example.invalid` identity is deliberately non-routable and cannot match a
real Entra account, so the unmodified detector will normally emit a missing-match
finding rather than `confirmed_rule_match`. A live match would require a
separately authorized private identity mapping, which is not currently
implemented. The command detects only; it never changes an account or access
assignment.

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
PYTHONPATH=. python -m pytest -q
```

The suite mocks Graph, authentication, and model execution and uses synthetic
fixtures. It does not require Microsoft credentials, an OpenAI API key, live
SailPoint access, network access, or paid API calls.

## Reproducible dependencies and offline CI

`requirements.in` records the six direct dependency ranges.
`requirements.txt` is generated by `pip-tools==7.7.0` and pins the complete
transitive dependency graph with SHA-256 hashes. Install from the generated lock
as shown in [Quick start](#quick-start); do not install `requirements.in`
directly for a reproducible environment.

To regenerate the lock without implicitly upgrading already pinned packages:

```bash
python3.13 -m venv /tmp/agentic-patrol-lock
/tmp/agentic-patrol-lock/bin/python -m pip install pip-tools==7.7.0
/tmp/agentic-patrol-lock/bin/python -m piptools compile \
  --generate-hashes \
  --strip-extras \
  --no-emit-index-url \
  --resolver=backtracking \
  --output-file=requirements.txt \
  requirements.in
```

Review every lockfile diff. Use `--upgrade` only for an intentional dependency
update followed by the complete clean-environment validation.

The `Offline CI` GitHub Actions workflow runs on Python 3.13 and Ubuntu 24.04.
It installs only the hash-locked packages, checks dependency consistency,
compiles tracked Python files, runs the complete offline suite, and validates
both modes of both offline demonstrations. Test and demo steps receive no
Microsoft, OpenAI, or SailPoint credentials. The workflow uses a read-only GitHub
token for checkout and does not persist it. It uploads no artifacts.

During tests and demonstrations, invalid proxy settings provide defense in
depth against accidental HTTP access. The existing fresh-process network guards
remain the stronger application-level regression check. A GitHub-hosted runner
is still network-capable and is not an OS-level network sandbox.

## Copyright and permitted use

Copyright © 2026 Alex Garcia. All rights reserved.

Agentic Patrol is proprietary, source-available portfolio software and is not
open source. See [COPYRIGHT.md](COPYRIGHT.md) for the complete notice and
permitted-use terms. External contributions are not currently accepted.

## Security reporting

See [SECURITY.md](SECURITY.md) for the vulnerability-reporting policy. GitHub
private vulnerability reporting is enabled; use the repository's **Security**
tab and select **Report a vulnerability**. Do not disclose sensitive
vulnerabilities through public issues, pull requests, or discussions.

## Release status and limitations

Agentic Patrol v1.0 is publicly viewable as proprietary, source-available
portfolio software. It is not open source and makes no production-readiness
claim.

Before publication, the repository's reachable 14-commit history was rewritten
to remove the identified lab-specific tenant values and personal commit email
from the publication-intended history. A fresh clone was independently checked
for the approved history shape, current tree, normalized metadata, protected
historical values, and redacted Gitleaks results. Private vulnerability reporting
is enabled.

These publication checks do not turn the prototype into a production IAM
service, prove erasure from third-party caches or prior private copies, or provide
durable audit retention. The technical and operational limitations documented
above remain in force.
