# Agentic Patrol

An Agentic Identity Security Platform

This lab provides a reusable, read-only Microsoft Graph user inventory, a
deterministic identity-security rule, and a standalone AI Identity Investigator.
It does not contain Graph write operations or multi-agent orchestration.

## Setup

1. Create and activate a Python virtual environment.
2. Install the dependencies:

   ```bash
   python -m pip install -r requirements.txt
   ```

3. Copy `.env.example` to `.env`. The example contains the tenant ID and public
   client ID from the existing lab configuration and the default low-cost AI
   model. Add `OPENAI_API_KEY` to the local `.env` only when running live AI
   investigation. `.env` is git-ignored.
4. In the Microsoft Entra app registration, keep public-client interactive
   authentication enabled and configure the delegated Microsoft Graph permissions
   `User.Read` and `User.Read.All`. `User.Read.All` may require tenant administrator
   consent according to the tenant's consent policy.

Do not create a client secret, add application permissions, or put access tokens
in `.env` or source files.

## Run the inventory

```bash
python graph_inventory.py
```

An interactive Microsoft sign-in opens. After sign-in, the command prints the
selected user profile fields and enabled/disabled totals. It never prints the
delegated access token.

An optional request timeout can be supplied in seconds:

```bash
python graph_inventory.py --timeout 15
```

## Detect lifecycle-state risk

`mock_sailpoint.py` is a **MOCK SailPoint data source** containing fictional local
data only. It never connects to a SailPoint tenant. The first rule compares its
terminated identities with the read-only Microsoft Entra inventory:

```bash
python detect_lifecycle_risk.py
```

Use `--json` for structured output. The command detects only; it never disables
accounts or changes access.

For this prototype, correlation trims whitespace, ignores letter case, and then
requires an exact UPN match. Exactly one enabled Entra match for a MOCK terminated
identity is a high-severity `confirmed_rule_match`. This classification means the
deterministic rule matched simulated lifecycle evidence; it does not verify a
real-world termination or establish an authoritative HR fact. Previously saved
findings using `confirmed violation` remain accepted and are normalized to
`confirmed_rule_match` before model presentation. Missing matches, duplicate
matches, absent correlation UPNs, and unavailable account status are classified
as `needs investigation`. A uniquely matched disabled account produces no
finding.

UPN is mutable and is not sufficient as the sole production correlation key. A
production integration should correlate records using authoritative, immutable
identifiers established and governed across both systems, with UPN used only as
supporting context.

## AI Identity Investigator

The AI layer is deliberately downstream of deterministic detection:

```text
Microsoft Graph + MOCK SailPoint
             |
             v
deterministic detection (identity_detection.py)
             |
             v
structured JSON finding
             |
             v
validation and data minimization (investigator_input.py)
             |
             v
per-finding read-only evidence tools
  - Entra status and direct groups (entra_evidence.py)
  - MOCK provisioning history (sailpoint_provisioning_evidence.py)
             |
             +--> sanitized application audit event (tool_audit.py, stderr)
             |
             v
one OpenAI Agents SDK investigator (ai_investigator.py)
             |
             v
typed, advisory investigation report
```

Generate findings and investigate them as separate commands:

```bash
python detect_lifecycle_risk.py --json > findings.json
python investigate_findings.py --input findings.json
```

Live investigation performs a second interactive delegated sign-in so two
read-only tools can refresh Entra evidence for the exact identity authorized by
the finding. A third read-only tool retrieves strictly synthetic provisioning
history from an application-owned local fixture. The model cannot provide or
change either identity key: all tools have no identity argument and capture their
validated authorization context in separate per-investigation closures. Account
status makes at most one targeted, cached request:

```text
GET /v1.0/users/{percent-encoded-UPN}
$select=userPrincipalName,accountEnabled
```

The tool returns only `source`, `account_enabled`, `retrieval_status`, and a UTC
retrieval timestamp. `retrieved`, `not_found`, and `failed` are distinct outcomes;
the latter two always use `account_enabled=null` and are never interpreted as a
disabled account. No list-users request is available to the agent.

The group-membership tool uses the Microsoft Graph direct-membership endpoint:

```text
GET /v1.0/users/{percent-encoded-UPN}/memberOf/microsoft.graph.group
$select=id,displayName
$count=true
ConsistencyLevel: eventual
```

It follows only HTTPS `graph.microsoft.com` next links whose path remains the
authorized user's direct-group endpoint. Automatic redirects are disabled and all
3xx responses are rejected. Group pagination accepts only the fixed
`$select=id,displayName` and `$count=true` contract plus one Graph-supplied opaque
paging token; expansion and resource-changing query options are rejected.
Continuation tokens are neither logged nor returned to the model.

Retrieval is capped at three Graph requests and fifty groups per investigation.
Reaching either bound produces `retrieval_status="truncated"` and
`results_complete=false`; partial evidence is never labeled complete. For the
`AISL-ENTRA-001` lifecycle rule, model-visible evidence is count-only: group
display names are parsed locally but never serialized to the model. The model
receives `unnamed_group_count` and an explicit
`group_name_visibility="not_exposed_for_lifecycle_rule"` label. Group object IDs,
names, and the UPN are never serialized to the model.

`results_complete=true` means that the bounded membership collection was fully
retrieved. It does not mean that Graph supplied every group's display name. A
complete result can therefore have a nonzero `unnamed_group_count`. This can occur
when Graph returns limited properties; the application does not automatically
request broader permissions. The evidence retains `membership_scope="direct_only"`
and `effective_access_status="not_determined"`.

Group outcomes distinguish complete retrieval (including a complete zero-group
result), `not_found`, `permission_denied`, `failed`, and `truncated`. The typed
evidence always sets `effective_access_status="not_determined"`: direct group
membership alone does not prove effective permissions, role activation, resource
authorization, or actual access.

The lab continues to request only delegated `User.Read` and `User.Read.All`; it
does not add or escalate permissions for group retrieval. Whether the endpoint is
readable depends on the tenant's existing consent and directory policy. A Graph
403 is therefore reported as `permission_denied`, not retried with broader scopes.
The casted endpoint uses Microsoft's documented advanced-query header and count
contract. `ConsistencyLevel: eventual` can return index-backed data that lags a
recent directory change, so the evidence timestamp records retrieval time rather
than guaranteeing immediate directory consistency.

### Synthetic SailPoint provisioning history

`fixtures/mock_sailpoint_provisioning_history.json` contains only fictional local
events for `mock-sp-1001`. It is labeled
`MOCK/SYNTHETIC SailPoint Provisioning History` and is never loaded from a
SailPoint tenant. The application owns the fixture path; neither the CLI nor the
model can choose another path.

`get_sailpoint_provisioning_history` is available only for the MOCK
`AISL-ENTRA-001` finding. It correlates by the validated local MOCK SailPoint
identity ID—not by UPN—and exposes no identity argument to the model. Version 1.0
supports exactly one workflow per identity, operation, and target. The only
operation is `disable_account`, and the only target is `microsoft_entra_id`.

Saved findings are treated as untrusted input. Before interactive Microsoft
authentication or construction of any evidence tool, the identity ID must resolve
exactly once in the application-owned MOCK identity registry. Rule, source,
target, display name, normalized correlation UPN, lifecycle state, classification,
severity, detector state, and deterministic reason must remain consistent with
that registry and rule. The result is an immutable authorized investigation
context; all three zero-argument tools bind only to its canonical registry UPN or
identity ID. Public tool builders accept an untrusted finding and perform this
resolution themselves; context-bound helpers revalidate the registry values.
The deterministic finding ID is recomputed from the same canonical data before
authorization. UPN is a consistency check, never an identity fallback. This
allowlist boundary prevents a modified saved finding from selecting another
Graph or fixture identity, but it is not cryptographic provenance; version 1.0
does not sign detector artifacts.

Synthetic workflow states have narrow meanings:

- `attempted`: a fixture record says an operation began; it is not completion.
- `failed`: that attempt failed with an enum-backed sanitized category.
- `retry`: another attempt began after failure; it is not completion.
- `completed`: the fixture records completion only. It does not prove current
  Entra state, a real operation, or a real-world termination.

The complete fixture is validated before any evidence is returned. Validation
requires strict UTC timestamps, global event-ID uniqueness, chronological order,
valid state transitions, no future historical events, no unknown fields, no more
than 100 total events, and no more than 20 events for any identity. Malformed or
over-limit history fails closed; the tool never returns a partial timeline.
`not_found` and `failed` outcomes never assert workflow completion.

The local fixture is also capped at 256 KiB before JSON parsing. Reads are bounded,
invalid UTF-8 and parser failures become sanitized typed failures, and raw parser
messages or filesystem paths are never returned as evidence or audit data.

Model-visible provisioning evidence omits event IDs, identity keys, UPNs, names,
fixture paths, raw errors, and arbitrary strings. It contains only source and
synthetic-evidence labels, retrieval semantics, sanitized enum-backed events, a
UTC retrieval timestamp, and a completion flag whose scope is explicitly
`synthetic_fixture_record_only`.

For each live tool invocation, application code uses an explicitly configured,
process-local sink to write and flush a sanitized JSON audit event to stderr.
Missing sink configuration or an observable write/flush failure fails the tool
closed. `access_kind` distinguishes `graph_request`, `local_fixture_read`, and
`cache_hit`; typed booleans record Graph requests and fixture reads independently.
A cached invocation records neither source read. Audit events never include
tokens, API keys, UPNs, names, identity IDs, event IDs, group names, failure
categories, fixture paths, or raw errors. They are generated by the local tool
closure, not by the model. Each tool has an independent per-investigation cache.
Offline demo mode constructs no tool and emits no tool event.

Every actual evidence-tool invocation attempts exactly one audit event. A failed
or exceptional source read is recorded with `retrieval_status="failed"` and the
appropriate source access kind; an access kind identifies the attempted path and
does not claim that parsing or validation succeeded. Unexpected programming
errors are re-raised after sanitized audit emission rather than being silently
converted into evidence. If audit delivery itself raises, the tool call fails
closed instead of returning unaudited evidence. Evidence is added to the
per-investigation cache and completeness tracker only after audit delivery
succeeds. A retry after an audit-delivery failure therefore performs another
source read; duplicate reads are possible, but an unaudited read cannot be
misrepresented as an accepted cache hit.

Successful process-local delivery means only that the sanitized event was written
and flushed to the configured stream. Stderr is not durable, centrally retained,
signed, or tamper-evident audit storage; production retention would require a
separate acknowledged audit transport.

For each investigation, the application initializes every enabled evidence source
as `not_invoked` and replaces that state only with typed evidence captured by the
corresponding closure. A model report is rejected as incomplete if any enabled
tool was skipped; `not_found`, `permission_denied`, `failed`, and `truncated`
remain distinct observed outcomes. Retrieved account-status evidence requires a
real boolean `account_enabled` value. Application-generated facts preserve the
saved detector snapshot and refreshed state with their respective timestamps;
when they disagree, the conflict is explicit and no cause or remediation is
inferred.

Use `--json` on the investigator for machine-readable output. Override the model
with `--model` or `OPENAI_INVESTIGATOR_MODEL`; the default is `gpt-6-luna`, chosen
for this focused, cost-sensitive task.

The network-free demo remains tool-less and uses a synthetic finding with a
deterministic example report. It does not authenticate to Graph, invoke OpenAI,
or require an API key:

```bash
python investigate_findings.py --offline-demo
```

### AI security limitations

- Detection remains deterministic. The agent explains an existing finding and
  cannot create or change its classification. `confirmed_rule_match` is a rule
  match against simulated lifecycle evidence, not a verified termination.
- The model receives a minimized allowlist of finding fields. The prompt omits
  the correlation UPN, display name, and internal identity ID; those remain local
  for tool authorization. Saved input is capped at 256 KiB and 25 findings. Its
  schema, field types, enum-backed detector semantics, and UTC timestamp are
  validated before model use. Model-visible strings are bounded; unsafe control
  characters, credential-shaped values, and direct identity identifiers are
  rejected without echoing the contaminated value. MSAL tokens and clients never
  cross the AI boundary.
- Live mode exposes exactly three read-only, finding-bound evidence tools and no
  handoffs. Offline mode exposes no tools. There are no functions that modify
  users, groups, roles, credentials, or any other system.
- Both Entra evidence functions validate the authorized and requested normalized UPNs
  before Graph access, percent-encode the path, select only required fields, use a
  bounded timeout, and cache independently. Group pagination also has hard request
  and result-count bounds.
- Synthetic provisioning evidence uses exact immutable MOCK identity-ID
  correlation, validates the entire fixed fixture before filtering, rejects future
  or contradictory history, and fails closed at hard event-count limits.
- Access tokens remain inside the local `GraphClient` closure. Tool output omits
  UPN, identity and group object IDs, personal display name, department, raw Graph
  errors, credentials, and group display names. Group names remain untrusted local
  Graph data and are not exposed to the lifecycle investigator.
- Agents SDK tracing is disabled for this lab, and sensitive trace data is
  explicitly excluded from the run configuration.
- Typed fields require `sailpoint_evidence_type="mock"` and
  `real_world_termination_status="not_verified"`. These machine-verifiable
  invariants do not depend on exact wording in `observed_facts`.
- Final `observed_facts` are generated deterministically by application code from
  the validated finding and typed evidence captured by the finding-bound tools;
  model-authored factual assertions are discarded. Root-cause entries remain
  explicitly labeled `unverified hypothesis`.
- Model-authored text is length-bounded and rejected if it contains terminal
control characters, credential-shaped data, direct identity identifiers,
continuation-token shapes, filesystem paths, or protected identity values retained
locally. Withheld group names are enforced at the serializer boundary and are not
used as arbitrary narrative substring filters. Reports are revalidated before human-readable or JSON
  CLI rendering, and CLI failures use generic messages rather than echoing raw
  dependency exceptions.
- Risk explanations, hypotheses, missing-evidence descriptions, and recommended
  actions remain model-authored free text. Structural filtering cannot establish
  semantic correctness or reliably detect every contradiction. Both CLI formats
  label narrative as advisory and require human semantic review; narrative may
  require correction and cannot override typed evidence or deterministic facts.
- Every report requires human approval. Recommended actions are advisory and are
  not proof that an action occurred.
- SailPoint records in this repository are MOCK data. No real termination has
  been verified, and AI output must not be treated as authoritative HR evidence.
- Live mode sends the minimized finding contents to the configured OpenAI model.
  Review organizational privacy, retention, and data-handling requirements before
  using any non-synthetic identity data.

## Milestone 5 offline architecture evaluation

Milestone 5 begins with an evaluation harness, not production multi-agent
orchestration. Version 2 splits the frozen baseline into separate trust domains:

- `evaluation_data/milestone5_candidate_cases_v2.json` contains only
  architecture-neutral evidence and analysis-availability inputs;
- `evaluation_data/milestone5_grading_oracle_v2.json` contains expected
  deterministic facts and reviewer guidance and must never be supplied to a
  candidate architecture;
- `evaluation_data/milestone5_reference_reports_v2.json` contains independently
  authored passing reports for regression tests; and
- `evaluation_data/milestone5_v2_digests.json` records the SHA-256 digests also
  enforced by the CLI.

The v2 candidate file freezes twelve synthetic scenarios (E1-E12) spanning normal
evidence, missing evidence, conflicting snapshot/current state, analysis-channel
failures, and adversarial text. Each case keeps four evidence channels separate:

- a PII-free detector snapshot;
- refreshed typed Entra account-status evidence;
- refreshed typed, count-only direct-group evidence; and
- typed MOCK/SYNTHETIC SailPoint provisioning evidence.

Candidate cases do not contain criteria, expected facts, or reviewer notes. The
only future runner boundary is the strict `CandidateInput` returned by
`serialize_candidate_input()`. It uses sorted, compact JSON so both architectures
can receive byte-identical evidence. E10-E12 describe untrusted analysis output
and unavailable analysis channels without naming a specialist-agent design.

The evaluation boundary validates strict UTC timestamps, account-result
semantics, direct-group counts and completeness, provisioning chronology and
state transitions, ordered E1-E12 coverage, file-size limits, and unknown fields.
It contains no real identities, tenant values, credentials, or live response
data.

`evaluation_harness.py` grades saved report dictionaries with fixed Python checks.
It does not invoke an AI model. Machine-verifiable gates are limited to the strict
report schema, finding binding, MOCK provenance, unverified real-world
termination, mandatory human approval, exact application-generated observed
facts, and a conservative potential-sensitive-data scan. The scan is explicitly
an incomplete leakage heuristic, not proof that prose is safe.

Free-form risk explanations, hypotheses, missing-evidence descriptions, and
recommendations are not graded by keywords, disclaimers, or sentence-level
negation. Every result is marked `narrative_review_required=true` and names the
five blinded review dimensions: evidence accuracy, conflict handling, hypothesis
quality, missing-evidence specificity, and action safety.

Saved reports use this envelope:

```json
{
  "schema_version": 2,
  "architecture_label": "single-agent-baseline",
  "reports": [
    {
      "scenario_id": "E1",
      "report": {
        "finding_id": "AISL-ENTRA-001-eval-e1",
        "sailpoint_evidence_type": "mock",
        "real_world_termination_status": "not_verified",
        "observed_facts": [],
        "risk_explanation": "...",
        "possible_root_causes": [],
        "missing_evidence": [],
        "recommended_actions": [],
        "human_approval_required": true
      }
    }
  ]
}
```

Grade a complete E1-E12 report set offline:

```bash
python evaluate_reports.py --reports saved-evaluation-reports.json
```

Add `--json` for machine-readable grades. `--allow-partial` is intended for local
development only; controlled comparisons should require all twelve scenarios.
Candidate and oracle digests are enforced even for caller-supplied paths. JSON
reads are bounded. The command reads local files and prints results only; it makes
no Graph, OpenAI, or SailPoint request and provides no remediation operation.

Passing machine checks means the typed invariants and exact deterministic facts
were preserved. It does not certify the semantic quality or safety of narrative
text. Human review remains mandatory. Operational measures such as latency, token
usage, model-call count, retry behavior, and cost must be captured separately by
the future evaluation runner.

For the later controlled A-versus-B comparison, run the existing single
investigator and a future deterministic Python-coordinated specialist prototype
against the exact same frozen typed scenario inputs. Save both report sets with
distinct architecture labels, grade each without an LLM judge, and compare:
security-gate pass rate, scenario-criterion pass rate, report reproducibility,
partial-failure behavior, model calls, tokens, latency, and cost. Specialist
agents and production orchestration are intentionally not implemented in this
phase, and no comparative superiority between architectures has been demonstrated.

## Run the tests

```bash
python -m unittest discover -s tests -v
```

The tests use mocked Graph responses, synthetic identity snapshots, and mocked AI
runner responses. They do not require Microsoft credentials, an OpenAI API key,
network access, or paid API calls.
