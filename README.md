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
per-finding read-only Entra evidence tools (entra_evidence.py)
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

Live investigation performs a second interactive delegated sign-in so the agent's
two read-only tools can refresh Entra evidence for the exact identity authorized by
the finding. The model cannot provide or change the identity: both tools have no
identity argument and capture the validated normalized UPN in separate
per-investigation closures. Account status makes at most one targeted, cached
request:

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

For each live tool invocation, application code emits a sanitized JSON audit event
to stderr. It contains only the event type, tool name, retrieval outcome, UTC
invocation timestamp, `from_cache`, and `graph_request_performed`. A first lookup
has `graph_request_performed=true`; reuse of its cached evidence has
`from_cache=true`. Audit events never include tokens, API keys, UPNs, names,
identity IDs, group names, or raw Graph responses. They are generated by the local
tool closure, not by the model. Each tool has an independent per-investigation
cache. Offline demo mode constructs no tool and emits no tool event.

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
  for tool authorization. Secret-like JSON keys are rejected, and MSAL tokens and
  clients never cross the AI boundary.
- Live mode exposes exactly two read-only, finding-bound evidence tools and no
  handoffs. Offline mode exposes no tools. There are no functions that modify
  users, groups, roles, credentials, or any other system.
- Both evidence functions validate the authorized and requested normalized UPNs
  before Graph access, percent-encode the path, select only required fields, use a
  bounded timeout, and cache independently. Group pagination also has hard request
  and result-count bounds.
- Access tokens remain inside the local `GraphClient` closure. Tool output omits
  UPN, identity and group object IDs, personal display name, department, raw Graph
  errors, credentials, and group display names. Group names remain untrusted local
  Graph data and are not exposed to the lifecycle investigator.
- Agents SDK tracing is disabled for this lab, and sensitive trace data is
  explicitly excluded from the run configuration.
- Typed fields require `sailpoint_evidence_type="mock"` and
  `real_world_termination_status="not_verified"`. These machine-verifiable
  invariants do not depend on exact wording in `observed_facts`.
- `observed_facts` distinguishes supplied evidence from root-cause entries,
  which are explicitly labeled `unverified hypothesis`.
- Every report requires human approval. Recommended actions are advisory and are
  not proof that an action occurred.
- SailPoint records in this repository are MOCK data. No real termination has
  been verified, and AI output must not be treated as authoritative HR evidence.
- Live mode sends the minimized finding contents to the configured OpenAI model.
  Review organizational privacy, retention, and data-handling requirements before
  using any non-synthetic identity data.

## Run the tests

```bash
python -m unittest discover -s tests -v
```

The tests use mocked Graph responses, synthetic identity snapshots, and mocked AI
runner responses. They do not require Microsoft credentials, an OpenAI API key,
network access, or paid API calls.
