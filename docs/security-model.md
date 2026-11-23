# Security model

Agentic Patrol is designed as a constrained, read-only IAM investigation lab.
Security decisions that affect identity selection, evidence provenance,
completeness, and report facts are owned by deterministic application code rather
than the AI model.

This model covers the implemented single-agent workflow. It is not a claim of
production certification or complete semantic safety.

## Security objectives

1. A modified saved finding cannot redirect evidence tools to an identity outside
   the application-owned MOCK registry.
2. The model cannot choose an identity, fixture path, Graph URL, permission, or
   write operation.
3. Every enabled evidence source has an application-observed invocation outcome
   before a report is accepted.
4. Unsuccessful or incomplete retrieval is never promoted into stronger evidence.
5. Model-authored narrative cannot replace application-generated observed facts.
6. No report can disable human approval or execute remediation.
7. Every actual tool invocation must deliver a sanitized process-local audit event
   before its evidence is accepted or cached.

## Trust boundaries

| Boundary | Untrusted or external input | Deterministic control | Residual limitation |
|---|---|---|---|
| Saved finding file | JSON that may be malformed, oversized, stale, or modified | 256 KiB and 25-finding limits; strict fields and types; UTC timestamp validation; safe-string checks; deterministic finding ID | A valid file is not cryptographically signed |
| Parsed finding to authorized context | Identity ID, name, UPN, rule state, and classification | Exact resolution against the local MOCK registry and detector contract before authentication or evidence access | Registry consistency proves allowlist membership, not artifact provenance |
| Model to evidence tools | Tool-call decisions | Three zero-argument closures capture the authorized identity and fixed repository; no identity parameter exists | The model may skip a tool, which causes the investigation to fail closed |
| Microsoft Graph to typed evidence | External JSON, statuses, names, next links, and HTTP failures | GET-only requests, selected fields, typed parsing, redirect refusal, URL validation, timeouts, and pagination bounds | Graph can be stale, permission-limited, unavailable, or eventually consistent |
| Local fixture to typed evidence | A repository file that could be malformed or tampered with | Fixed path, bounded read, strict schema/enums, whole-fixture validation, chronology and state-machine checks | The fixture is local synthetic evidence, not a signed SailPoint export |
| Tool result to evidence state | Success, failure, cache hit, or exception | Sanitized audit delivery must succeed before cache population or evidence recording | Process-local audit is not durable retention |
| Model output to final report | Structured fields plus free-form narrative | Pydantic literals, bounded strings, sensitive-pattern checks, mandatory approval, deterministic replacement of observed facts | Structural validation cannot prove narrative semantic correctness |
| Report to terminal or JSON | Potential terminal controls or sensitive narrative | Revalidation before output and generic CLI failures | A human still must evaluate recommendations and explanations |

## Threat scenarios

### Identity substitution and cross-finding access

**Threat.** An attacker modifies a saved finding's UPN, MOCK identity ID, display
name, rule, target, lifecycle state, or detector state so that a tool queries a
different directory object or fixture identity. Separately, a code caller may
fabricate or modify a typed finding or authorization context with a stale or
forged deterministic finding ID. Saved detector JSON does not contain a
caller-supplied finding ID; the parser computes it from the saved fields.

**Mitigations.**

- Saved findings are parsed into an allowlisted type.
- The parser computes the deterministic finding ID, and authorization recomputes
  and validates it. Manually constructed or modified typed findings and contexts
  cannot rely on a stale ID.
- `authorize_investigation_finding()` resolves the immutable MOCK identity ID
  against the application-owned registry.
- Display name, normalized UPN, lifecycle state, source, rule, target,
  classification, severity, reason, match count, snapshot state, and deterministic
  finding ID must be internally consistent.
- UPN is a consistency check, not a fallback identity key.
- Authorization occurs for all saved findings before live environment loading,
  Microsoft authentication, repository access, or model invocation.
- Public tool builders authorize an `InvestigatorFinding`; internal context-bound
  helpers revalidate the frozen context.
- Each model-visible tool has an empty parameter schema and captures its authorized
  identity in a closure.

**Residual limitation.** The local registry is an application allowlist. It does
not cryptographically prove that the saved finding was emitted by a trusted
detector or remained unmodified in storage. Signed findings are deferred.

### Prompt injection through finding data

**Threat.** A saved finding contains instructions, credentials, control
characters, or identity identifiers intended to redirect model behavior or leak
data.

**Mitigations.**

- The input parser rejects unexpected fields, secret-like keys, control
  characters, credential-shaped values, direct identifiers in model-visible
  strings, and strings longer than the configured limit.
- Detector rule, reason, classification, state, and source must match the
  deterministic contract rather than arbitrary finding text.
- The prompt excludes the correlation UPN, display name, local identity ID, and
  optional Entra object IDs.
- The prompt explicitly frames the finding JSON as evidence rather than
  instructions.
- Tool parameters cannot be injected because the tools take no arguments.
- The model has no handoff or remediation tool.

**Residual limitation.** Prompt instructions are defense in depth, not an
authorization boundary. Novel semantic manipulation may still affect advisory
narrative, so narrative requires human review.

### External group data and prompt injection

**Threat.** A Microsoft Entra group display name contains model instructions or
sensitive content.

**Mitigations.** Group names are parsed and bounded inside the application but
are never serialized to the model for `AISL-ENTRA-001`. Model-visible group
evidence is count-only and labels names as not exposed. Object IDs and the UPN are
also omitted.

**Residual limitation.** Count-only direct membership does not describe nested
groups, directory roles, resource assignments, conditional access, entitlement
activation, or actual effective access.

### Missing, failed, malformed, or stale evidence

**Threat.** A lookup fails, returns a malformed account state, is permission
denied, or returns partial/stale data, and the report interprets that as disabled,
no access, or completed remediation.

**Mitigations.**

- Account status distinguishes `retrieved`, `not_found`, and `failed`.
- A retrieved status requires a strict Boolean `account_enabled`; missing, null,
  string, and numeric states fail closed.
- Group evidence distinguishes `retrieved`, `not_found`, `permission_denied`,
  `failed`, and `truncated`.
- Truncated group results are explicitly incomplete and retain only the bounded
  returned count.
- Every group result states `direct_only` and
  `effective_access_status="not_determined"`.
- Provisioning `not_found` and `failed` outcomes cannot assert completion.
- Failed refreshed status preserves the saved detector snapshot rather than
  overriding it.
- Every enabled tool starts as `not_invoked`; skipped tools prevent report
  completion.

**Residual limitation.** Successful Graph retrieval is a timestamped observation,
not proof of immediate consistency. The advanced group query uses
`ConsistencyLevel: eventual`, so recent directory changes may not yet appear.

### Snapshot and refreshed-state conflict

**Threat.** The detector snapshot says enabled while a later Graph lookup says
disabled, or the reverse, and the model silently chooses one state or claims a
remediation occurred.

**Mitigations.** Application-generated facts preserve both values and their
timestamps, label a disagreement as a conflict, and explicitly avoid causal or
remediation inference. The model's proposed observed facts are discarded.

**Residual limitation.** The system does not retrieve change logs or determine
why the state changed. That remains missing evidence for a human investigator.

### Synthetic provisioning promoted to real activity

**Threat.** Local fixture events are represented as actual SailPoint activity,
actual remediation, or proof of a real-world termination.

**Mitigations.**

- Source and evidence-type fields explicitly say `MOCK/SYNTHETIC` and `synthetic`.
- Evidence is correlated by the local MOCK identity ID and retrieved from a fixed
  application-owned path.
- The serializer omits identity keys, event IDs, paths, raw errors, and arbitrary
  text.
- Completion is scoped as `synthetic_fixture_record_only`.
- The final report requires `sailpoint_evidence_type="mock"` and
  `real_world_termination_status="not_verified"`.
- Application-generated facts describe fixture state as synthetic.

**Residual limitation.** Fixture consistency is not signed provenance, and no real
SailPoint tenant is queried.

### Audit omission or misleading cache status

**Threat.** A tool returns or caches evidence even though its audit event was not
delivered, or a cached invocation is reported as a source request.

**Mitigations.**

- Live CLI wiring explicitly creates a stream audit sink.
- Missing sink configuration fails closed.
- The sink synchronously writes one JSON event, detects short writes, and flushes.
- Observable write and flush failures raise a sanitized `AuditDeliveryError`.
- Evidence is cached and added to the completeness tracker only after audit
  delivery succeeds.
- Typed access-kind validation enforces the permitted combinations for
  `graph_request`, `local_fixture_read`, and `cache_hit`.
- Audit records contain no UPN, identity ID, display name, group name, event ID,
  failure category, fixture path, credential, continuation token, or raw
  exception.

**Residual limitation.** A flush confirms process-local stream delivery only.
Stderr is not durable, acknowledged by an external service, tamper-evident, or
centrally retained. A partial write or flush failure may leave a partial/duplicate
record, and retry may repeat the underlying source read.

### Concurrent investigations

**Threat.** Two investigations on one `IdentityInvestigator` instance share a
mutable agent, prompt, context, tool closure, or cache and cross identity
boundaries.

**Mitigations.** Each call to `investigate()` builds and passes a method-local
agent to the runner. Authorized context, evidence state, tool closures, and caches
are local to that call. The retained `self.agent` reference exists for inspection
and debugging but is not read to execute the run.

**Residual limitation.** The default stderr audit stream does not add a durable
investigation correlation identifier. Its sanitized schema is designed for
source/outcome observability rather than full distributed tracing.

### Model-authored unsupported facts or unsafe narrative

**Threat.** The model claims that termination was verified, remediation occurred,
human approval is unnecessary, or sensitive identifiers should be displayed.

**Mitigations.**

- `InvestigationReport` uses literal typed fields for MOCK evidence, unverified
  termination, and `human_approval_required=true`.
- Root causes must be labeled `unverified hypothesis`.
- Model-authored observed facts are replaced with deterministic application facts.
- Narrative is length-bounded and rejected for unsafe Unicode control characters,
  credential shapes, direct identity identifiers, continuation-token shapes,
  filesystem paths, or protected bound identity values.
- Reports are reconstructed and revalidated before text or JSON rendering.
- Both output formats label narrative as advisory and requiring human review.
- The investigator's Agents SDK `RunConfig` sets `tracing_disabled=true` and
  `trace_include_sensitive_data=false` for the model run. This scoped setting does
  not claim that all application, HTTP, provider, or platform telemetry is
  disabled.

**Residual limitation.** Structural filters cannot prove semantic truth, detect
every contradiction, or guarantee that recommendations are useful. Safe-looking
free text may still be mistaken or misleading. Human semantic review is a
required control, not a ceremonial flag.

### Unauthorized remediation

**Threat.** The model or CLI disables a user, changes groups, rotates credentials,
or otherwise acts on a recommendation.

**Mitigations.** The Graph client implements only GET-based operations used by the
lab. The agent exposes only the three evidence tools, has no handoffs, and cannot
modify identities, groups, roles, or credentials. Recommended actions are report
text only. No remediation executor exists.

## Authentication and permission boundary

- Authentication uses MSAL `PublicClientApplication` and interactive delegated
  sign-in.
- Requested scopes are only `User.Read` and `User.Read.All`.
- The repository contains no client-secret flow or application permission.
- Access tokens remain in the local `GraphClient` instance and are not displayed
  or sent as model evidence.
- A group endpoint 403 becomes typed `permission_denied`; the application does not
  request broader scopes automatically.

## Human approval boundary

Human approval is mandatory in the typed schema. It means a human must evaluate
the evidence, the model's hypotheses, missing evidence, privacy implications, and
recommended actions through an established process. The application does not
collect, record, or enforce a completed approval decision; the typed flag is a
requirement, not proof that review occurred. The lab does not provide an approval
workflow, ticketing integration, or remediation mechanism.

## Reproducible offline validation

Python 3.13 is the supported and tested environment. The complete dependency
graph is version-pinned with SHA-256 hashes, and the GitHub Actions workflow uses
read-only repository permissions. Test and demonstration steps receive no
Microsoft, OpenAI, or SailPoint credentials; checkout uses a read-only GitHub
token that is not persisted.

The workflow runs the complete mocked and synthetic test suite plus both offline
demonstrations. Invalid proxy settings and fresh-process network-denial tests are
defense-in-depth controls, not OS-level isolation. A GitHub-hosted runner remains
network-capable while installing dependencies and executing the workflow.

## Publication and operational limitations

The project remains a prototype and makes no production-readiness claim. Its
SailPoint identity and provisioning evidence is MOCK/SYNTHETIC, no real-world
termination is verified, and no automatic remediation or deployed human-approval
workflow exists. Audit delivery confirms only a process-local write and flush; it
is not durably guaranteed or tamper-evident. The end-to-end offline simulation
exercises production authorization, tools, audit ordering, completeness, and
report finalization, but its Graph transport and model runner are simulated and
do not validate real provider behavior.

The repository remains private. Current tracked source uses the non-routable
synthetic identity `jdoe@example.invalid`; it no longer contains the former
genuine tenant domain in current source or tests. Reachable historical commits
still contain that former domain and genuine lab tenant/client identifiers, and
historical commit metadata still contains a personal author/committer email.
Current-source sanitization does not remove historical data. Separately authorized
history remediation and independent fresh-clone scanning remain required before
public release. See the intended [security reporting policy](../SECURITY.md);
GitHub private vulnerability reporting must still be enabled and verified.

See [Architecture](architecture.md), [Data provenance](data-provenance.md), and
[Architectural decisions](decisions.md).
