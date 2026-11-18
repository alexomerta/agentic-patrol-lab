# Architectural decisions

These decisions describe the current implementation and the tradeoffs behind it.
They are intentionally concise so they can support design reviews and technical
interviews.

## 1. Keep one investigator until specialists demonstrate measurable value

**Decision.** Use one OpenAI Agents SDK investigator with no handoffs. Do not add
production multi-agent orchestration yet.

**Rationale.** The investigation has one narrow rule and three bounded evidence
sources. A single agent keeps authorization, evidence completeness, audit order,
latency, cost, and tests understandable. Milestone 5 created a frozen offline
evaluation foundation so a future specialist design can be compared against the
same evidence instead of being adopted on intuition.

**Tradeoff.** Specialist agents might eventually improve domain-specific
reasoning or failure isolation, but they would add model calls, tokens, latency,
cross-agent trust, conclusion-merging logic, and more opportunities for unsupported
claims. No comparative superiority has been demonstrated.

## 2. Authorize identities in deterministic application code

**Decision.** Resolve each saved finding against the application-owned MOCK
identity registry before authentication, model invocation, or evidence access.

**Rationale.** Identity selection is a security boundary. The application can
compare the immutable MOCK identity ID and detector attributes exactly; a model
cannot provide the same guarantee. Unknown, malformed, conflicting, or substituted
identity data therefore fails closed.

**Tradeoff.** Exact registry and detector-contract matching is intentionally
strict and may reject legitimate findings after the detector schema changes. Such
changes require an explicit compatibility update. Registry consistency is an
allowlist check, not cryptographic provenance.

## 3. Expose zero-argument, finding-bound tools

**Decision.** All three evidence tools have empty model-visible parameter schemas
and capture the authorized identity in per-investigation closures.

**Rationale.** The model can decide whether and when to call a tool, but it cannot
substitute a UPN, identity ID, Graph URL, or fixture path. The closure also creates
a natural boundary for independent per-investigation caches.

**Tradeoff.** Each investigation needs new tool objects, and the tools cannot serve
arbitrary exploratory queries. That loss of flexibility is appropriate for the
narrow lifecycle rule.

## 4. Make application-generated observed facts authoritative

**Decision.** Discard model-authored `observed_facts` and rebuild them from the
validated finding plus typed evidence captured by the tools.

**Rationale.** Structured output alone does not prevent a model from inventing a
fact or promoting synthetic evidence into a real event. Deterministic fact
generation preserves source, status, completeness, timestamp, and synthetic scope
without relying on wording compliance.

**Tradeoff.** Facts are less stylistically flexible and require code changes when
new evidence contracts are introduced. Free-form risk explanation and
recommendations remain model-authored and still require human review.

## 5. Preserve both detector snapshot and refreshed account state

**Decision.** Treat the saved `accountEnabled` snapshot and targeted Graph refresh
as separate timestamped observations.

**Rationale.** Directory state can change between detection and investigation. A
later value should not silently rewrite the historical detector input. When values
conflict, application facts retain both and explicitly avoid inferring cause or
remediation.

**Tradeoff.** The report may expose unresolved temporal conflict instead of a
single simple answer. Resolving the cause requires evidence not currently
retrieved, such as directory change logs or an authoritative workflow record.

## 6. Use synthetic provisioning history instead of a SailPoint connection

**Decision.** Read a fixed, application-owned, strictly validated
MOCK/SYNTHETIC JSON fixture correlated by the local identity ID.

**Rationale.** The fixture exercises provisioning-state reasoning, typed
provenance, failure semantics, and evidence minimization without employer data,
SailPoint credentials, tenant access, or a real termination. Strict chronology
and transition validation prevents malformed timelines from being presented as
trustworthy evidence.

**Tradeoff.** The workflow does not demonstrate SailPoint API authentication,
tenant schemas, connector behavior, or real operational provenance. A synthetic
`completed` state proves only what the fixture records.

## 7. Deliver audit before accepting or caching evidence

**Decision.** A tool must synchronously deliver its sanitized audit event before
the result enters the cache, updates completeness state, or returns to the model.

**Rationale.** This prevents an unaudited read from becoming accepted evidence or
being mislabeled as a later cache hit. Access kinds distinguish Graph requests,
local fixture reads, and cache hits. Audit failures are observable and fail the
tool closed.

**Tradeoff.** A write or flush failure can cause a retry to repeat the source read,
and a partial/duplicate event may remain in the stream. The current stderr sink
confirms process-local write and flush only; it is not durable or tamper-evident.

## 8. Require every enabled evidence source to be observed

**Decision.** Initialize each enabled tool as `not_invoked` and reject the report
if any state remains unobserved after the agent run.

**Rationale.** Model tool choice cannot silently turn missing evidence into a
completed investigation. Typed results preserve the difference between
`not_found`, `permission_denied`, `failed`, `truncated`, and successful retrieval.

**Tradeoff.** A model that fails to call a required tool produces no report even
if other evidence is useful. The design favors completeness transparency over a
best-effort narrative.

## 9. Minimize group evidence to counts for the lifecycle rule

**Decision.** Parse direct group names locally but expose only counts,
completeness, scope, and retrieval status to the model.

**Rationale.** Group names are untrusted external strings and are not required to
explain the current lifecycle mismatch. Count-only evidence reduces unnecessary
PII and prompt-injection surface. The result always states that effective access
is not determined.

**Tradeoff.** The investigator cannot identify a specific sensitive group or rank
group-based risk. A future rule requiring names would need a separately authorized
and minimized evidence contract rather than an unrestricted option.

## 10. Keep human approval mandatory

**Decision.** The report schema requires `human_approval_required=true`, and the
codebase contains no remediation executor.

**Rationale.** Identity changes can affect employment, access, and business
operations. Current evidence combines live directory observations with fictional
lifecycle data and model-authored narrative, so autonomous action would be
unjustified.

**Tradeoff.** The lab stops at analysis and recommendations. It does not automate a
ticket, approval workflow, containment step, or account change.

## 11. Use delegated public-client authentication

**Decision.** Request only delegated `User.Read` and `User.Read.All` through MSAL
interactive authentication.

**Rationale.** A public-client flow avoids stored client secrets and keeps every
live run tied to a signed-in user's consent and tenant policy. A group read that
is not permitted becomes `permission_denied`; the application does not escalate
permissions automatically.

**Tradeoff.** Live commands require user interaction and may not work unattended.
This lab does not demonstrate service-principal operation.

## 12. Keep the existing offline demo intentionally small

**Decision.** Retain `--offline-demo` as a deterministic report-format
demonstration rather than presenting it as a simulated live investigation.

**Rationale.** The path reliably demonstrates parsing, typed report shape, MOCK
provenance, and mandatory approval without credentials or external services.

**Tradeoff.** It does not demonstrate agent execution, authorization-context
construction, evidence tools, audit delivery, caching, or completeness. Those
control paths are demonstrated separately by `offline_investigation_demo.py`,
whose Graph transport and model runner are explicitly simulated. The scripted
runner does not demonstrate LLM reasoning or real provider behavior.

See [Architecture](architecture.md), [Security model](security-model.md), and
[Data provenance](data-provenance.md).
