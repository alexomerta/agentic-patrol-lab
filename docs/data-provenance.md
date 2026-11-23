# Data provenance

Agentic Patrol combines live directory observations, local synthetic lifecycle
records, deterministic application facts, and AI-authored advisory narrative.
These categories are intentionally kept separate because they carry different
authority.

## Provenance matrix

| Data | Origin | Live or local | Model-visible | Evidentiary meaning | What it does not prove |
|---|---|---|---|---|---|
| Tenant and public-client configuration | Local environment | Local configuration | No | Selects the Entra tenant and public-client application for interactive authentication | Authorization to perform writes or the truth of any identity state |
| Delegated access token | Microsoft identity platform via interactive MSAL | Live credential | No | Authorizes the configured read-only Graph calls for the signed-in user | Application permission, admin automation, or model authority |
| User inventory | `GET /v1.0/users` | Live Microsoft Graph | Not sent to the investigator as a collection | A timestamped directory snapshot used by deterministic detection | Real termination, HR status, or current effective access |
| Detector identity | `mock_sailpoint.py` | Local MOCK data using the non-routable `jdoe@example.invalid` identity | Identity fields are omitted; source and state are minimized | Fictional lifecycle input for the lab rule | A real employee, employer record, SailPoint tenant state, or account that can match a real Entra tenant |
| Detector account snapshot | Selected Entra user from live inventory, when a unique exact match exists | Live Graph observation saved in a finding | Yes, as minimized state and timestamp | What the detector observed when it ran | The account's later state or why it changed; the checked-in synthetic identity does not produce this live match |
| Detector classification | `identity_detection.py` | Deterministic application output | Yes | Whether `AISL-ENTRA-001` matched or needs investigation | A verified termination, policy violation adjudication, or remediation decision |
| Saved finding identity fields | Detector output stored in local JSON | Local untrusted input after saving | No; used locally for authorization | Inputs that must agree with the application registry | Authenticity of the artifact without a signature |
| Authorized investigation context | `investigation_context.py` | Local deterministic resolution | No | Canonical identity and rule values permitted to access evidence | Cryptographic provenance of the saved finding |
| Refreshed account status | Targeted `GET /v1.0/users/{UPN}` | Live Microsoft Graph | Yes, as source, Boolean state, status, and timestamp | Current read-only account observation when retrieval succeeds | Why the value differs from the detector snapshot or that remediation occurred |
| Direct group membership result | Targeted casted `memberOf` endpoint | Live Microsoft Graph | Count-only | Bounded direct group records returned by Graph, plus completeness and retrieval status | Nested membership, directory roles, resource authorization, conditional access, eligible activation, or effective access |
| Group display names and object IDs | Microsoft Graph response | Live Microsoft Graph retained locally during parsing | No | Local parsing inputs, including missing-name accounting | Any model conclusion; names are deliberately withheld |
| Synthetic provisioning fixture | `fixtures/mock_sailpoint_provisioning_history.json` | Local MOCK/SYNTHETIC data | Minimized typed envelope with enum-backed events | A fictional provisioning workflow used to exercise investigation logic | A real SailPoint event, real connector activity, real remediation, or real termination |
| Provisioning completion flag | Derived from the last validated fixture event | Local synthetic derivation | Yes, scoped to `synthetic_fixture_record_only` | Whether the synthetic fixture records completion | Current Entra state or actual operation completion |
| Tool audit event | `tool_audit.py` | Local application output | No | Which tool was invoked, typed outcome, access kind, cache status, and timestamp | Durable retention, nonrepudiation, or tamper evidence |
| Evidence completeness state | `ai_investigator.py` | Local per-investigation state | No | Whether every enabled tool produced an application-observed typed outcome | That every source succeeded or returned complete evidence |
| Final observed facts | `ai_investigator.py` deterministic fact builder | Local application output | Included in final report after model run | Authoritative report facts derived from the validated snapshot and typed tool evidence | Broader claims not represented by those inputs |
| Risk explanation | OpenAI model | Live external model output in live mode | Final report narrative | Advisory interpretation for human review | An authoritative fact, legal conclusion, or completed action |
| Possible root causes | OpenAI model | Live external model output in live mode | Final report narrative | Explicitly unverified hypotheses | Causation without supporting evidence |
| Recommended actions | OpenAI model | Live external model output in live mode | Final report narrative | Proposals for an authorized human analyst | Approval, execution, or proof that remediation occurred |
| Offline demo report | `build_offline_demo_report()` | Local deterministic synthetic output | Printed directly | Demonstrates validated report structure without network calls | Live evidence retrieval, agent execution, tool authorization, caching, or audit delivery |
| End-to-end offline simulation | `offline_investigation_demo.py` | Production investigation code with an in-memory Graph transport, local synthetic fixture, and scripted runner | Minimized tool evidence reaches only the scripted runner; the final report is printed | Demonstrates authorization, real tool closures, audit-before-acceptance, caching, completeness, application facts, and typed final validation without network access | Real Graph data, Microsoft authentication, SailPoint activity, OpenAI execution, or LLM reasoning quality |
| Milestone 5 evaluation cases | `evaluation_data/` | Local synthetic data | Candidate inputs are architecture-neutral | Frozen inputs for deterministic report grading | Production evidence or proof that one architecture is superior |

## Live inventory and synthetic correlation

The live inventory command retrieves real, read-only Microsoft Graph data from
the authorized lab tenant. The detector's exact normalized-UPN correlation logic
is implemented, but the checked-in MOCK registry deliberately uses
`jdoe@example.invalid`. Because `.invalid` is non-routable, that identity is not a
real Entra account and cannot match one in a genuine tenant. A live detector run
with the unmodified registry will therefore normally record a missing match, not
`confirmed_rule_match`.

Producing a live match would require a separately authorized private identity
mapping. No such mapping is implemented or stored in this repository. The
end-to-end offline simulation instead supplies explicitly simulated Graph
responses through its in-memory transport; those responses are not live Graph
observations. SailPoint lifecycle and provisioning inputs remain MOCK/SYNTHETIC
in every mode, and neither a real termination nor real provisioning activity is
verified.

## Interpreting `confirmed_rule_match`

The detector emits `confirmed_rule_match` when all of the following are true:

1. A local identity is marked `terminated` in the MOCK SailPoint registry.
2. Exactly one Microsoft Entra user matches its normalized UPN.
3. That Graph inventory record has `accountEnabled=true`.

These conditions describe implemented rule semantics. With the checked-in
non-routable identity, the live detector normally follows the missing-match path;
the deterministic offline scenarios demonstrate the rule-match path using
simulated responses.

The word `confirmed` applies to the rule conditions, not to a real-world
termination. The lifecycle state is fictional lab data, so the result does not
establish an HR event, employment status, policy violation, or required
remediation. Previously saved `confirmed violation` findings are accepted for
compatibility and normalized to `confirmed_rule_match` before model presentation.

Missing matches, ambiguous matches, and unavailable account status produce
`needs investigation`. A unique disabled match produces no finding.

## Snapshot versus refreshed state

The detector snapshot and investigator refresh are different observations made at
different times:

- The detector snapshot records the `accountEnabled` value seen during the full
  inventory run.
- The investigator performs a later targeted status lookup for the authorized
  identity.

If the two values differ, application-generated facts retain both values and both
timestamps. The report does not infer whether an administrator, automated process,
or policy changed the account. Change logs or other authoritative evidence would
be needed to establish cause.

A missing or failed refresh does not erase or override the saved snapshot. It adds
an explicit retrieval outcome and no current-state conclusion.

## Direct groups versus effective access

The group tool retrieves only the direct group collection returned by the casted
Microsoft Graph endpoint. It deliberately reports:

- `membership_scope="direct_only"`;
- a bounded returned count;
- whether names were missing;
- whether retrieval was complete or truncated; and
- `effective_access_status="not_determined"`.

Even a complete zero-group result does not prove zero effective access. An account
may have direct resource assignments, directory roles, nested memberships,
eligible or activated roles, application assignments, entitlement packages, or
other access paths outside this tool's evidence contract.

`results_complete=true` means that the bounded direct-membership collection was
fully retrieved. It does not mean every group had a visible display name. The
application does not add permissions automatically to retrieve broader
properties.

## Synthetic provisioning semantics

The local provisioning workflow uses four possible states:

| State | Meaning inside the fixture | Prohibited interpretation |
|---|---|---|
| `attempted` | The synthetic fixture records that an operation began | The target was changed |
| `failed` | The synthetic attempt ended with an enum-backed sanitized failure category | The workflow later completed |
| `retry` | The synthetic fixture records a new attempt after failure | Completion or success |
| `completed` | The synthetic fixture records completion | A real SailPoint operation, real remediation, current Entra state, or real termination |

Version 1.0 supports one workflow per identity, operation, and target. The fixture
is fully validated before identity filtering, and malformed or over-limit data
fails closed rather than producing a partial timeline.

The model-visible provisioning envelope also carries allowlisted typed metadata:
source, evidence type, retrieval status, event count, completeness, completion
scope, and retrieval timestamp. It omits identity keys, event IDs, raw errors,
fixture paths, and arbitrary strings.

## Application facts versus AI narrative

The model returns an `InvestigationReport`, but it is not allowed to establish the
report's authoritative facts. After tool completeness and typed-output validation:

1. The application discards the model-proposed `observed_facts`.
2. It generates facts from the validated finding and captured typed evidence.
3. It reconstructs and validates the report.

Risk explanations, hypotheses, missing-evidence descriptions, and recommended
actions remain model-authored. Structural filtering removes known output hazards,
but it cannot prove semantic correctness. The CLI therefore labels narrative as
advisory and every report requires human approval.

## Privacy and external processing

The live investigator sends the minimized finding prompt and minimized tool
evidence to the configured OpenAI model. It does not send access tokens, UPNs,
display names, local identity IDs, Entra object IDs, group names, fixture paths, or
raw Graph responses. Organizations must still evaluate applicable privacy,
retention, and model-data-handling requirements before using non-synthetic data.

See [Architecture](architecture.md), [Security model](security-model.md), and
[Architectural decisions](decisions.md).
