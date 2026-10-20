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
requires an exact UPN match. Exactly one enabled Entra match for a terminated
identity is a confirmed high-severity violation. Missing matches, duplicate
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
one tool-less OpenAI Agents SDK agent (ai_investigator.py)
             |
             v
typed, advisory investigation report
```

Generate findings and investigate them as separate commands:

```bash
python detect_lifecycle_risk.py --json > findings.json
python investigate_findings.py --input findings.json
```

Use `--json` on the investigator for machine-readable output. Override the model
with `--model` or `OPENAI_INVESTIGATOR_MODEL`; the default is `gpt-6-luna`, chosen
for this focused, cost-sensitive task.

The network-free demo uses a synthetic finding and deterministic example report.
It does not authenticate to Graph, invoke OpenAI, or require an API key:

```bash
python investigate_findings.py --offline-demo
```

### AI security limitations

- Detection remains deterministic. The agent explains an existing finding and
  cannot create or change the violation classification.
- The model receives a minimized allowlist of finding fields. Secret-like JSON
  keys are rejected; MSAL tokens and clients never cross the AI boundary.
- The single agent has no tools or handoffs. It cannot modify users, groups,
  roles, credentials, or any other system. Each run is limited to one turn.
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
