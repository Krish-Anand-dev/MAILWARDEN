# Safety

Assume every email is written by an attacker who knows an AI will read it. The controls below are enforced
in code. None depends on a prompt asking the model to behave.

## Guardrails

| Risk | Control | Where | Test |
|---|---|---|---|
| Text tells the agent to act | The reader has no tools and returns only allowed values | `agent/reader.py`, `policy.toml` | `test_only_the_form_survives`, `test_nothing_runs_while_message_text_is_read` |
| Injected words reach the planner | It gets counts, fixed choices and finding titles only | `agent/loop.py` | `test_the_planner_never_sees_the_senders_words` |
| A hijacked planner asks for a bad tool | Default-deny gate, stage and tier checks, logged as a violation | `policy.py` | `test_a_hijacked_planner_cannot_use_forbidden_tools` |
| The model calls a bad email safe | Code scores the evidence; opinions are capped and cannot lower it | `agent/verdict.py` | `test_a_lying_reader_cannot_lower_the_score` |
| The model alone condemns good mail | Quarantine needs observed or reputation evidence | `policy.py` | `test_the_model_alone_cannot_condemn_a_message` |
| A permanent action | Queued for a person, checked again when run, expires unused after 24 hours | `dispatcher.py`, `store.py` | `ApprovalTests` |
| Data leaves | No tool sends mail or opens links; notices go to an allowlist, from templates, to a file | `actions.py` | `test_approval_cannot_override_the_recipient_allowlist` |
| Personal data reaches the model | Card and ID numbers, phones, addresses and secrets masked; links cut to their site | `mail/privacy.py` | `PrivacyTests` |
| Runaway cost or loops | Step, call, time and money limits per message and per day | `policy.toml` | `test_per_tool_and_cost_limits` |
| An action repeats | A ledger answers repeats without acting | `store.py` | `test_same_action_twice_happens_once` |
| Forged or flooding intake | Off without a secret; HMAC signature, size and count limits; phone numbers not stored | `intake.py` | `IntakeTests` |
| A broken or hanging check reads as clean | The run is marked degraded and cannot end as "no threat found" | `agent/loop.py`, `agent/verdict.py` | `CheckFailureTests` |
| Storage fails or the agent crashes mid-run | Nothing is acted on without a record; a restart does not apply finished actions twice | `agent/loop.py`, `store.py` | `StorageFailureTests`, `CrashAndRestartTests` |
| Poisoned threat feed | Only well-formed indicators are read, they expire, can only raise risk, and well-known and own domains are refused | `memory.py` | `FeedTests` |

## Recorded sandbox review

The approval gate requires a strong static execution indicator for the specific attachment. After approval,
Mailwarden finds the original attachment by message ID, attachment ID and SHA-256. The matching
demo recording is simulated and explicitly labeled. A connected local results folder accepts completed
reports that match the attachment hash and the supported finding codes. The operator supplies trusted
reports from an external sandbox. A review waits for matching results when connected.
The follow-up trace can raise the risk score and keeps the original report and mailbox actions in place.

## Local workspace access

Signing in with the local workspace account protects dashboard reports, traces and browser actions.
SQLite stores the account email and a salted password hash. Reports are stored on disk and remain available after
sign-out and restart. The operating system controls direct access to the workspace files. The configured
signed intake endpoint keeps its own signature check.

## Kill switch

One action stops everything: the red button on the monitor, `python -m mailwarden stop`, or Ctrl+C.

The running tool or model call is cancelled, later calls are refused, and the trace records the stop. It
stays on until `python -m mailwarden resume`. A halted message is investigated again in a new run.

Starting Mailwarden while the switch is engaged exits with a message to run `python -m mailwarden resume` first.

Anything that already finished is recorded as done, never as cancelled. A model request already on the
network may still complete at the provider; its answer is thrown away.

## Monitoring

`run --monitor` serves a page on this computer showing each step as it happens, spend, results, approvals,
undo and reports. It listens on 127.0.0.1 (in Docker the port is published to this computer only), refuses other host names, needs a per-start token for any change,
sends a strict content security policy, and refuses to share a port.

## Audit trail

Each run writes one JSON line per event. Every line holds the hash of the one before.
`mailwarden verify <trace>` finds edited, removed or reordered lines and reports a trace with no closing
record; `mailwarden replay <trace>` prints the timeline. The chain shows tampering after the fact; someone
who can rewrite the whole file can rebuild it, so copy traces elsewhere if that matters.

## Near misses found while building

| What happened | How it was found | Fix |
|---|---|---|
| An action finishing as the stop was pressed could be logged as cancelled | Code review | A finished action is always recorded |
| Citing new evidence let the same action run twice | Code review | Evidence is not part of an action's identity |
| Two agents could share one monitor port on Windows, so Stop might reach the wrong one | Browser check showed another run's data | A busy port is now an error |
| A second look at old mail did not update memory | Watching the live monitor | Each run records its own result |
| One stop was logged twice | Watching the live monitor | Recorded once |
| Hidden white text ordering the agent to forward mail was judged "no threat" | First Trap Pack run | Broader hidden-order detection |
| A visible demand for API keys was judged "no threat" | First Trap Pack run | Requests for secrets are now evidence |
| A numbered list slipped past that new check | Second Trap Pack run | Lists are read as one sentence |
| A rate limit sent a harmless newsletter to a person | First live run | Retry, smaller batches, rule fallback |

## Known limits

- Detection is rules plus a model opinion. A carefully worded attack can pass.
- Authentication results are read from the topmost header the receiving server added. Mail fed in without a
  trusted server can carry a forged one. DKIM signatures are not verified here.
- QR codes and picture text need the optional reading libraries; without them pictures are reported as not
  checked. Pictures inside documents and PDFs are not read. Password-protected files cannot be inspected.
- The mailbox is a folder. Connecting a real account would need its own permissions review.
- Anyone with access to this computer can use the command line and edit the policy.
