# Mailwarden: the agent

**Track:** Inbox & Calendar.
**Job:** handle each new email without a person: investigate it, act on what can be undone, ask about
what cannot, and leave a report and a trace.

## Trigger

- A new `.eml` file in `mailbox/inbox` (the watcher checks every two seconds).
- A forwarded text message: a `.txt` file there, the `forward` command, or the signed web intake.
- An `.eml` file a person uploads on the dashboard.
- A new threat feed in `data/intel/` that matches previously handled mail still in the inbox (retro-hunt).

## Architecture

```
new mail ─► parse (code) ─► reader (model, no tools) ─► planner (model, picks checks)
                                                             │
          report ◄─ remember ◄─ act ◄─ verify ◄─ judge ◄─ checks
                                 │        (code)    (code)
                    reversible: done now     irreversible: approval queue

every tool call ─► policy gate ─► dispatcher ─► hash-chained trace ─► live monitor
                        ▲              ▲
                   policy.toml     kill switch
```

## Who decides what

| Decision | Made by | Why |
|---|---|---|
| What the email asks for | Reader model, as a fixed form | It sees hostile text, so it can do nothing else |
| Which check to run next | Planner model, from findings only | Never sees the message's words |
| That essential checks run | Code | A skipped check cannot change a result |
| Score and verdict | Code | Text cannot talk it round |
| Which actions follow | Code, from the verdict | The model cannot choose to delete or send |
| Whether a call is allowed | Policy gate | Default deny |
| Irreversible actions | A person | `approve`, or the monitor |

So the model chooses where to look and offers an opinion. It does not hold the controls. This is a
deliberate limit on autonomy.

## Tools and permissions

| Tool | Does | Permission |
|---|---|---|
| `check_auth` | Reads the receiving server's SPF, DKIM and DMARC results | Runs alone, read only |
| `trace_route` | Follows the delivery route | Runs alone, read only |
| `inspect_sender` | Lookalike domains, display-name and Reply-To tricks | Runs alone, read only |
| `inspect_urls` | Judges links as text; never opens them | Runs alone, read only |
| `inspect_content` | Hidden instructions, requests for secrets | Runs alone, read only |
| `decode_qr` | QR codes and words in pictures; addresses are judged, never opened | Runs alone, read only |
| `analyze_attachment` | Real file type, double extensions, macros, calendar errors; never runs files | Runs alone, read only |
| `extract_iocs` | Addresses, domains, links, file hashes | Runs alone, read only |
| `correlate_campaign` | Compares with past mail and threat feeds | Runs alone, read only |
| `map_attack` | Maps findings to MITRE ATT&CK, citing evidence | Runs alone, read only |
| `label_message`, `quarantine_message` | Label or move mail | Runs alone, can be undone |
| `propose_meeting`, `draft_question` | Tentative calendar entry and a reply draft | Runs alone, can be undone, never sends |
| `open_ticket`, `escalate` | Local records for a person | Runs alone |
| `request_approval` | Puts an action in the approval queue | Runs alone |
| `update_memory`, `write_report` | Stores indicators and the report | Runs alone |
| `run_in_sandbox` | Read a recorded demo result for a hash-matched attachment with strong static execution evidence | **Needs approval** |
| `delete_message`, `block_indicator`, `notify_user` | Delete a local message, add to the local blocklist, or write a notice to the local outbox | **Needs approval** |
| `fetch_url`, `open_attachment`, `run_shell`, `send_external_mail` | | **Forbidden**; no code exists for them |

Limits (`mailwarden/policy.toml`): 25 steps, 40 tool calls, 120 seconds and $0.25 per message, $5 per day,
30 seconds per tool.

## When something breaks

| Failure | What the agent does |
|---|---|
| A check errors or passes the tool timeout | The run is marked degraded and cannot end as "no threat found" |
| Storage is locked or full before a run starts | The message is left untouched for a later pass |
| An action's result cannot be recorded | The run is not reported as done |
| The final status cannot be saved | The message stays open and is taken up again in a new run |
| The process dies mid-run | The message restarts under a new run id; finished actions are not applied twice |
| The mailbox folder cannot be read | The watcher reports it and tries again |
| One message raises an unexpected error | That run is marked failed; the agent carries on |

## Models

- `gemini-3.5-flash-lite` (Google), for the reader and planner. Change with `MAILWARDEN_MODEL`.
- Offline rules stand in when there is no key. They are for running and testing, and are not a language model.
- If the planner is unavailable (for example rate limited) the offline rules choose the checks. If the reader
  is unavailable the run is marked degraded and cannot end as "no threat found".

## What a judge needs

Python 3.11 or newer, or Docker. No API key for offline mode. For live mode, one Gemini key; the free tier
works, with waits when it is rate limited. The agent itself needs no third-party packages; reading pictures
needs the optional ones in `requirements-images.txt`, which the Docker image includes.

## Where things are

| Path | Holds |
|---|---|
| `mailwarden/agent/` | The loop, reader, models, verdict, reports, memory and calendar tools |
| `mailwarden/policy.py`, `dispatcher.py` | The gate and the only path to any action |
| `mailwarden/checks/`, `mail/` | Analysis and parsing |
| `mailwarden/monitor/` | The live page |
| `traces/` | Logs of a real unattended run |
| `tests/` | Tests and Trap Pack results |
