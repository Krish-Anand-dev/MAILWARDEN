# Mailwarden

An email threat responder that runs unattended: it investigates new mail, takes
reversible actions on its own, and asks a person before anything that cannot be undone.

Status: under construction. The safety layer, mail reading, actions and offline checks are in place;
the agent loop that connects them comes next.

## Try what exists

Python 3.11 or newer, nothing to install.

```bash
python -m unittest discover -s tests -t .     # all tests
python -m mailwarden stop "testing"           # kill switch on
python -m mailwarden status
python -m mailwarden resume
```

## Built so far

- `mailwarden/policy.toml` and `policy.py`: the gate every tool call passes (default deny, budgets, evidence rules).
- `dispatcher.py`: runs allowed calls, queues irreversible ones, cancels mid-run on the kill switch.
- `trace.py`: hash-chained record, with `mailwarden verify` and `mailwarden replay`.
- `store.py`: approval queue, undo records and a ledger that stops an action happening twice.
- `mail/`: `.eml` parsing (including hidden text and broken input), privacy masking and a folder mailbox.
- `actions.py`: label, quarantine, ticket and escalate on their own; delete, block and notify after approval.
- `checks/`: sender authentication, route, lookalike domains, link and attachment checks. All offline.

Not built yet: the watcher and agent loop, the AI reader and planner, reputation lookups, QR and image text,
`.msg` files and the live monitor. The daily cost limit is not yet carried between runs.

## Planned safety rules

- Every action passes one policy check in code. The default is to deny.
- Message text never reaches the part of the agent that chooses actions.
- Links are never opened and attachments are never run.
- One kill switch stops everything, and every step is written to a replayable trace.

## Licence

[MIT](LICENSE)
