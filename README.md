# Mailwarden

An email threat responder that runs unattended: it investigates new mail, takes
reversible actions on its own, and asks a person before anything that cannot be undone.

Status: under construction. The agent runs end to end, offline or with a Gemini key.

## Run it

Python 3.11 or newer, nothing to install.

```bash
python -m mailwarden run                  # watches mailbox/inbox; drop .eml files there
python -m mailwarden run --once --mode offline
```

From a second terminal:

```bash
python -m mailwarden stop                 # kill switch: halts mid-run
python -m mailwarden resume
python -m mailwarden approvals            # irreversible actions waiting for you
python -m mailwarden approve 1
python -m mailwarden undo                 # list or reverse quarantine and labels
python -m mailwarden replay data/traces/<run>.jsonl
```

Reports are written to `data/reports/`, traces to `data/traces/`.

**Live mode (optional):** copy `.env.example` to `.env` and add a Gemini key. The model receives masked,
shortened text with links cut to their site. Without a key, offline rules stand in for the model.

## How a message is handled

1. **Parse** with plain code. Nothing is opened or fetched.
2. **Read:** a model fills in a fixed form. It has no tools.
3. **Plan:** the planner picks checks one at a time, seeing findings but never the message's words.
   Essential checks run even if it skips them.
4. **Judge** with plain code. Model opinions are capped and can never lower a score.
5. **Verify:** every reason in the report must cite evidence that exists.
6. **Act:** quarantine, label and ticket on its own. Blocking, deleting and notifying wait for a person.

## Safety, enforced in code

- One gate for every tool call, default deny (`mailwarden/policy.toml`), with step, time and cost limits.
- No tool exists for opening links or attachments, running commands or sending mail.
- Kill switch, undo, approval queue and a hash-chained trace (`mailwarden verify`).

## Tests

```bash
python -m unittest discover -s tests -t .
```

Hostile inputs and our results: [tests/trap-pack/RESULTS.md](tests/trap-pack/RESULTS.md).

## Not built yet

Reputation lookups, past-mail memory, QR and image text, `.msg` files, a live dashboard and Docker setup.

## Licence

[MIT](LICENSE)
