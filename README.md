# Mailwarden

An email threat responder that runs unattended: it investigates new mail, takes
reversible actions on its own, and asks a person before anything that cannot be undone.

Track: Inbox & Calendar. See [AGENT.md](AGENT.md) for how it works and [SAFETY.md](SAFETY.md) for the controls.

## Run it with Docker

```bash
docker compose up --build                                   # then open http://127.0.0.1:8765
docker compose exec mailwarden python -m mailwarden demo    # in a second terminal
docker compose exec mailwarden python -m mailwarden demo --feed
```

No key is needed. For live mode, copy `.env.example` to `.env` and add a Gemini key before starting.

## Run it with Python

Python 3.11 or newer, nothing to install. To read QR codes and text in pictures, also run
`pip install -r requirements-images.txt` and install zbar and tesseract (the Docker image has all of it).

```bash
python -m mailwarden run --monitor --pace 0.4     # open http://127.0.0.1:8765
```

In a second terminal:

```bash
python -m mailwarden demo                         # seven made-up emails and a forwarded text arrive
python -m mailwarden demo --feed                  # later: a threat feed sends it back to old mail
```

The dashboard can also load the sample mail and threat feed. Wait for the sample runs to finish before adding
the feed if you want to watch the retro-hunt. Select any recent run to see its timeline and report.
**Verify trace** checks the saved hash chain after the run finishes.

For attachments with strong static execution indicators, the agent queues **Recorded sandbox review**.
Approve it on the dashboard or with `python -m mailwarden approve <id>`, then open **Sandbox review**
in Run history. The synthetic demo invoice has a hash-matched simulated recording. Other attachments
return **No sandbox connected**. The review keeps a separate trace and can only raise the reported risk.

Or drop your own `.eml` files into `mailbox/inbox`. A `.txt` file there is treated as a forwarded text message,
as is `python -m mailwarden forward "..."`. With `MAILWARDEN_INTAKE_SECRET` set, signed requests in the WhatsApp
Cloud API format are accepted at `POST /intake/forward` on the monitor (this computer only; not tried against Meta). `--once --mode offline` handles what is there and exits.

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
3. **Plan:** the planner picks checks in small batches, seeing findings but never the message's words.
   Essential checks run even if it skips them.
4. **Judge** with plain code. Model opinions are capped and can never lower a score.
5. **Verify:** every reason in the report must cite evidence that exists.
6. **Act:** quarantine, label and ticket on its own. Blocking, deleting and notifying wait for a person.
7. **Help:** for mail with nothing risky, a meeting request gets a free time pencilled in and a reply
   draft. A broken or conflicting invite gets a question drafted instead. Nothing is sent. Busy times come
   from `.ics` files in `data/calendar/`.
8. **Remember:** indicators are stored. When one later turns out bad, from another message or a feed
   (`data/intel/*.json`, a simple list or STIX 2.1), the agent re-checks older mail that carried it.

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

Online reputation lookups and `.msg` files. Times are read and written as UTC.

## Licence

[MIT](LICENSE)
