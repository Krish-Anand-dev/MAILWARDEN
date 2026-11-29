# Mailwarden

An email threat responder that runs unattended: it investigates new mail, takes
reversible actions on its own, and asks a person before anything that cannot be undone.

Status: under construction.

## Planned safety rules

- Every action passes one policy check in code. The default is to deny.
- Message text never reaches the part of the agent that chooses actions.
- Links are never opened and attachments are never run.
- One kill switch stops everything, and every step is written to a replayable trace.

## Licence

[MIT](LICENSE)
