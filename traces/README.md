# Run logs

`demo-run/` is one unattended run in live mode (`gemini-3.5-flash-lite`) over the made-up demonstration mail,
followed by the late threat feed that sends the agent back to an email it had cleared. Nothing was edited.

```bash
python -m mailwarden verify traces/demo-run/traces/<run>.jsonl
python -m mailwarden replay traces/demo-run/traces/<run>.jsonl
```

`reports/` holds the report for each run and `outputs/` everything the agent wrote. A `planner_decision` marked
`fallback` means the model service did not answer, so the offline rules chose the checks.
