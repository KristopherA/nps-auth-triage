# nps-auth-triage

One small offline Python 3 script (standard library only) that reads exported
Windows NPS (RADIUS) log files and writes a plain-text report of suspicious
authentication activity.

Supported inputs, detected from the content: IAS format, DTS XML format, and
database-compatible or headered CSV exports.

## Usage

```
python3 nps_auth_triage.py LOGFILE [LOGFILE ...] [--config FILE] [--output FILE]
```

Without `--output` the report goes to standard output. Settings and defaults are
in `conf/triage.conf.example`.

## Checks

- D1 Password spraying: many distinct users fail from one source in a short window.
- D2 Repeated failures: one user fails many times in the repeat window.
- D3 Success after failures: an accepted login follows repeated failures.
- D4 Off-hours lockout: a lockout outside working hours or on a non-working day.
- D5 Off-hours success: an accepted login outside working hours (context only).

## Exit codes

- 0: report written, no D1 to D4 finding.
- 1: report written, at least one D1 to D4 finding.
- 2: input or usage error.

The script reads files only. It never connects to a server, and it never writes
password values to the report. Findings are hints for review, not proof of an
attack. See `samples/sample-report.txt` and `runbook.txt`.

## Tests

```
python3 -m unittest discover -s tests
```

## Licence

MIT. See `LICENSE`.
