# JSON report and exit codes

Use `python3 -m sysguard --format json --fail-on none` to emit a report without
failing on a finding. The following output was generated with that command
against a synthetic host.

```json
{
  "schema_version": 1,
  "summary": {
    "worst": "critical",
    "counts": {
      "ok": 1,
      "unknown": 0,
      "warning": 1,
      "critical": 1
    }
  },
  "findings": [
    {
      "check": "disk",
      "severity": "critical",
      "message": "disk usage: 96.0%",
      "detail": {
        "used_percent": 96.0
      }
    },
    {
      "check": "memory",
      "severity": "warning",
      "message": "available memory: 15.0%",
      "detail": {
        "available_percent": 15.0
      }
    },
    {
      "check": "load",
      "severity": "ok",
      "message": "1m load per CPU: 0.25",
      "detail": {
        "load1_per_cpu": 0.25
      }
    }
  ]
}
```

## Compatibility

`schema_version` is the integer `1`. It changes only in a major release.
`summary.worst` and `summary.counts` keep their names within this version.
Each finding has a `check` identifier, `severity`, `message`, and `detail`.
New check identifiers may appear within this version, but existing identifiers
are not removed. Match the identifiers you need and tolerate unfamiliar ones.

Severities in ascending order are `ok`, `unknown`, `warning`, and `critical`.
An `unknown` result means the check could not make a verdict. It does not
meet either the `warning` or `critical` exit threshold.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | No finding met the chosen threshold, or `--fail-on none` was used. |
| `1` | A finding met the `--fail-on` threshold. |
| `2` | Command-line usage error, such as an invalid option or value. |

With `--quiet`, the checks still run and these exit codes still apply.
The report is suppressed on stdout in both text and JSON mode; usage
errors still go to stderr.
