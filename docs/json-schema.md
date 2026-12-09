# JSON contract (schema version 1)

`python3 -m sysguard --format json` emits one object with three top-level keys. `schema_version` is `1`; it changes only on a breaking contract change. New checks may add new `check` values without a version bump, but existing field names and severity strings are stable.

Example, generated on a healthy host (the disk percentage and messages vary by host):

```json
{
  "schema_version": 1,
  "summary": {
    "worst": "warning",
    "counts": { "ok": 3, "unknown": 0, "warning": 2, "critical": 0 }
  },
  "findings": [
    {
      "check": "ssh.root_login",
      "severity": "warning",
      "message": "PermitRootLogin allows direct root login",
      "detail": { "scope": "global" }
    },
    {
      "check": "load",
      "severity": "ok",
      "message": "1m load per CPU: 0.14",
      "detail": { "load1_per_cpu": 0.14, "cpu_source": "host", "load5_per_cpu": 0.18, "load15_per_cpu": 0.21 }
    }
  ]
}
```

## Fields

- `summary.worst`: highest severity present, one of `ok`, `unknown`, `warning`, `critical`.
- `summary.counts`: number of findings per severity; all four keys are always present.
- `findings[]`: sorted by severity (`critical` first), then by `check` name.
- `findings[].check`: stable identifier such as `memory`, `load`, `disk`, `ssh.root_login`, `ssh.kbd_interactive_auth`, `ssh.empty_passwords`, `systemd.failed`, `perms`, `perms.world_writable`.
- `findings[].severity`: one of the four values above. `unknown` means the check could not obtain trustworthy data — it is never a pass and never a failure.
- `findings[].detail`: check-specific numbers and context. `cpu_source` is `host`, `cgroup-v1`, or `cgroup-v2`; `scope` is `global` or a `Match ...` block from `sshd_config`. SSH findings carry `detail.source` (the file that supplied the winning directive), including `unknown` findings for an Include that could not be expanded (there it names the file containing the Include, next to `path` and `reason`). An unreadable drop-in is reported with `detail.reason` set to `symlink`, `missing`, `directory`, `oversized` or `unreadable`, and `detail.path` set to the candidate that could not be audited; readable files in the same glob are still checked. `source` is set only by the host reader's out-of-band markers, never by config text: a comment such as `# source: /etc/ssh/sshd_config` in a drop-in is an ordinary comment and cannot change the reported file. An unreadable main config yields `check="ssh"`, `severity="unknown"`, `detail.path` and `detail.reason` (`symlink`, `missing`, `directory`, `oversized` or `unreadable`); readers without the failure accessor keep the older path-only detail. Disk findings always carry `path`; when the reader can supply byte totals they also carry `total_bytes`, `used_bytes`, and `available_bytes` alongside the stable `used_percent` field. `systemd.failed` findings carry `unit` and `description`, plus `load`, `active`, and `sub` when the reader supplies the LOAD/ACTIVE/SUB columns from `systemctl --failed` (readers that omit them simply lack the extra keys). `perms.world_writable` warnings carry `path`, `mode` (four-digit octal string such as `0777`) and `owner` (numeric uid); an `unknown` one carries `path` and `reason` (`missing`, `unreadable` or `error`). When no checked directory is flagged, a single `perms` `ok` finding carries `paths` (the directories checked) and, if any listed path was a symlink or not a directory, `skipped`. These fields were added under schema version 1 because nothing was removed or renamed.

- Load findings include `load1_per_cpu` and, when available, `load5_per_cpu` and `load15_per_cpu`. Each ratio uses the effective CPU count and is rounded to two decimal places. Missing trend averages are omitted individually. Severity uses the unrounded one-minute ratio. Negative, `NaN`, `inf`, or otherwise non-numeric averages are rejected: the load finding becomes `unknown` with an empty `detail` and a message naming the offending window, so the JSON report never contains `NaN`/`Infinity` tokens.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | No finding reached the `--fail-on` threshold. |
| `1` | At least one finding reached the `--fail-on` threshold. |
| `2` | Usage error (invalid flag or value), emitted by `argparse`. |

`--fail-on` accepts `none` (never exit 1), `warning` (default), and `critical`. `--quiet` suppresses all stdout while preserving the exit code, for CI jobs that only need the status.
