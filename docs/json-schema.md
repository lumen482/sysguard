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
- `findings[].check`: stable identifier such as `memory`, `load`, `disk`, `ssh.root_login`, `ssh.kbd_interactive_auth`, `ssh.empty_passwords`, `perms`, `perms.world_writable`, `perms.group_writable`, `systemd.failed`.
- `findings[].severity`: one of the four values above. `unknown` means the check could not obtain trustworthy data — it is never a pass and never a failure.
- `findings[].detail`: check-specific numbers and context. `cpu_source` is `host`, `cgroup-v1`, or `cgroup-v2`; `scope` is `global` or a `Match ...` block from `sshd_config`; a `Match all` block applies to every connection, so a value set there suppresses the global finding for that keyword while a risky value inside it is still reported with `scope="Match all"` (#62). A directive written `KEY=value` without whitespace is recognised like the spaced form, one pair of surrounding double quotes is stripped from a modelled value, and malformed quotes or extra tokens after a modelled value are `unknown` with `detail.reason` set to `malformed-value` or `extra-argument` (with `detail.keyword` and `detail.scope`); a bare or comment-only `Match` line is `unknown` with `reason="invalid-match-condition"`; `Match=` forms parse like the spaced form, and an unknown `Match…` keyword is `unknown` with `reason="unknown-keyword"`; unsupported Match criteria are `unknown` with `reason="invalid-match-condition"`. A `Match` line combining `all` with another criterion is reported as `unknown` with `detail.reason` set to `invalid-match-condition` and `detail.scope` naming the raw condition; the rest of the file is still linted in the previous scope (#66). Because `sshd` refuses the file when a `Match` line is invalid, directives under an invalid `Match` (a bare `Match`, `Match User=`, `MatchUser`, or `Match all` with extra criteria) are not reported as effective findings (#189), while directives in earlier scopes and in later valid `Match` blocks are still checked. SSH findings carry `detail.source` (the file that supplied the winning directive), including `unknown` findings for an Include that could not be expanded (there it names the file containing the Include, next to `path` and `reason`). An `Include` line that names no pattern (bare, comment-only or whitespace-only) is reported as `unknown` with `detail.reason` set to `no-pattern` and `detail.path` and `detail.source` both naming the file that contains that line. A directive line that names **any** keyword but gives no argument — `PermitRootLogin` alone, `Port` alone, `Include#pattern` with no separating space, or a keyword alone inside a `Match` block — is reported as `unknown` with `detail.reason` set to `no-argument`, `detail.keyword` (the lowercased keyword), `detail.scope`, and `detail.path` and `detail.source` both naming the file that contains the line; the rest of the file is still linted (#63). `StrictModes no` is `ssh.strict_modes`/`warning` (it disables sshd's ownership checks on key files, pinned against the reference `sshd`, which refuses any value other than `yes`/`no`). `PermitUserEnvironment yes` is `ssh.user_environment`/`warning`; unlike the other modelled keywords, sshd accepts any value there (measured), so only the `yes` spelling warns. `GatewayPorts yes` and `GatewayPorts clientspecified` are `ssh.gateway_ports`/`warning` (the default `no` keeps forwarded ports on loopback). Directives under a `Match` line sshd refuses (for example `Match all User alice`) produce no effective finding: the file is rejected as a whole, so only the `unknown` explanation with `reason=\"invalid-match-condition\"` is reported (#189). A `Match Address` prefix longer than the address family allows (`10.0.0.0/33`, `2001:db8::/129`) is `unknown` with `reason=\"invalid-match-condition\"`, because sshd refuses the file; odd forms sshd accepts (`/x`, `/-1`, `/8/8`) are deliberately not reported (#196). The `keyword` field is additive under `schema_version=1`; nothing is removed or renamed. A glob that matches more than 256 candidates is not expanded: one `ssh`/`unknown` finding carries `reason="too-many-includes"`, `path` naming the pattern and `source` naming the file with the `Include`; other patterns on the same line are still audited (#50). The whole audit is additionally capped at 1024 expanded files across all patterns and nesting levels; after that, further candidates are skipped and exactly one `ssh`/`unknown` finding with `reason="too-many-includes"` names the candidate and its including file while earlier segments remain audited (#68). The aggregate UTF-8 text of included files is additionally capped at 8 MiB; crossing it skips further candidates and emits one `ssh`/`unknown` with `reason="too-many-include-bytes"`, `path` naming the candidate and `source` the including file (#72). An unreadable drop-in is reported with `detail.reason` set to `symlink`, `missing`, `directory`, `oversized` or `unreadable`, and `detail.path` set to the candidate that could not be audited; readable files in the same glob are still checked. `source` is set only from the reader's out-of-band `sources`, never from config text: a comment such as `# source: /etc/ssh/sshd_config` in a drop-in is an ordinary comment, and a NUL-prefixed reader marker passed as text is cut at its NUL, so neither can change the reported file. An unreadable main config yields `check="ssh"`, `severity="unknown"`, `detail.path` and `detail.reason` (`symlink`, `missing`, `directory`, `oversized` or `unreadable`); readers without the failure accessor keep the older path-only detail. Disk findings also carry `device` (the `st_dev` of the path) and, when `/proc/self/mountinfo` is readable, `mount_point` and `filesystem` for the mount the path really lives on (the longest matching mount point, as the kernel resolves it), so a `--disk-path` that lands on a tmpfs or an overlay is not mistaken for the root filesystem (#186). These keys are additive and never affect the severity. Disk findings always carry `path`; when the reader can supply byte totals they also carry `total_bytes`, `used_bytes`, and `available_bytes` alongside the stable `used_percent` field. `systemd.failed` findings carry `unit` and `description`, plus `load`, `active`, and `sub` when the reader supplies the LOAD/ACTIVE/SUB columns from `systemctl --failed` (readers that omit them simply lack the extra keys). These fields were added under schema version 1 because nothing was removed or renamed.

- The opt-in `perms` check reports one finding per configured path. `detail.path` names it; `detail.mode` is the permission bits as a four-character octal string (for example `1777` for a sticky world-writable directory). A directory with `o+w` and no sticky bit yields `check="perms.world_writable"`, `severity="warning"`, and `detail.owner` with the numeric uid; if the injected reader has no integer `st_uid` (missing, `None` or another non-integer value), the check instead yields `check="perms"`, `severity="unknown"`, and `detail.reason="missing-owner-info"` without an `owner` key rather than raising (#101). A clean directory yields `check="perms"`/`"ok"`; a missing path yields `"unknown"` with `detail.reason="missing"`; another stat error yields `"unknown"` with the OS reason. Symlinks configured by the operator are reported as `"unknown"` with `detail.reason="symlink"` and the octal `mode`: `lstat` never follows them, but a path the operator asked to audit is never silently skipped (#86). Regular files are skipped, and no child paths are visited — this is a targeted check, not a filesystem audit. With `--perms-group-writable`, a directory carrying `g+w` without the sticky bit also yields `check="perms.group_writable"`, `severity="warning"`, with `detail.group` (numeric gid) beside `detail.owner`; if the injected reader has no integer `st_gid` (missing, `None` or another non-integer value), the check instead yields `check="perms"`, `severity="unknown"`, and `detail.reason="missing-owner-info"` rather than raising. A sticky group-writable directory stays `ok`. The flag is opt-in, so existing users see no new warnings. All of these fields are additive under `schema_version=1` (#15, #87, #92, #97, #101).

- Disk findings require a usable total. A reader that reports a zero or negative `total_bytes`, or a percentage that cannot be computed, yields `severity="unknown"` with a message saying the total is unusable; when the reader supplies the raw byte totals they stay in `detail` next to `path`. An unusable filesystem is never `ok`, the same fail-closed rule used for unreadable configs and oversized files. This adds no field and keeps `schema_version` at `1`.

- Disk findings require a finite, non-negative `used_percent`. `NaN`, `inf`, `-inf`, negative values and non-numbers are reported as `unknown` with an empty `detail` and a message naming the offending value, so `--format json` never emits tokens that strict JSON parsers reject. This adds no field and keeps `schema_version` at `1`.

- Load findings include `load1_per_cpu` and, when available, `load5_per_cpu` and `load15_per_cpu`. Each ratio uses the effective CPU count and is rounded to two decimal places. Missing trend averages are omitted individually. Severity uses the unrounded one-minute ratio. Negative, `NaN`, `inf`, or otherwise non-numeric averages are rejected: the load finding becomes `unknown` with an empty `detail` and a message naming the offending window, so the JSON report never contains `NaN`/`Infinity` tokens.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | No finding reached the `--fail-on` threshold. |
| `1` | At least one finding reached the `--fail-on` threshold. |
| `2` | Usage error (invalid flag or value), emitted by `argparse`. |

`--fail-on` accepts `none` (never exit 1), `warning` (default), and `critical`. `--quiet` suppresses all stdout while preserving the exit code, for CI jobs that only need the status.
