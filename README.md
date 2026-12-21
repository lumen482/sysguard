# sysguard

Read-only Linux health and security checks. No writes, no shell calls, no third-party runtime dependencies, and tests written before implementation.

## Checks

| Check | Source | Warns when |
|---|---|---|
| `memory` | `/proc/meminfo` | available memory below 20% (critical below 10%) |
| `load` | `/proc/loadavg` + effective CPU count (cgroup v2/v1 quota aware) | 1m load per CPU at/above 2 (critical at 4). Details include 5m and 15m load per CPU when available; negative or non-finite averages degrade to `unknown` instead of invalid JSON. |
| `disk` | `shutil.disk_usage` | filesystem at/above 85% (critical at 95%); detail includes the checked path and byte totals |
| `ssh.*` | `/etc/ssh/sshd_config` + `Include` drop-ins | `PermitRootLogin yes`, `PasswordAuthentication yes`, `X11Forwarding yes`, `KbdInteractiveAuthentication yes` (and its deprecated alias), `PermitEmptyPasswords yes`, `StrictModes no`, `PermitUserEnvironment yes`, `GatewayPorts yes`/`clientspecified` |
| `systemd.failed` | `systemctl --failed --no-legend --plain` (opt-in) | one warning per failed unit; `detail` includes `load`, `active` and `sub` when available |
| `systemd.masked_wanted` | one-level read of `*.wants/` under the unit directories (opt-in with `--with-systemd`) | one warning per unit that is masked (a symlink to `/dev/null`) yet still wanted by a target: systemd tries to start it every boot and it can never start, and `systemctl --failed` never lists it. `detail` includes `unit` and the `path` of the wants symlink. No subprocess, no recursion |
| `systemd.orphan_wanted` | same one-level read (opt-in with `--with-systemd`) | one warning per `*.wants/<unit>` symlink whose unit cannot be found in **any** unit directory: systemd logs a load failure on every boot. Templated units resolve through their template (`getty@tty1.service` -> `getty@.service`), so a live unit is never reported. `detail` includes `unit` and the `path` of the wants symlink |
| `perms` / `perms.world_writable` / `perms.group_writable` | `os.lstat` on a small path list (opt-in) | one warning per world-writable directory without the sticky bit; with `--perms-group-writable`, also one per group-writable directory without it. `detail` includes `path`, octal `mode` and `owner` (plus `group` for the group warning). Missing paths are `unknown`; a configured symlink is `unknown` with `detail.reason="symlink"` (never followed); if a world-writable or group-writable directory lacks an integer `st_uid` or `st_gid` (missing, `None` or another non-integer value), it is `unknown` with `detail.reason="missing-owner-info"`. Regular files are skipped. This is a targeted check with no filesystem walk. |

## Usage

```sh
git clone https://github.com/lumen482/sysguard.git
cd sysguard
python3 -m pytest -q
python3 -m sysguard --format json --fail-on none
```

### Targeted permission check

The `perms` check is opt-in and targeted rather than a filesystem audit:

```sh
python3 -m sysguard --with-perms --format json --fail-on unknown
python3 -m sysguard --only perms --perms-paths /srv/shared --perms-group-writable --fail-on unknown
```

It performs one `lstat` per configured path, with no descent, no symlink following, and no writes. `perms.world_writable` and `perms.group_writable` are warnings, while missing paths, symlinks, and unavailable owner ids are `unknown` and fail under `--fail-on unknown`. The default path list is `/tmp,/var/tmp,/dev/shm,/run/lock` (the shared scratch directories every local user can write to), and `--perms-paths` may be repeated ([#89](https://github.com/lumen482/sysguard/issues/89)).

`--fail-on` accepts `none`, `unknown`, `warning`, or `critical`. Exit code is `1` only when a finding meets the chosen threshold, so sysguard is safe to use in CI. `unknown` is the strict mode for CI: a check that could not be audited (an unreadable `sshd_config`, an unusable disk total) also exits `1`, so a host cannot pass with a green job when nothing was measured. Use `--quiet --fail-on unknown --format json` to keep the JSON report and the exit code without the text output. `--quiet` suppresses output while keeping the exit code. The [JSON contract](docs/json-schema.md) documents `schema_version`, fields, severities, and exit codes.

A suggested CI gate that runs the full opt-in surface and fails on anything not audited:

```sh
python3 -m sysguard --with-systemd --with-perms --format sarif --fail-on unknown > sysguard.sarif
```

`--with-*` adds the opt-in checks to the default set (`--only` replaces it instead), and `--format sarif` feeds GitHub code scanning directly ([#160](https://github.com/lumen482/sysguard/issues/160)).

| Flag | Meaning |
|---|---|
| `--version` | Print the package version and the JSON schema version, then exit `0` without running any check. |
| `--format text` / `--format json` / `--format sarif` | Human-readable output, a machine-readable report, or a SARIF 2.1.0 log for GitHub code scanning and CI dashboards. `sarif` maps `critical` to `error`, `warning` and `unknown` to `warning`, and `ok` to `note`; `--fail-on` keeps its meaning in all three. |
| `--fail-on none` / `unknown` / `warning` / `critical` | Minimum severity that produces exit code `1`. `unknown` also fails on a finding that could not be audited. |
| `--disk-path PATH` | Filesystem to measure (default `/`). |
| `--only CHECKS` | Comma-separated subset of `memory,load,disk,ssh,systemd,perms`; replaces the default set, so `--only systemd`/`perms` runs them without `--with-*`. |
| `--warn-memory N` / `--critical-memory N` | Available-memory percentages (defaults 20 / 10). |
| `--warn-disk N` / `--critical-disk N` | Disk-usage percentages (defaults 85 / 95). |
| `--warn-load-factor N` / `--critical-load-factor N` | Load per effective CPU (defaults 2 / 4). |
| `--with-systemd` | Include failed-systemd-unit checks (read-only, 5s timeout). |
| `--with-perms` | Include the targeted world-writable directory check. |
| `--perms-paths PATHS` | Comma-separated directories for `perms`; may be repeated. Explicit paths replace the default `/tmp,/var/tmp`; whitespace and empty entries are removed, duplicates are checked once in first-seen order. One `lstat` per path, no descent. |
| `--perms-group-writable` | Also warn on group-writable directories without the sticky bit (default off; additive `perms.group_writable` finding). |
| `--max-include-candidates N` | Maximum paths expanded per `Include` glob (default 256). |
| `--max-include-files N` | Maximum included files per audit (default 1024). |
| `--max-include-bytes N` | Maximum included UTF-8 bytes per audit (default 8388608). |
| `--quiet` | Suppress stdout, preserve the exit code. |

Invalid check names, non-finite or out-of-range thresholds, and inverted thresholds exit with code 2 before any check runs. Memory percentages must be finite numbers in `0 < N <= 100`; disk percentages in `0 <= N <= 100`, except `--critical-disk` which must be `< 100`; load factors must be finite and `> 0`. A boundary that cannot be crossed is rejected instead of silently turning a check into an all-clear ([#48](https://github.com/lumen482/sysguard/issues/48), [#58](https://github.com/lumen482/sysguard/issues/58)). The `--max-include-*` flags must be positive integers; a non-integer or non-positive value exits with code 2 before any host access ([#74](https://github.com/lumen482/sysguard/issues/74)). For memory, a *lower* percentage is worse, so `--critical-memory` must be lower than `--warn-memory`; for disk and load it must be higher.

## Development

Every behavior is added with RED → GREEN → REFACTOR: the failing test is run and observed before the implementation exists.

```sh
python3 -m pytest -q
```

The CLI accepts an injected reader, so no test touches the real host:

```python
from sysguard.cli import run

class FakeReader:
    """Every value a check needs, with no access to the real host."""
    def meminfo(self): return "MemTotal: 1000 kB\nMemAvailable: 800 kB\n"
    def loadavg(self): return "0.50 0.40 0.30 1/100 4242\n"
    def cpu_count(self): return 4
    def disk_usage_bytes(self, path): return (100_000, 10_000, 90_000)
    def ssh_config(self): return "PermitRootLogin yes\n"

run(["--format", "json", "--fail-on", "none"], reader=FakeReader())
```

That prints a report with three `ok` findings and one `warning` (`ssh.root_login`), and exits `0` because of `--fail-on none`. A reader only needs the methods the selected checks call; `ssh_config()` is the plain-text fallback, while a reader that also defines `ssh_config_segments()` gets provenance for free.

Config text is always untrusted input. `check_ssh_config(text, *, sources=None,
include_errors=None)` takes provenance out of band: `sources` is a sequence of
`(start_line, path)` pairs, and `include_errors` is a sequence of
`(reason, path, including_path)` triples. Any NUL in `text` cuts its line, as
sshd cuts a config line, so text can never name where a finding came from
([#34](https://github.com/lumen482/sysguard/issues/34)). A reader that wants
provenance exposes `ssh_config_segments()`, which returns one dict per file
(`{"path", "text"}`) or per unexpanded Include (`{"reason", "path", "source"}`)
in sshd processing order; the CLI turns that into the parser's arguments. Older
readers keep working through `ssh_config_read()` / `ssh_config()`, and their
findings simply carry no `detail.source`.

## Security notes

A later drop-in can look like hardening while changing nothing. `sshd` processes `Include` snippets in lexical order and the first obtained value wins, so an early snippet silently shadows a later one: a host with `PasswordAuthentication yes` in `50-cloud-init.conf` and `PasswordAuthentication no` in `60-cloudimg-settings.conf` runs with password authentication **enabled**, and the `60-` file is dead config that reads like a restriction. sysguard attributes each warning to the file that actually wins (`detail.source`), but the reliable check is the reference itself — `sshd -T -C user=<u>,host=<h>,addr=<a>` prints the effective value for a connection, and `sshd -t` validates the file before you reload. Number snippets so the intended winner sorts first, and delete shadowed ones instead of leaving them as false assurance.

Config reads are bounded (1 MiB per file), regular-file-only, and use `O_NOFOLLOW`, so symlink plants and oversized files cannot turn the audit into an information leak or an OOM. `O_NOFOLLOW` covers the **final** component, so `HostReader` additionally rejects any symlinked intermediate directory in the main config's path or in an `Include` glob: a candidate reached through one is left out of the config segments and reported as `ssh`/`unknown` with `reason="symlink"` rather than being allowed to supply a first-assignment-wins value. Regular nested directories still work. A file larger than the 1 MiB cap fails closed — it is reported as unreadable (`severity="unknown"` with `detail.path`) rather than being silently truncated into a clean verdict; a file of exactly the cap is linted in full. Unreadable files, malformed meminfo, and an unmountable `--disk-path` degrade to `severity="unknown"` instead of fabricating a verdict. An unreadable `sshd_config` (missing, symlinked, a directory, or denied) now adds one `ssh` finding with `severity="unknown"`, `detail.path` and a machine-readable `detail.reason`; a **readable but empty** config is still clean. Load findings carry `detail.cpu_source` (`host`, `cgroup-v1`, or `cgroup-v2`) so the denominator can be audited.

The `ssh.*` checks follow `Include` globs in place (several whitespace-separated patterns on one line are each expanded, relative patterns resolve against the directory of the file containing the `Include`, and nested includes are followed up to a depth of 8 and a single pattern expands at most 256 candidates; exceeding either cap adds an `ssh` finding with `severity="unknown"` instead of recursing or exhausting memory, and the breadth finding uses `detail.reason="too-many-includes"` with `detail.path` naming the pattern and `detail.source` naming the file containing the `Include`; the **whole audit** is additionally limited to 1024 expanded files, so modest nested patterns cannot multiply without bound — once that budget is gone, one `ssh`/`unknown` with the same reason names the candidate and its including file, while already collected segments stay audited ([#68](https://github.com/lumen482/sysguard/issues/68)); the aggregate **text** of included files is also capped at 8 MiB, and crossing that ceiling yields one `ssh`/`unknown` with `detail.reason="too-many-include-bytes"` naming the candidate and its including file (the main config itself is already bounded by the 1 MiB per-file cap) ([#72](https://github.com/lumen482/sysguard/issues/72)), and an `Include` line with no pattern at all — bare, comment-only or whitespace-only — adds an `unknown` finding with `detail.reason="no-pattern"` naming the file that contains it, rather than an all-clear; a keyword with no argument at all — `PermitRootLogin` alone, `Port` alone, `Include#pattern` with no separating space, or any other keyword alone inside a `Match` block — adds an `unknown` finding with `detail.reason="no-argument"`, `detail.keyword` (lowercased) and `detail.scope` naming the file and the line, and the rest of the file is still linted), read drop-ins through the same bounded reader, and report the effective value per scope (`global` or `Match User ...`) using sshd's first-assignment-wins semantics; `Match all` matches every connection, so a value set in that block replaces the global effective value for the same keyword and suppresses the global warning, while a risky value set *in* `Match all` is still reported with `scope="Match all"` ([#62](https://github.com/lumen482/sysguard/issues/62), verified with `sshd -T`). A `Match` line that combines `all` with another criterion, which sshd refuses, adds an `unknown` finding with `detail.reason="invalid-match-condition"` and `detail.scope` naming the raw condition, and the rest of the file is still linted in the previous scope ([#66](https://github.com/lumen482/sysguard/issues/66)). A drop-in that cannot be audited — a symlink, a directory, a file over the 1 MiB cap, a denied read or a vanished file — adds an `ssh` finding with `severity="unknown"`, `detail.path`, a machine-readable `detail.reason` (`symlink`, `directory`, `oversized`, `unreadable` or `missing`) and `detail.source` naming the file that contained the `Include`; other readable files in the same glob are still linted. Each finding also carries `detail.source` with the file that supplied the winning line; it comes from the reader itself, so a comment such as `# source: ...` inside a config file cannot change it. The deprecated `ChallengeResponseAuthentication` is an alias of `KbdInteractiveAuthentication`: the first assignment of either spelling wins per scope. Directive forms follow sshd: `KEY=value` and `KEY = value` are recognised (#105), one pair of surrounding double quotes is stripped (#106), extra tokens after a modelled value fail closed as `unknown`/`extra-argument` (#107), `Match User all` is a criterion value while `all` combined with other criteria stays `invalid-match-condition` (#108), and a bare or comment-only `Match` line fails closed the same way (#109). They are a lint, not a replacement for `sshd -T`.

## Roadmap and known gaps

The [issue tracker](https://github.com/lumen482/sysguard/issues) documents current limitations in detail. Issues labelled `good first issue` and `help wanted` are open to outside contributors; new ones are seeded as gaps are found (the `sshd -T` characterization harness started that way in [PR #116](https://github.com/lumen482/sysguard/pull/116)).

Solved so far: [sshd forms `KEY=value`, quoted values, extra arguments and empty `Match` lines](https://github.com/lumen482/sysguard/issues/105) ([PR #113](https://github.com/lumen482/sysguard/pull/113); single-sided thresholds validated against defaults in [PR #114](https://github.com/lumen482/sysguard/pull/114) by [Mohamedajab](https://github.com/Mohamedajab); out-of-domain disk/memory values fail closed in [PR #115](https://github.com/lumen482/sysguard/pull/115); characterisation harness against `sshd -T` in [PR #116](https://github.com/lumen482/sysguard/pull/116); Match criteria parsed as criterion/argument pairs in [PR #117](https://github.com/lumen482/sysguard/pull/117) by [Viraj-Anand](https://github.com/Viraj-Anand); boolean disk/memory measurements rejected in [PR #121](https://github.com/lumen482/sysguard/pull/121) by [exitliqllm](https://github.com/exitliqllm); Match-scoped characterization cases in [PR #123](https://github.com/lumen482/sysguard/pull/123) by [mikeyerke](https://github.com/mikeyerke)), [`st_gid` guard tests without the flag](https://github.com/lumen482/sysguard/issues/96) ([PR #99](https://github.com/lumen482/sysguard/pull/99), patch by [MentalOfCrow](https://github.com/MentalOfCrow)), [non-integer `st_gid` fails closed](https://github.com/lumen482/sysguard/issues/97) ([PR #98](https://github.com/lumen482/sysguard/pull/98), patch by [MentalOfCrow](https://github.com/MentalOfCrow)), [repeated `--perms-paths` flags](https://github.com/lumen482/sysguard/issues/89) ([PR #94](https://github.com/lumen482/sysguard/pull/94), patch by [zouyonghe](https://github.com/zouyonghe)), [missing `st_gid` fails closed](https://github.com/lumen482/sysguard/issues/92) ([PR #93](https://github.com/lumen482/sysguard/pull/93), patch by [vaibhavrvalakunde2006-gif](https://github.com/vaibhavrvalakunde2006-gif)), [opt-in group-writable warning](https://github.com/lumen482/sysguard/issues/87) ([PR #91](https://github.com/lumen482/sysguard/pull/91)), [configured symlinks fail closed in perms](https://github.com/lumen482/sysguard/issues/86) ([PR #90](https://github.com/lumen482/sysguard/pull/90)), [targeted world-writable directory check](https://github.com/lumen482/sysguard/issues/15) ([PR #88](https://github.com/lumen482/sysguard/pull/88)), [default check set stated in `--only` help](https://github.com/lumen482/sysguard/issues/84) ([PR #85](https://github.com/lumen482/sysguard/pull/85), patch by [BrunoZoqbi](https://github.com/BrunoZoqbi)), [remaining flag defaults shown in `--help`](https://github.com/lumen482/sysguard/issues/82) ([PR #83](https://github.com/lumen482/sysguard/pull/83)), [threshold defaults shown in `--help`](https://github.com/lumen482/sysguard/issues/80) ([PR #81](https://github.com/lumen482/sysguard/pull/81)), [documented threshold defaults guarded against drift](https://github.com/lumen482/sysguard/issues/78) ([PR #79](https://github.com/lumen482/sysguard/pull/79)), [documented Include-budget defaults guarded against drift](https://github.com/lumen482/sysguard/issues/76) ([PR #77](https://github.com/lumen482/sysguard/pull/77)), [validated Include-budget flags](https://github.com/lumen482/sysguard/issues/74) ([PR #75](https://github.com/lumen482/sysguard/pull/75)), [bounded aggregate Include bytes](https://github.com/lumen482/sysguard/issues/72) ([PR #73](https://github.com/lumen482/sysguard/pull/73)), [bounded total Include expansion per audit](https://github.com/lumen482/sysguard/issues/68) ([PR #71](https://github.com/lumen482/sysguard/pull/71)), [invalid `Match all` combinations reported](https://github.com/lumen482/sysguard/issues/66) ([PR #70](https://github.com/lumen482/sysguard/pull/70), patch by [Furox-Art](https://github.com/Furox-Art)), [bounded Include glob breadth](https://github.com/lumen482/sysguard/issues/50) ([PR #67](https://github.com/lumen482/sysguard/pull/67)), [`Match all` replaces global effective values](https://github.com/lumen482/sysguard/issues/62) ([PR #65](https://github.com/lumen482/sysguard/pull/65)), [every argument-less sshd keyword fails closed](https://github.com/lumen482/sysguard/issues/63) ([PR #64](https://github.com/lumen482/sysguard/pull/64)), [help shows accepted threshold domains](https://github.com/lumen482/sysguard/issues/60) ([PR #61](https://github.com/lumen482/sysguard/pull/61)), [uncrossable boundary thresholds rejected](https://github.com/lumen482/sysguard/issues/58) ([PR #59](https://github.com/lumen482/sysguard/pull/59)), [explicitly empty `--only` rejected](https://github.com/lumen482/sysguard/issues/53) ([PR #55](https://github.com/lumen482/sysguard/pull/55)), [SSH reader docstring matches the out-of-band contract](https://github.com/lumen482/sysguard/issues/54) ([PR #56](https://github.com/lumen482/sysguard/pull/56)), [empty `--only` selector rejected](https://github.com/lumen482/sysguard/issues/49) ([PR #52](https://github.com/lumen482/sysguard/pull/52)), [out-of-band SSH config provenance](https://github.com/lumen482/sysguard/issues/34) ([PR #47](https://github.com/lumen482/sysguard/pull/47)), [help lists every registry check](https://github.com/lumen482/sysguard/issues/45) ([PR #46](https://github.com/lumen482/sysguard/pull/46)), [finite and in-range CLI thresholds](https://github.com/lumen482/sysguard/issues/48) ([PR #51](https://github.com/lumen482/sysguard/pull/51)), [argument-less sshd directives fail closed](https://github.com/lumen482/sysguard/issues/37) ([PR #44](https://github.com/lumen482/sysguard/pull/44)), [strict `--fail-on unknown` mode](https://github.com/lumen482/sysguard/issues/40) ([PR #43](https://github.com/lumen482/sysguard/pull/43)), [unusable filesystem total fails closed](https://github.com/lumen482/sysguard/issues/39) ([PR #42](https://github.com/lumen482/sysguard/pull/42)), [argument-less Include reported as unknown](https://github.com/lumen482/sysguard/issues/32) ([PR #35](https://github.com/lumen482/sysguard/pull/35)), [strict disk percentage validation](https://github.com/lumen482/sysguard/issues/38) ([PR #41](https://github.com/lumen482/sysguard/pull/41)), [main-config failure reason in JSON](https://github.com/lumen482/sysguard/issues/33), [symlinked Include directories rejected](https://github.com/lumen482/sysguard/issues/17), [unreadable Include drop-ins fail closed](https://github.com/lumen482/sysguard/issues/26), [forged finding provenance](https://github.com/lumen482/sysguard/issues/28), [failed unit without description](https://github.com/lumen482/sysguard/issues/29), [strict load-average validation](https://github.com/lumen482/sysguard/issues/27), [empty-password lint](https://github.com/lumen482/sysguard/issues/21), [oversized sshd_config fails closed](https://github.com/lumen482/sysguard/issues/20), [5m/15m load trends](https://github.com/lumen482/sysguard/issues/18), [multi-pattern Include expansion](https://github.com/lumen482/sysguard/issues/13), [KbdInteractiveAuthentication lint](https://github.com/lumen482/sysguard/issues/19), [unreadable sshd_config fails closed](https://github.com/lumen482/sysguard/issues/16), [systemd unit state detail](https://github.com/lumen482/sysguard/issues/14), [sshd finding provenance](https://github.com/lumen482/sysguard/issues/12), [failed-systemd-unit checks](https://github.com/lumen482/sysguard/issues/3), [check selection and custom thresholds](https://github.com/lumen482/sysguard/issues/7), [sshd drop-ins](https://github.com/lumen482/sysguard/issues/10), [disk path and byte totals](https://github.com/lumen482/sysguard/issues/11), [versioned JSON and quiet mode](https://github.com/lumen482/sysguard/issues/6), [malformed meminfo validation](https://github.com/lumen482/sysguard/issues/1), [cgroup-aware CPU quotas](https://github.com/lumen482/sysguard/issues/2), [tab-separated and Match-scoped sshd_config handling](https://github.com/lumen482/sysguard/issues/4), [bounded symlink-safe config reads](https://github.com/lumen482/sysguard/issues/5), and the [Python 3.10–3.14 CI matrix with an 85% coverage floor](https://github.com/lumen482/sysguard/issues/8).

Licensed under [MIT](LICENSE).
