"""Read-only access to the host. No writes, no shell execution."""

import errno
import glob
import math
import os
import re
import shutil
import stat
import subprocess
from pathlib import Path
from typing import Callable, Any

from .checks import config_inputs

MAX_FILE_BYTES = 1024 * 1024
MAX_INCLUDE_CANDIDATES = 256
MAX_INCLUDE_FILES = 1024
MAX_INCLUDE_BYTES = 8 * 1024 * 1024


class SystemdUnavailable(Exception):
    """Raised when failed units cannot be read (no systemd, timeout, permission)."""


def parse_failed_units(text: str) -> list[dict[str, str]]:
    """Turn `systemctl --failed --no-legend --plain` output into unit records."""
    units: list[dict[str, str]] = []
    for line in text.splitlines():
        tokens = line.split()
        if tokens and tokens[0] in ("●", "*"):
            tokens = tokens[1:]
        if len(tokens) < 4 or "failed" not in tokens[1:4]:
            continue
        units.append({
            "unit": tokens[0],
            "load": tokens[1],
            "active": tokens[2],
            "sub": tokens[3],
            "description": " ".join(tokens[4:]),
        })
    return units


def run_systemctl_failed(runner: Callable[[list[str]], Any] | None = None) -> list[dict[str, str]]:
    """Read failed units with a bounded, shell-free subprocess. Never mutates services."""
    if runner is None:
        def runner(cmd):
            return subprocess.run(cmd, shell=False, timeout=5, capture_output=True, text=True)
    try:
        result = runner(["systemctl", "--failed", "--no-legend", "--plain"])
    except (OSError, subprocess.SubprocessError) as exc:
        raise SystemdUnavailable(str(exc)) from exc
    if result.returncode != 0 and not result.stdout:
        raise SystemdUnavailable((result.stderr or "systemctl failed").strip())
    return parse_failed_units(result.stdout)


def _strip_comment(text: str) -> str:
    """Cut a comment the way sshd does: only a `#` at the start of the text
    or after whitespace begins one, so `yes#c` stays part of the value (#151)."""
    match = re.search(r"(?:^|\s)#", text)
    return text[:match.start()] if match else text


def mount_for(path: str, mountinfo: str) -> tuple[str, str] | None:
    """(mount point, filesystem type) for `path`, or None when no mount matches.

    `/proc/self/mountinfo` fields are `mount point` (5th) and, after the `-`
    separator, `filesystem type`. The kernel picks the longest mount point that
    prefixes the path, compared as path components so `/tmpfoo` is not inside
    `/tmp`. Octal escapes (`\\040` for a space, ...) are decoded.
    """
    target = os.path.abspath(path)
    best: tuple[str, str] | None = None
    for line in mountinfo.splitlines():
        fields = line.split()
        if len(fields) < 5 or "-" not in fields:
            continue
        separator = fields.index("-")
        if separator + 1 >= len(fields):
            continue
        mount_point = _decode_mount_field(fields[4])
        filesystem = fields[separator + 1]
        if target == mount_point or target.startswith(mount_point.rstrip("/") + "/"):
            if best is None or len(mount_point) > len(best[0]):
                best = (mount_point, filesystem)
    return best


def _decode_mount_field(value: str) -> str:
    """Decode the octal escapes mountinfo uses (\\040 is a space)."""
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), value)


class HostReader:
    def __init__(self, meminfo_path="/proc/meminfo", loadavg_path="/proc/loadavg",
                 ssh_path="/etc/ssh/sshd_config", cgroup_v2_path="/sys/fs/cgroup/cpu.max",
                 cgroup_v1_dir="/sys/fs/cgroup/cpu", *, max_include_candidates=None,
                 max_include_files=None, max_include_bytes=None,
                 mountinfo_path="/proc/self/mountinfo"):
        self.meminfo_path = Path(meminfo_path)
        self.loadavg_path = Path(loadavg_path)
        self.ssh_path = Path(ssh_path)
        self.cgroup_v2_path = Path(cgroup_v2_path)
        self.cgroup_v1_dir = Path(cgroup_v1_dir)
        self.mountinfo_path = Path(mountinfo_path)
        self._max_include_candidates = (self._MAX_INCLUDE_CANDIDATES
                                        if max_include_candidates is None else max_include_candidates)
        self._max_include_files = (self._MAX_INCLUDE_FILES
                                   if max_include_files is None else max_include_files)
        self._max_include_bytes = (self._MAX_INCLUDE_BYTES
                                   if max_include_bytes is None else max_include_bytes)

    @staticmethod
    def _symlinked_components(path: Path, stop: Path) -> bool:
        """True if `path` or any parent up to (excluding) `stop` is a symlink.

        ``O_NOFOLLOW`` only protects the final component, so globs must reject
        symlinked intermediate directories explicitly.
        """
        current = path
        while current != stop and current != current.parent:
            if current.is_symlink():
                return True
            current = current.parent
        return False

    def _read_detail(self, path: Path) -> tuple[str, str | None]:
        """Read a bounded regular file without following symlinks.

        Returns (text, reason). `reason` is None on success (including an empty
        but readable file); otherwise it says why the file could not be audited:
        `symlink`, `missing`, `directory`, `oversized` or `unreadable`.
        """
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        try:
            fd = os.open(path, flags)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                return "", "symlink"
            if exc.errno == errno.ENOENT:
                return "", "missing"
            # Windows refuses to open a directory read-only (EACCES), so
            # classify directories here rather than relying on fstat.
            if os.path.isdir(path) and not os.path.islink(path):
                return "", "directory"
            return "", "unreadable"
        try:
            info = os.fstat(fd)
            if stat.S_ISDIR(info.st_mode):
                return "", "directory"
            if not stat.S_ISREG(info.st_mode):
                return "", "unreadable"
            chunks: list[bytes] = []
            remaining = MAX_FILE_BYTES
            while remaining > 0:
                chunk = os.read(fd, min(65536, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            if os.read(fd, 1):
                # File exceeds the cap: fail closed rather than lint a truncated copy.
                return "", "oversized"
            return b"".join(chunks).decode("utf-8", errors="replace"), None
        except OSError:
            return "", "unreadable"
        finally:
            os.close(fd)

    def _read_status(self, path: Path) -> tuple[str, bool]:
        """Backward-compatible (text, readable) view of :meth:`_read_detail`."""
        text, reason = self._read_detail(path)
        return text, reason is None

    def _read(self, path: Path) -> str:
        return self._read_status(path)[0]

    def meminfo(self) -> str:
        return self._read(self.meminfo_path)

    def loadavg(self) -> str:
        return self._read(self.loadavg_path)

    def ssh_config_failure(self) -> str | None:
        """Why the main config cannot be audited, or None when it is readable.

        Uses the same vocabulary as Include findings: `symlink`, `missing`,
        `directory`, `oversized`, `unreadable`.
        """
        if self._symlinked_components(self.ssh_path, self.ssh_path.parent.parent):
            # O_NOFOLLOW would not protect a symlinked parent directory.
            return "symlink"
        return self._read_detail(self.ssh_path)[1]

    def ssh_config_read(self) -> tuple[str, bool]:
        """Return (text, readable): plain, untrusted config text and main-file status.

        `text` has no provenance markers; `readable` says whether the main
        file was readable. Text can never set `detail.source`.
        For provenance, use `ssh_config_segments()` with
        `check_ssh_config(text, *, sources=..., include_errors=...)`, passing
        the sources and Include errors out of band via `config_inputs()`.
        """
        if self._symlinked_components(self.ssh_path, self.ssh_path.parent.parent):
            # O_NOFOLLOW would not protect a symlinked parent directory.
            return "", False
        main, reason = self._read_detail(self.ssh_path)
        if reason:
            return "", False
        if not main:
            return "", True
        segments = self._expand_ssh(self.ssh_path, main, depth=0, stack=(),
                                    budget=self._new_include_budget())
        return config_inputs(segments)[0], True

    # sshd allows several whitespace-separated Include patterns per line and
    # includes may nest; cap the nesting so a cycle cannot recurse forever.
    _MAX_INCLUDE_DEPTH = 8
    # A single pattern can match an unbounded number of files; cap the
    # breadth as well as the depth so one Include cannot exhaust memory (#50).
    _MAX_INCLUDE_CANDIDATES = MAX_INCLUDE_CANDIDATES
    _MAX_INCLUDE_FILES = MAX_INCLUDE_FILES
    _MAX_INCLUDE_BYTES = MAX_INCLUDE_BYTES

    def _new_include_budget(self) -> dict[str, int | bool]:
        return {"remaining": self._max_include_files, "reported": False,
                "bytes_remaining": self._max_include_bytes, "bytes_reported": False}

    @staticmethod
    def _include_patterns(stripped: str) -> list[str] | None:
        """Patterns for an `Include` line, or None when the line is not one.

        sshd accepts `Include <glob>`, `Include=<glob>`, `Include = <glob>`
        and a quoted pattern (`"..."` or `'...'`); all keywords are
        case-insensitive. A concatenated `Include<glob>` is rejected by
        sshd and stays an ordinary (audited, fail-closed) line (#127).
        """
        if not stripped or stripped.startswith("#"):
            return None
        parts = stripped.split(None, 1)
        head = parts[0]
        rest = parts[1] if len(parts) == 2 else ""
        if "=" in head:
            keyword, _, attached = head.partition("=")
            if keyword.lower() != "include":
                return None
            # `Include=<glob>` and `Include= <glob>` both attach here.
            rest = " ".join(x for x in (attached, rest) if x)
        elif head.lower() != "include":
            return None
        tokens: list[str] = []
        for token in _strip_comment(rest).split():
            if len(token) >= 2 and token[0] == token[-1] and token[0] in "\"'":
                token = token[1:-1]
            if token:
                tokens.append(token)
        return tokens

    def _expand_ssh(self, path: Path, content: str, depth: int,
                    stack: tuple[Path, ...],
                    budget: dict[str, int | bool] | None = None
                    ) -> list[dict[str, str]]:
        """Segments for one config file, Includes expanded in place.

        A segment is `{"path", "text"}` for config lines or
        `{"reason", "path", "source"}` for an Include that could not be
        expanded. Provenance travels in the segment, never in the text (#34).
        """
        if budget is None:
            budget = self._new_include_budget()
        segments: list[dict[str, str]] = []
        pending: list[str] = []
        stack = stack + (path.resolve(),)

        def flush() -> None:
            if pending:
                segments.append({"path": str(path), "text": "\n".join(pending)})
                pending.clear()

        for line in content.splitlines():
            # sshd parses each line as a C string, so nothing after a NUL is
            # config; cutting there also keeps reader markers unforgeable.
            line = line.split("\x00", 1)[0]
            stripped = line.strip()
            patterns = self._include_patterns(stripped)
            if patterns is not None:
                # Lines after the Include belong to this file again, so the
                # segment is closed here and reopened below.
                flush()
                if not patterns:
                    # A bare or comment-only Include names nothing to read, so
                    # sshd rejects the file; report it instead of an all-clear.
                    segments.append({"reason": "no-pattern", "path": str(path),
                                     "source": str(path)})
                for pattern in patterns:
                    candidate_pattern = Path(pattern)
                    if not candidate_pattern.is_absolute():
                        # Relative patterns resolve against the directory of
                        # the file containing the Include, not the main config.
                        candidate_pattern = path.parent / candidate_pattern
                    candidates = sorted(glob.glob(str(candidate_pattern)))
                    if len(candidates) > self._max_include_candidates:
                        # Part of the config would not be audited: fail closed
                        # with an unknown, and keep other patterns usable.
                        segments.append({"reason": "too-many-includes",
                                         "path": str(candidate_pattern),
                                         "source": str(path)})
                        continue
                    for candidate in candidates:
                        candidate_path = Path(candidate)
                        if self._symlinked_components(candidate_path, path.parent.parent):
                            # A symlinked directory in the Include path hides
                            # which files sshd would really read.
                            segments.append({"reason": "symlink", "path": candidate,
                                             "source": str(path)})
                            continue
                        if candidate_path.resolve() in stack:
                            segments.append({"reason": "cycle", "path": candidate,
                                             "source": str(path)})
                            continue
                        if depth + 1 > self._MAX_INCLUDE_DEPTH:
                            segments.append({"reason": "depth", "path": candidate,
                                             "source": str(path)})
                            continue
                        if int(budget["remaining"]) <= 0:
                            # One finding for the whole audit: later files are
                            # not read, but whatever was collected stays (#68).
                            if not budget["reported"]:
                                segments.append({"reason": "too-many-includes",
                                                 "path": candidate,
                                                 "source": str(path)})
                                budget["reported"] = True
                            continue
                        budget["remaining"] = int(budget["remaining"]) - 1
                        included, reason = self._read_detail(candidate_path)
                        if reason:
                            # An unreadable drop-in hides directives: fail closed.
                            segments.append({"reason": reason, "path": candidate,
                                             "source": str(path)})
                        elif included:
                            size = len(included.encode("utf-8"))
                            if int(budget["bytes_remaining"]) < size:
                                # One finding for the whole audit; this file
                                # was read but its directives are not applied.
                                if not budget["bytes_reported"]:
                                    segments.append({
                                        "reason": "too-many-include-bytes",
                                        "path": candidate, "source": str(path)})
                                    budget["bytes_reported"] = True
                                continue
                            budget["bytes_remaining"] = int(budget["bytes_remaining"]) - size
                            segments.extend(self._expand_ssh(
                                candidate_path, included, depth + 1, stack, budget))
                continue
            pending.append(line)
        flush()
        return segments

    def ssh_config_segments(self) -> tuple[list[dict[str, str]], bool]:
        """Return `(segments, readable)` in sshd processing order.

        Each segment carries its own file, so a caller never has to parse
        provenance out of config text (#34).
        """
        if self._symlinked_components(self.ssh_path, self.ssh_path.parent.parent):
            return [], False
        main, reason = self._read_detail(self.ssh_path)
        if reason:
            return [], False
        if not main:
            return [], True
        return self._expand_ssh(self.ssh_path, main, depth=0, stack=(),
                                budget=self._new_include_budget()), True

    def ssh_config_sourced(self) -> str:
        """Deprecated: plain config text with no markers (see `ssh_config_segments`)."""
        return self.ssh_config_read()[0]

    def ssh_config(self) -> str:
        return self.ssh_config_sourced()

    def failed_units(self, runner=None) -> list[dict[str, str]]:
        return run_systemctl_failed(runner)

    def unit_dirs(self) -> list[Path]:
        """Directories where systemd looks for unit files, most specific first.

        One level each: `check_masked_wanted` only reads `*.wants/` inside
        them, so this stays bounded and read-only (#159).
        """
        return [Path("/etc/systemd/system"), Path("/run/systemd/system"),
                Path("/usr/lib/systemd/system"), Path("/lib/systemd/system")]

    def cpu_count(self) -> int:
        return os.cpu_count() or 1

    def effective_cpu_count(self) -> tuple[int, str]:
        """Return (effective CPUs, source), honouring cgroup v2/v1 CPU quotas."""
        host = self.cpu_count()
        v2 = self._read(self.cgroup_v2_path).split()
        if len(v2) == 2:
            quota = self._quota_to_cpus(v2[0], v2[1])
            if quota is not None:
                return max(1, min(host, quota)), "cgroup-v2"
        quota_text = self._read(self.cgroup_v1_dir / "cpu.cfs_quota_us").strip()
        period_text = self._read(self.cgroup_v1_dir / "cpu.cfs_period_us").strip()
        if quota_text and period_text:
            quota = self._quota_to_cpus(quota_text, period_text)
            if quota is not None:
                return max(1, min(host, quota)), "cgroup-v1"
        return host, "host"

    @staticmethod
    def _quota_to_cpus(quota_text: str, period_text: str) -> int | None:
        if quota_text == "max":
            return None
        try:
            quota, period = int(quota_text), int(period_text)
        except ValueError:
            return None
        if quota <= 0 or period <= 0:
            return None
        return math.ceil(quota / period)

    def disk_usage(self, path: str) -> float | None:
        usage = shutil.disk_usage(path)
        if usage.total <= 0:
            # No usable size means no percentage; None keeps the check unknown.
            return None
        return 100.0 * usage.used / usage.total

    def disk_usage_bytes(self, path: str) -> tuple[int, int, int]:
        usage = shutil.disk_usage(path)
        return usage.total, usage.used, usage.free

    def lstat(self, path: str) -> os.stat_result:
        """Read one path's metadata without following symlinks (#15)."""
        return os.lstat(path)

    def disk_identity(self, path: str) -> dict:
        """Which filesystem `path` is really on: device, mount point, type.

        A path can sit on a tmpfs or an overlay while a reader expects the root
        filesystem, and the percentage alone does not say so (#186). Every key
        is best effort: an unreadable mountinfo leaves just the device.
        """
        detail: dict = {}
        try:
            detail["device"] = os.stat(path).st_dev
        except OSError:
            return detail
        try:
            text = self._read(self.mountinfo_path)
        except OSError:
            return detail
        found = mount_for(path, text)
        if found is not None:
            detail["mount_point"], detail["filesystem"] = found
        return detail
