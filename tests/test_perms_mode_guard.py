"""An absurd st_mode from the injected lstat must not crash the perms check.

`stat.S_IMODE`, `S_ISLNK` and `S_ISDIR` do bit operations that raise
OverflowError when the mode does not fit in a C unsigned long. A reader
is injected (the check is documented as testable through one), so the
value is untrusted input, not a filesystem fact.
"""

from sysguard.checks import check_world_writable


class AbsurdMode:
    st_mode = 1 << 200
    st_uid = 0
    st_gid = 0


def test_an_absurd_mode_is_unknown_not_an_overflow():
    findings = check_world_writable(["/tmp"], lambda path: AbsurdMode())
    assert len(findings) == 1
    assert findings[0].check == "perms"
    assert findings[0].severity == "unknown"
    assert findings[0].detail["reason"] == "invalid-mode"


def test_a_negative_mode_is_unknown():
    class NegativeMode:
        st_mode = -1
        st_uid = 0
        st_gid = 0

    findings = check_world_writable(["/tmp"], lambda path: NegativeMode())
    assert [f.severity for f in findings] == ["unknown"]
    assert findings[0].detail["reason"] == "invalid-mode"


def test_a_normal_mode_is_unaffected():
    class WorldWritable:
        # A directory's mode carries the file-type bits; 0o777 alone is not a dir.
        st_mode = 0o040777
        st_uid = 0
        st_gid = 0

    findings = check_world_writable(["/tmp"], lambda path: WorldWritable())
    assert [f.check for f in findings] == ["perms.world_writable"]
