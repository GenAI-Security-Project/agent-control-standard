"""read_trusted_file: the one reader for every secret or trusted file (issue #576, review rounds 2 and 3).

The HMAC secret, the Guardian's ML-DSA-65 seed, and the key document all go through it. It opens the file once,
without following a symlink and without blocking, then checks the open descriptor: a regular file, owned by this
user or root, in a directory no group or other can write unless it is sticky, and the caller's mode rule. It reads
at most max_bytes and raises the caller's error class for every problem.
"""
from __future__ import annotations

import os
import stat
import subprocess
import tempfile
import threading
import unittest
from types import SimpleNamespace
from unittest import mock

from acs.client import (
    SecretFilePermissionsError,
    SecretFileUnreadableError,
    load_hmac_secret,
    not_writable_by_others,
    owner_only,
    read_trusted_file,
)
from acs.client import _secrets

SETTING = "ACS_GUARDIAN_SIGNING_KEY_FILE"
POSIX = os.name != "nt"


class Refused(Exception):
    pass


class Unreadable(Exception):
    pass


def read(path: str, *, rule=owner_only, max_bytes: int = 100) -> bytes:
    return read_trusted_file(path, setting=SETTING, max_bytes=max_bytes, mode_rule=rule, refused=Refused,
                             unreadable=Unreadable)


@unittest.skipUnless(POSIX, "mode bits, owners, symlinks and FIFOs are POSIX")
class ReadTrustedFile(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = directory.name
        patcher = mock.patch.object(_secrets, "_IS_WINDOWS", False)
        patcher.start()
        self.addCleanup(patcher.stop)

    def write(self, mode: int, content: bytes = b"a" * 65, name: str = "secret.key", directory: str | None = None) -> str:
        path = os.path.join(directory or self.dir, name)
        with open(path, "wb") as f:
            f.write(content)
        os.chmod(path, mode)
        return path

    def test_an_owner_only_file_is_read(self) -> None:
        for mode in (0o600, 0o400):
            with self.subTest(mode=oct(mode)):
                self.assertEqual(read(self.write(mode, name=f"k{mode:o}")), b"a" * 65)

    def test_the_owner_only_rule_refuses_group_or_other_access(self) -> None:
        for mode in (0o640, 0o604, 0o644):
            with self.subTest(mode=oct(mode)), self.assertRaises(Refused) as caught:
                read(self.write(mode, name=f"k{mode:o}"))
            self.assertTrue(str(caught.exception).startswith(f"{SETTING} "))
            self.assertIn("too permissive", str(caught.exception))

    def test_the_public_rule_refuses_only_writes_by_others(self) -> None:
        self.assertEqual(read(self.write(0o644), rule=not_writable_by_others), b"a" * 65)
        for mode in (0o664, 0o646):
            with self.subTest(mode=oct(mode)), self.assertRaisesRegex(Refused, "writable by group or other"):
                read(self.write(mode, name=f"k{mode:o}"), rule=not_writable_by_others)

    def test_a_symlink_is_refused(self) -> None:
        link = os.path.join(self.dir, "link.key")
        os.symlink(self.write(0o600), link)
        with self.assertRaisesRegex(Refused, f"{SETTING} .*symlink"):
            read(link)

    def test_a_directory_is_refused(self) -> None:
        inner = os.path.join(self.dir, "inner")
        os.mkdir(inner, 0o700)
        with self.assertRaisesRegex(Refused, "regular file"):
            read(inner)

    def test_a_fifo_is_refused_without_blocking(self) -> None:
        # Review CR3-2: a plain open of a FIFO with no writer waits forever.
        fifo = os.path.join(self.dir, "fifo.key")
        os.mkfifo(fifo, 0o600)
        outcome: list[BaseException | bytes] = []

        def attempt() -> None:
            try:
                outcome.append(read(fifo))
            except BaseException as e:  # noqa: BLE001
                outcome.append(e)

        worker = threading.Thread(target=attempt, daemon=True)
        worker.start()
        worker.join(5)
        if worker.is_alive():
            # Unblock the stuck open so the test process can exit, then fail.
            with open(fifo, "wb"):
                pass
            self.fail("opening a FIFO blocked")
        self.assertIsInstance(outcome[0], Refused)
        self.assertIn("regular file", str(outcome[0]))

    def test_the_open_flags(self) -> None:
        # The directory is opened once with O_DIRECTORY, and the file inside it with dir_fd (round 4 ruling).
        real_open = os.open
        calls = []

        def spy(path, flags, *args, **kwargs):
            calls.append((path, flags, kwargs.get("dir_fd")))
            return real_open(path, flags, *args, **kwargs)

        with mock.patch.object(_secrets.os, "open", side_effect=spy):
            read(self.write(0o600))
        directory, file = calls
        self.assertTrue(directory[1] & os.O_DIRECTORY)
        self.assertEqual(file[0], "secret.key")
        self.assertIsNotNone(file[2])
        for name in ("O_NOFOLLOW", "O_NONBLOCK", "O_BINARY"):
            if hasattr(os, name):
                self.assertTrue(file[1] & getattr(os, name), name)

    def _fstat_as(self, *, file_uid: int | None = None, dir_uid: int | None = None) -> mock._patch:
        """Report another owner for the file or its directory, since a test can't chown without root."""
        real_fstat = os.fstat

        def fstat(fd):
            st = real_fstat(fd)
            uid = dir_uid if stat.S_ISDIR(st.st_mode) else file_uid
            if uid is None:
                return st
            return SimpleNamespace(st_mode=st.st_mode, st_uid=uid, st_size=st.st_size)
        return mock.patch.object(_secrets.os, "fstat", side_effect=fstat)

    def test_another_owner_is_refused_and_root_is_accepted(self) -> None:
        path = self.write(0o600)
        with self._fstat_as(file_uid=os.geteuid() + 1), self.assertRaisesRegex(Refused, "owned by uid"):
            read(path)
        with self._fstat_as(file_uid=0):
            self.assertEqual(read(path), b"a" * 65)

    def test_a_directory_another_user_owns_is_refused_for_a_secret(self) -> None:
        # Review round 4 CR3: whoever owns the directory can replace the file in it.
        path = self.write(0o600)
        with self._fstat_as(dir_uid=os.geteuid() + 1), self.assertRaisesRegex(Refused, "directory .* owned by uid"):
            read(path)
        with self._fstat_as(dir_uid=0):
            self.assertEqual(read(path), b"a" * 65)

    def test_a_public_file_skips_both_owner_checks(self) -> None:
        # Review round 4 CR2: a client reads the Guardian's key document, which the Guardian owns.
        path = self.write(0o644)
        other = os.geteuid() + 1
        with self._fstat_as(file_uid=other, dir_uid=other):
            data = read_trusted_file(path, setting=SETTING, max_bytes=100, mode_rule=not_writable_by_others,
                                     refused=Refused, require_owner=False)
        self.assertEqual(data, b"a" * 65)

    def test_only_a_world_writable_directory_without_the_sticky_bit_is_refused(self) -> None:
        # Review round 4 RR1: mkdir under umask 002 gives 0775, and a 0600 secret in it must still load.
        shared = os.path.join(self.dir, "shared")
        os.mkdir(shared)
        path = self.write(0o600, directory=shared)
        try:
            for mode in (0o700, 0o750, 0o770, 0o775, 0o1777):
                os.chmod(shared, mode)
                with self.subTest(mode=oct(mode)):
                    self.assertEqual(read(path), b"a" * 65)
            for mode in (0o777, 0o707, 0o703):
                os.chmod(shared, mode)
                with self.subTest(mode=oct(mode)), self.assertRaisesRegex(Refused, "world-writable"):
                    read(path)
        finally:
            os.chmod(shared, 0o700)

    def test_dot_dot_through_a_link_is_resolved_by_the_kernel(self) -> None:
        # Review round 4 CR3: os.path.abspath would collapse link/.. lexically and check the wrong directory.
        open_dir = os.path.join(self.dir, "open")
        os.mkdir(open_dir)
        os.chmod(open_dir, 0o777)
        inner = os.path.join(open_dir, "inner")
        os.mkdir(inner, 0o700)
        os.symlink(inner, os.path.join(self.dir, "link"))
        self.write(0o600, directory=open_dir)
        try:
            # Lexically this is self.dir/secret.key, which doesn't exist. The kernel reaches open/secret.key.
            with self.assertRaisesRegex(Refused, "world-writable"):
                read(os.path.join(self.dir, "link", "..", "secret.key"))
        finally:
            os.chmod(open_dir, 0o700)

    def test_a_symlink_loop_in_the_directory_gets_the_directory_message(self) -> None:
        # Review round 4 CR10: only the last component can make the file open fail with ELOOP.
        loop = os.path.join(self.dir, "loop")
        os.symlink(loop, loop)
        with self.assertRaisesRegex(Unreadable, "directory .* cannot be opened"):
            read(os.path.join(loop, "secret.key"))

    def test_an_os_error_after_open_raises_the_callers_class(self) -> None:
        # Review CR3-6: never a raw OSError.
        path = self.write(0o600)
        with mock.patch.object(_secrets.os, "fstat", side_effect=OSError(5, "I/O error")), \
                self.assertRaisesRegex(Unreadable, SETTING):
            read(path)
        with mock.patch.object(_secrets.os, "read", side_effect=OSError(5, "I/O error")), \
                self.assertRaisesRegex(Unreadable, SETTING):
            read(path)

    def test_a_missing_file_raises_the_callers_class(self) -> None:
        with self.assertRaisesRegex(Unreadable, SETTING):
            read(os.path.join(self.dir, "absent"))

    def test_unreadable_defaults_to_refused(self) -> None:
        with self.assertRaises(Refused):
            read_trusted_file(os.path.join(self.dir, "absent"), setting=SETTING, max_bytes=10, mode_rule=owner_only,
                              refused=Refused)

    def test_a_file_past_max_bytes_is_unreadable(self) -> None:
        # Review round 4 CR6: too large is not a permissions problem, so it raises the unreadable class.
        with self.assertRaisesRegex(Unreadable, "larger than 64 bytes"):
            read(self.write(0o600), max_bytes=64)


@unittest.skipUnless(POSIX, "mode bits and FIFOs are POSIX")
class HmacSecretFile(unittest.TestCase):
    """load_hmac_secret reads through the same reader, so it never checks a path and opens it again (CR3-4)."""

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = directory.name
        env = {k: v for k, v in os.environ.items() if not k.startswith("ACS_")}
        patcher = mock.patch.dict(os.environ, env, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        mock.patch.object(_secrets, "audit_event").start()
        self.addCleanup(mock.patch.stopall)

    def test_a_fifo_is_refused_without_blocking(self) -> None:
        fifo = os.path.join(self.dir, "hmac.key")
        os.mkfifo(fifo, 0o600)
        os.environ["ACS_HMAC_SECRET_FILE"] = fifo
        with self.assertRaisesRegex(SecretFilePermissionsError, "regular file"):
            load_hmac_secret()

    def test_an_oversized_secret_is_unreadable_and_audited(self) -> None:
        path = os.path.join(self.dir, "hmac.key")
        with open(path, "wb") as f:
            f.write(b"a" * (_secrets.MAX_SECRET_FILE_BYTES + 1))
        os.chmod(path, 0o600)
        os.environ["ACS_HMAC_SECRET_FILE"] = path
        with self.assertRaisesRegex(SecretFileUnreadableError, "larger than"):
            load_hmac_secret()
        self.assertEqual(_secrets.audit_event.call_args.args[0], "hmac_secret_file_unreadable")

    def test_an_empty_file_is_unreadable(self) -> None:
        path = os.path.join(self.dir, "hmac.key")
        with open(path, "wb"):
            pass
        os.chmod(path, 0o600)
        os.environ["ACS_HMAC_SECRET_FILE"] = path
        with self.assertRaisesRegex(SecretFileUnreadableError, "cannot be read"):
            load_hmac_secret()


class WindowsUnreadableAcl(unittest.TestCase):
    """As on POSIX, a check that cannot run refuses; the Windows opt-in covers only that case, and warns."""

    def setUp(self) -> None:
        patcher = mock.patch.object(_secrets, "_IS_WINDOWS", True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_refused_without_the_opt_in(self) -> None:
        with mock.patch.dict(os.environ, {_secrets._ALLOW_UNCHECKED_ENV: ""}), \
                mock.patch.object(_secrets, "_windows_acl_problem", side_effect=_secrets._WindowsAclUnreadable("denied")):
            problem = owner_only(SETTING, "C:/key", 0o666, 0)
        self.assertIn(_secrets._ALLOW_UNCHECKED_ENV, problem)
        self.assertIn("could not be read", problem)

    def test_the_opt_in_warns_and_passes(self) -> None:
        with mock.patch.dict(os.environ, {_secrets._ALLOW_UNCHECKED_ENV: "1"}), \
                mock.patch.object(_secrets, "_windows_acl_problem", side_effect=_secrets._WindowsAclUnreadable("denied")), \
                mock.patch("sys.stderr") as stderr:
            self.assertIsNone(owner_only(SETTING, "C:/key", 0o666, 0))
        self.assertIn("was not checked", "".join(c.args[0] for c in stderr.write.call_args_list))

    def test_the_opt_in_does_not_skip_a_reported_acl_problem(self) -> None:
        with mock.patch.dict(os.environ, {_secrets._ALLOW_UNCHECKED_ENV: "1"}), \
                mock.patch.object(_secrets, "_windows_acl_problem", return_value="S-1-1-0 has access"):
            problem = owner_only(SETTING, "C:/key", 0o666, 0)
        self.assertEqual(problem, "S-1-1-0 has access")

    def test_no_descriptor_is_not_checked_either(self) -> None:
        with mock.patch.dict(os.environ, {_secrets._ALLOW_UNCHECKED_ENV: ""}):
            problem = owner_only(SETTING, "C:/key", 0o666)
        self.assertIn("could not be read", problem)

    def test_the_reader_passes_its_open_descriptor(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "secret.key")
            with open(path, "wb") as f:
                f.write(b"a" * 65)
            os.chmod(path, 0o600)
            seen = []

            def check(setting: str, checked: str, fd: int) -> None:
                seen.append(os.path.samestat(os.fstat(fd), os.stat(path)))

            with mock.patch.dict(os.environ, {_secrets._ALLOW_UNCHECKED_ENV: ""}), \
                    mock.patch.object(_secrets, "_windows_acl_problem", side_effect=check):
                self.assertEqual(read(path), b"a" * 65)
            self.assertEqual(seen, [True])

    def test_the_public_rule_checks_nothing_on_windows(self) -> None:
        self.assertIsNone(not_writable_by_others(SETTING, "C:/keys.json", 0o666, 0))


@unittest.skipUnless(os.name == "nt", "the Windows ACL check reads NTFS DACLs")
class WindowsAcl(unittest.TestCase):
    """On Windows, a secret's DACL is read through the open descriptor: only this user, SYSTEM and Administrators."""

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = directory.name
        patcher = mock.patch.dict(os.environ, {_secrets._ALLOW_UNCHECKED_ENV: ""})
        patcher.start()
        self.addCleanup(patcher.stop)
        user = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"], capture_output=True, text=True,
                              check=True).stdout.strip()
        self.user_sid = user.rsplit(",", 1)[-1].strip('" ')     # e.g. "host\name","S-1-5-21-...-1001"

    def write(self, name: str = "secret.key", directory: str | None = None) -> str:
        path = os.path.join(directory or self.dir, name)
        with open(path, "wb") as f:
            f.write(b"a" * 65)
        return path

    def icacls(self, path: str, *args: str) -> None:
        result = subprocess.run(["icacls", path, *args], capture_output=True)
        if result.returncode != 0:
            output = (result.stdout + result.stderr).decode(errors="replace")
            self.fail(f"icacls {' '.join(args)} failed: {output}")

    def test_a_file_only_the_user_can_read_is_read(self) -> None:
        path = self.write()
        self.icacls(path, "/inheritance:r", "/grant:r", f"*{self.user_sid}:R")
        self.assertEqual(read(path), b"a" * 65)

    def test_an_owner_rights_entry_is_read(self) -> None:
        # Some Windows versions write the OWNER RIGHTS SID (S-1-3-4) next to the user; it stands for the file's
        # owner, which the check already requires to be one of the three allowed principals.
        path = self.write()
        self.icacls(path, "/inheritance:r", "/grant:r", f"*{self.user_sid}:R",
                    "/grant", f"*{_secrets._OWNER_RIGHTS_SID}:R")
        self.assertEqual(read(path), b"a" * 65)

    def test_system_and_administrators_may_also_be_named(self) -> None:
        path = self.write()
        self.icacls(path, "/inheritance:r", "/grant:r", f"*{self.user_sid}:R",
                    "/grant", "*S-1-5-18:F", "/grant", "*S-1-5-32-544:F")
        self.assertEqual(read(path), b"a" * 65)

    def test_another_trustee_with_access_is_refused(self) -> None:
        for sid in ("S-1-1-0", "S-1-5-32-545", "S-1-5-11"):    # Everyone, Users, Authenticated Users
            path = self.write(f"secret-{sid}.key")
            self.icacls(path, "/inheritance:r", "/grant:r", f"*{self.user_sid}:F", "/grant", f"*{sid}:R")
            with self.subTest(sid=sid), self.assertRaisesRegex(Refused, sid):
                read(path)

    def test_the_printed_command_repairs_an_entry_on_the_file(self) -> None:
        path = self.write()
        self.icacls(path, "/inheritance:r", "/grant:r", f"*{self.user_sid}:F", "/grant", "*S-1-1-0:R")
        with self.assertRaisesRegex(Refused, "S-1-1-0") as caught:
            read(path)
        command = str(caught.exception).split("cmd.exe:  ")[1].split("   PowerShell:")[0]
        result = subprocess.run(command, shell=True, capture_output=True)
        self.assertEqual(result.returncode, 0, (result.stdout + result.stderr).decode(errors="replace"))
        self.assertEqual(read(path), b"a" * 65)

    def test_the_opt_in_does_not_override_a_readable_acl(self) -> None:
        path = self.write()
        self.icacls(path, "/inheritance:r", "/grant:r", f"*{self.user_sid}:F", "/grant", "*S-1-1-0:R")
        with mock.patch.dict(os.environ, {_secrets._ALLOW_UNCHECKED_ENV: "1"}), \
                self.assertRaisesRegex(Refused, "S-1-1-0"):
            read(path)

    def test_access_inherited_from_the_directory_is_refused(self) -> None:
        shared = os.path.join(self.dir, "inherited")
        os.mkdir(shared)
        self.icacls(shared, "/inheritance:r", "/grant:r", f"*{self.user_sid}:(OI)(CI)F",
                    "/grant", "*S-1-1-0:(OI)(CI)(RX)")
        path = self.write(directory=shared)
        with self.assertRaisesRegex(Refused, "S-1-1-0"):
            read(path)

    def test_an_inherited_entry_after_the_user_is_refused(self) -> None:
        shared = os.path.join(self.dir, "inherited-last")
        os.mkdir(shared)
        self.icacls(shared, "/inheritance:r", "/grant:r", "*S-1-1-0:(OI)(CI)(RX)",
                    f"*{self.user_sid}:(OI)(CI)F")
        path = self.write(directory=shared)
        with self.assertRaisesRegex(Refused, "S-1-1-0"):
            read(path)

    def test_inherited_access_that_names_only_the_user_is_read(self) -> None:
        private = os.path.join(self.dir, "private")
        os.mkdir(private)
        self.icacls(private, "/inheritance:r", "/grant:r", f"*{self.user_sid}:(OI)(CI)F")
        path = self.write(directory=private)
        self.assertEqual(read(path), b"a" * 65)

    def test_a_non_ascii_path_is_read(self) -> None:
        directory = os.path.join(self.dir, "密钥目录")
        os.mkdir(directory)
        path = self.write("机密.txt", directory=directory)
        self.icacls(path, "/inheritance:r", "/grant:r", f"*{self.user_sid}:R")
        self.assertEqual(read(path), b"a" * 65)

    def test_a_file_owned_by_another_principal_is_refused(self) -> None:
        # ntdll.dll is owned by TrustedInstaller (S-1-5-80-...), which is neither this user nor SYSTEM nor
        # Administrators, and its DACL names TrustedInstaller too; whoever owns a file can rewrite its DACL.
        windows = os.environ.get("SystemRoot") or os.environ.get("windir")
        if not windows:
            self.skipTest("no SystemRoot")
        path = os.path.join(windows, "System32", "ntdll.dll")
        if not os.path.exists(path):
            self.skipTest("ntdll.dll not found")
        with self.assertRaisesRegex(Refused, "is owned by S-1-5-80-"):
            read(path)

    def test_a_null_dacl_is_refused(self) -> None:
        import ctypes

        path = self.write("null.key")
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        advapi32.SetNamedSecurityInfoW.argtypes = [ctypes.c_wchar_p, ctypes.c_ulong, ctypes.c_ulong,
                                                    ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                                                    ctypes.c_void_p]
        advapi32.SetNamedSecurityInfoW.restype = ctypes.c_ulong
        rc = advapi32.SetNamedSecurityInfoW(path, 1, 0x4, None, None, None, None)   # SE_FILE_OBJECT, DACL
        self.assertEqual(rc, 0, f"SetNamedSecurityInfoW failed with {rc}")
        with self.assertRaisesRegex(Refused, "NULL DACL"):
            read(path)

    def test_a_descriptor_without_a_handle_is_refused(self) -> None:
        path = self.write()
        self.icacls(path, "/inheritance:r", "/grant:r", f"*{self.user_sid}:R")
        with mock.patch("msvcrt.get_osfhandle", side_effect=OSError(9, "Bad file descriptor")), \
                self.assertRaisesRegex(Refused, "could not be read"):
            read(path)


if __name__ == "__main__":
    unittest.main()
