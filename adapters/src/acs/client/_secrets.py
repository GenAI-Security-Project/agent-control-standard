from __future__ import annotations

import errno
import os
import stat
import sys
from collections.abc import Callable

from acs.client._audit import audit_event


class SecretFilePermissionsError(RuntimeError):
    """ACS_HMAC_SECRET_FILE exists but its permissions / ownership leak the secret."""


class SecretFileUnreadableError(RuntimeError):
    """ACS_HMAC_SECRET_FILE is configured but cannot be read, or is empty."""


class SigningMaterialMissing(RuntimeError):
    """No usable secret or label, so nothing may be sent: ACS-Core signs every request (§10)."""

    def __init__(self, cause: str, message: str) -> None:
        super().__init__(message)
        self.cause = cause


# §10: the secret MUST be at least 32 bytes from a cryptographically secure random source.
MIN_SECRET_BYTES = 32

# Windows carries no owner/group/other bits: stat() reports 0o666 for every ordinary file, so the
# 0600 rule below is replaced there by the file's NTFS DACL, read from the open descriptor (#523).
_IS_WINDOWS = os.name == "nt"
_ALLOW_UNCHECKED_ENV = "ACS_ALLOW_UNCHECKED_KEY_PERMS"

# The other two principals a secret's Windows DACL may name. This user's SID is read from the
# process token when the check runs.
_SYSTEM_SID = "S-1-5-18"
_ADMINISTRATORS_SID = "S-1-5-32-544"
# In an ACL this SID stands for the file's owner ("OWNER RIGHTS"). The owner is checked separately to be
# one of the three allowed principals, so an allow entry naming it grants only an allowed principal.
_OWNER_RIGHTS_SID = "S-1-3-4"

# ACE types, from winnt.h. A granting type must name one of the allowed SIDs. The rest neither grant
# access nor, in a DACL, change who has it: deny entries restrict, and audit, label and attribute
# entries say nothing about access.
_GRANT_ACE_TYPES = frozenset({0, 9})        # ACCESS_ALLOWED_ACE, ACCESS_ALLOWED_CALLBACK_ACE
_OBJECT_GRANT_ACE_TYPES = frozenset({5, 11})  # ACCESS_ALLOWED_OBJECT_ACE and its callback form
_OTHER_ACE_TYPES = frozenset({1, 2, 3, 6, 7, 8, 10, 12, 13, 14, 15, 16, 17, 18, 19})
_ACE_OBJECT_TYPE_PRESENT = 0x1
_ACE_INHERITED_OBJECT_TYPE_PRESENT = 0x2
_INHERIT_ONLY_ACE = 0x08


class _WindowsAclUnreadable(Exception):
    """The file's Windows DACL could not be read, so owner_only cannot tell who has access."""


# A mode rule takes (setting, path, mode, fd) and returns why the file can't be trusted, or None.
# fd is the open descriptor read_trusted_file already holds, so a rule can look at the object itself;
# the POSIX rules ignore it, and the Windows ACL check reads the DACL through it.
ModeRule = Callable[[str, str, int, "int | None"], "str | None"]


def owner_only(setting: str, path: str, mode: int, fd: int | None = None) -> str | None:
    """The rule for a secret: no group or other access at all, 0600 or 0400.

    Windows reports 0o666 for every file, so there the rule reads the file's owner and DACL through the open
    descriptor: the file must be owned by this user, SYSTEM or Administrators, and only they may have access. A
    DACL that names anyone else and a missing (NULL) DACL are refused. An ACL that cannot be read at all is
    refused too, unless the operator sets ACS_ALLOW_UNCHECKED_KEY_PERMS=1, which then says on stderr that the
    file went unchecked.
    """
    if _IS_WINDOWS:
        if fd is None:
            return _acl_unreadable_problem(setting, path, "no open file descriptor was passed")
        try:
            return _windows_acl_problem(setting, path, fd)
        except _WindowsAclUnreadable as e:
            return _acl_unreadable_problem(setting, path, str(e))
    if mode & 0o077:
        return (f"{setting} {path!r} mode {oct(mode)} is too permissive. It must be 0600 or 0400, "
                f"with no group or other access. Fix: chmod 600 {path}")
    return None


def _acl_unreadable_problem(setting: str, path: str, reason: str) -> str | None:
    """Refuse when the DACL could not be read, unless the operator opted in; then warn on stderr and pass."""
    if os.environ.get(_ALLOW_UNCHECKED_ENV) == "1":
        print(f"[acs] WARNING: {_ALLOW_UNCHECKED_ENV}=1, so {path} was not checked against its Windows ACL "
              f"({reason}). Verify its ACL yourself.", file=sys.stderr)
        return None
    return (f"{setting} {path!r}: its Windows ACL could not be read ({reason}), so the owner-only check cannot "
            f"run. Restrict the file:  cmd.exe:  icacls \"{path}\" /inheritance:r /grant:r \"%USERNAME%:R\"   "
            f"PowerShell:  icacls \"{path}\" /inheritance:r /grant:r \"${{env:USERNAME}}:R\"; set "
            f"{_ALLOW_UNCHECKED_ENV}=1 only if you accept that the check cannot tell who has access.")


def _windows_acl_problem(setting: str, path: str, fd: int) -> str | None:
    """Why the open file is not owned by this user, SYSTEM or Administrators, or its DACL leaves access to anyone else.

    Reads the owner and the DACL from the open handle (GetSecurityInfo) rather than by name again, so the check
    is on the same object the bytes come from, as the POSIX checks on the descriptor. Refuses a missing (NULL)
    DACL, an owner outside the allowed three (an owner can rewrite the DACL), an entry for another trustee, and
    an entry type this check cannot evaluate. Raises _WindowsAclUnreadable when Windows will not give the ACL or
    this process's user SID, so the caller can apply the opt-in.
    """
    import ctypes
    from ctypes import wintypes

    from msvcrt import get_osfhandle

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32.GetSecurityInfo.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                         ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    advapi32.GetSecurityInfo.restype = wintypes.DWORD
    advapi32.GetAclInformation.argtypes = [ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD]
    advapi32.GetAclInformation.restype = wintypes.BOOL
    advapi32.GetAce.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p)]
    advapi32.GetAce.restype = wintypes.BOOL
    advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p,
                                             wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    def describe(code: int) -> str:
        return f"{ctypes.FormatError(code).strip()} (error {code})"

    def sid_string(sid: int) -> str | None:
        text = wintypes.LPWSTR()
        if not advapi32.ConvertSidToStringSidW(sid, ctypes.byref(text)):
            return None
        try:
            return text.value
        finally:
            kernel32.LocalFree(text)

    def current_user_sid() -> str:
        token = wintypes.HANDLE()
        if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x0008, ctypes.byref(token)):
            raise _WindowsAclUnreadable(f"OpenProcessToken failed: {describe(ctypes.get_last_error())}")
        try:
            size = wintypes.DWORD(0)
            # TokenUser = 1. The first call asks for the buffer size; the second fills it.
            advapi32.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))
            if not size.value:
                raise _WindowsAclUnreadable("GetTokenInformation reported no size for the user SID")
            buffer = ctypes.create_string_buffer(size.value)
            if not advapi32.GetTokenInformation(token, 1, buffer, size.value, ctypes.byref(size)):
                raise _WindowsAclUnreadable(f"GetTokenInformation failed: {describe(ctypes.get_last_error())}")
            sid = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p))[0]
            text = sid_string(sid)
            if text is None:
                raise _WindowsAclUnreadable("ConvertSidToStringSidW failed for the user SID")
            return text
        finally:
            kernel32.CloseHandle(token)

    try:
        handle = get_osfhandle(fd)
    except OSError as e:
        raise _WindowsAclUnreadable(f"no open Windows handle behind the descriptor ({e})") from e
    if handle == -1:
        raise _WindowsAclUnreadable("no open Windows handle behind the descriptor")
    dacl = ctypes.c_void_p()
    owner = ctypes.c_void_p()
    descriptor = ctypes.c_void_p()
    # SE_FILE_OBJECT = 1, OWNER_SECURITY_INFORMATION = 0x1, DACL_SECURITY_INFORMATION = 0x4.
    rc = advapi32.GetSecurityInfo(handle, 1, 0x5, ctypes.byref(owner), None, ctypes.byref(dacl), None,
                                  ctypes.byref(descriptor))
    if rc != 0:
        raise _WindowsAclUnreadable(f"GetSecurityInfo failed: {describe(rc)}")
    try:
        remedy = (f"cmd.exe:  icacls \"{path}\" /inheritance:r /grant:r \"%USERNAME%:R\"   "
                  f"PowerShell:  icacls \"{path}\" /inheritance:r /grant:r \"${{env:USERNAME}}:R\"")
        if not dacl.value:
            return (f"{setting} {path!r} has no Windows DACL (a NULL DACL), which grants everyone full access. "
                    f"FAT32 and exFAT report this for every file; a secret on such a volume has to move to "
                    f"NTFS. Restrict it: {remedy}")
        if not owner.value:
            raise _WindowsAclUnreadable("GetSecurityInfo returned no owner")
        owner_sid = sid_string(owner.value)
        if owner_sid is None:
            raise _WindowsAclUnreadable("ConvertSidToStringSidW failed for the owner SID")
        allowed = {current_user_sid(), _SYSTEM_SID, _ADMINISTRATORS_SID}
        if owner_sid not in allowed:
            return (f"{setting} {path!r} is owned by {owner_sid}; only this user, SYSTEM and Administrators may "
                    f"own a secret file, since its owner can rewrite its ACL. Take ownership: "
                    f"cmd.exe:  icacls \"{path}\" /setowner \"%USERNAME%\"   "
                    f"PowerShell:  icacls \"{path}\" /setowner \"${{env:USERNAME}}\"")
        # ACL_SIZE_INFORMATION: AceCount, AclBytesInUse, AclBytesFree. AclSizeInformation = 2.
        info = (wintypes.DWORD * 3)()
        if not advapi32.GetAclInformation(dacl, info, ctypes.sizeof(info), 2):
            raise _WindowsAclUnreadable(f"GetAclInformation failed: {describe(ctypes.get_last_error())}")
        for index in range(info[0]):
            ace = ctypes.c_void_p()
            if not advapi32.GetAce(dacl, index, ctypes.byref(ace)):
                raise _WindowsAclUnreadable(f"GetAce failed: {describe(ctypes.get_last_error())}")
            header = ctypes.cast(ace, ctypes.POINTER(ctypes.c_ubyte))
            ace_type, ace_flags = header[0], header[1]
            if ace_flags & _INHERIT_ONLY_ACE:
                continue    # does not apply to this object
            if ace_type in _GRANT_ACE_TYPES:
                sid = ctypes.c_void_p(ace.value + 8).value     # after ACE_HEADER and Mask
            elif ace_type in _OBJECT_GRANT_ACE_TYPES:
                flags = ctypes.cast(ace, ctypes.POINTER(wintypes.DWORD))[2]
                offset = 12
                if flags & _ACE_OBJECT_TYPE_PRESENT:
                    offset += 16
                if flags & _ACE_INHERITED_OBJECT_TYPE_PRESENT:
                    offset += 16
                sid = ctypes.c_void_p(ace.value + offset).value
            elif ace_type in _OTHER_ACE_TYPES:
                continue
            else:
                return (f"{setting} {path!r} has a Windows ACL entry of type {ace_type}, which this check cannot "
                        f"evaluate; only entries for this user, SYSTEM and Administrators are allowed. "
                        f"Restrict it: {remedy}")
            trustee = sid_string(sid) or "<unreadable SID>"
            if trustee == _OWNER_RIGHTS_SID:
                continue    # stands for the file's owner, who is one of the allowed SIDs
            if trustee not in allowed:
                # /inheritance:r drops inherited entries and /grant:r replaces only this user's, so an entry set
                # on the file itself has to be removed by name.
                remove = f" /remove:g \"*{trustee}\"" if trustee.startswith("S-") else ""
                return (f"{setting} {path!r} gives Windows ACL access to {trustee}; only this user, SYSTEM and "
                        f"Administrators may have access. Restrict it: "
                        f"cmd.exe:  icacls \"{path}\" /inheritance:r /grant:r \"%USERNAME%:R\"{remove}   "
                        f"PowerShell:  icacls \"{path}\" /inheritance:r /grant:r \"${{env:USERNAME}}:R\"{remove}")
        return None
    finally:
        if descriptor.value:
            kernel32.LocalFree(descriptor)


def not_writable_by_others(setting: str, path: str, mode: int, fd: int | None = None) -> str | None:
    """The rule for a public but trusted file, such as a key document: anyone may read it, only its owner may write.

    Windows has no group or other bits, so nothing is checked there.
    """
    if not _IS_WINDOWS and mode & 0o022:
        return f"{setting} {path!r} mode {oct(mode)} is writable by group or other. Fix: chmod 644 {path}"
    return None


def _owner_problem(setting: str, path: str, uid: int, what: str, remedy: str = "") -> str | None:
    if hasattr(os, "geteuid") and uid not in (os.geteuid(), 0):
        return (f"{setting} {path!r}: {what} is owned by uid {uid}, but this process runs as uid {os.geteuid()}. "
                f"Refusing it{remedy}")
    return None


def _directory_problem(setting: str, path: str, directory: str, st: os.stat_result,
                       require_owner: bool, owner_remedy: str = "") -> str | None:
    """Whoever can replace a file in the directory can replace the file. Read from the directory's own descriptor.

    Group write is allowed, since mkdir under the common umask 002 gives 0775 and the group is the user's own. A
    world-writable directory is refused unless it is sticky, as /tmp is, where only a file's owner can rename it.
    For a secret, the directory's owner must also be this user or root (review round 4).
    """
    mode = st.st_mode
    if mode & stat.S_IWOTH and not mode & stat.S_ISVTX:
        return (f"{setting} {path!r} sits in directory {directory!r}, which is world-writable without the sticky "
                f"bit (mode {oct(stat.S_IMODE(mode))}). Move the file or chmod o-w {directory}")
    if require_owner:
        return _owner_problem(setting, path, st.st_uid, f"its directory {directory!r}", owner_remedy)
    return None


# Whether os.open takes dir_fd here. Windows doesn't, and falls back to the round 3 open by path.
_OPENS_IN_DIRECTORY = os.open in os.supports_dir_fd and hasattr(os, "O_DIRECTORY")


def _open_flags() -> int:
    return os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)


def _open_in_directory(path: str, *, setting: str, require_owner: bool, refused: type[Exception],
                       unreadable: type[Exception], owner_remedy: str = "") -> int:
    """Open the file through one descriptor on its directory, so every path component is resolved once.

    The directory is opened with O_DIRECTORY, so the kernel resolves "link/.." the way it will for the file, and its
    fstat is the one every directory check reads. The file is then opened by name relative to it with O_NOFOLLOW.
    A loop or a missing component in the directory fails the directory open with its own message, so an ELOOP from
    the file open can only mean the last component is a symlink. Ancestors above the directory aren't checked.
    """
    directory, name = os.path.split(path)
    directory = directory or "."
    if name in ("", ".", ".."):
        raise refused(f"{setting} {path!r} is not a regular file")
    try:
        dfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    except OSError as e:
        raise unreadable(f"{setting} {path!r}: its directory {directory!r} cannot be opened ({e})") from e
    try:
        try:
            problem = _directory_problem(setting, path, directory, os.fstat(dfd), require_owner, owner_remedy)
        except OSError as e:
            raise unreadable(f"{setting} {path!r}: its directory {directory!r} cannot be read ({e})") from e
        if problem:
            raise refused(problem)
        try:
            return os.open(name, _open_flags(), dir_fd=dfd)
        except OSError as e:
            if e.errno == errno.ELOOP:
                raise refused(f"{setting} {path!r} is a symlink. Refusing to follow it") from None
            raise unreadable(f"{setting} {path!r} is configured but cannot be read ({e})") from e
    finally:
        os.close(dfd)


def _open_by_path(path: str, *, setting: str, refused: type[Exception], unreadable: type[Exception]) -> int:
    """Where os.open takes no dir_fd (Windows), the round 3 open: the file by path, with no directory checks."""
    if not hasattr(os, "O_NOFOLLOW") and os.path.islink(path):
        raise refused(f"{setting} {path!r} is a symlink. Refusing to follow it")
    try:
        return os.open(path, _open_flags())
    except OSError as e:
        if e.errno == errno.ELOOP or os.path.islink(path):
            raise refused(f"{setting} {path!r} is a symlink. Refusing to follow it") from None
        raise unreadable(f"{setting} {path!r} is configured but cannot be read ({e})") from e


def read_trusted_file(path: str, *, setting: str, max_bytes: int, mode_rule: ModeRule,
                      refused: type[Exception], unreadable: type[Exception] | None = None,
                      require_owner: bool = True, owner_remedy: str = "") -> bytes:
    """The bytes of a secret or trusted file, read once and checked through descriptors, never through the path again.

    The one reader for the HMAC secret, the Guardian's ML-DSA-65 seed, and the key document (issue #576). It opens
    the file's directory once and the file inside it with O_NOFOLLOW so a symlink is refused, O_NONBLOCK so a FIFO
    can't hang it, and O_BINARY where defined. It requires a directory that is not world-writable unless sticky, a
    regular file, and the caller's mode rule. With require_owner, which secrets pass, the file and its directory
    must belong to this user or root. A key document passes False only when a fingerprint pin covers an owner swap.
    owner_remedy is appended to an owner refusal, so the message can name the caller's other way out. It reads at
    most max_bytes. A problem with the file raises refused. Any OSError and a
    file past max_bytes raise unreadable, which defaults to refused. Every message names setting.
    """
    unreadable = unreadable or refused
    if _OPENS_IN_DIRECTORY:
        fd = _open_in_directory(path, setting=setting, require_owner=require_owner, refused=refused,
                                unreadable=unreadable, owner_remedy=owner_remedy)
    else:
        fd = _open_by_path(path, setting=setting, refused=refused, unreadable=unreadable)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise refused(f"{setting} {path!r} is not a regular file")
        problem = (_owner_problem(setting, path, st.st_uid, "the file", owner_remedy) if require_owner else None) \
            or mode_rule(setting, path, stat.S_IMODE(st.st_mode), fd)
        if problem:
            raise refused(problem)
        chunks, remaining = [], max_bytes + 1
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 65536))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    except OSError as e:
        raise unreadable(f"{setting} {path!r} is configured but cannot be read ({e})") from e
    finally:
        os.close(fd)
    data = b"".join(chunks)
    if len(data) > max_bytes:
        raise unreadable(f"{setting} {path!r} is larger than {max_bytes} bytes")
    return data


# Far more than any secret needs, and small enough that a wrong path can't fill memory.
MAX_SECRET_FILE_BYTES = 64 * 1024


def load_hmac_secret() -> bytes:
    """The input keying material from ACS_HMAC_SECRET_FILE (owner-only, no symlink) or ACS_HMAC_SECRET. b"" when neither is set."""
    path = os.environ.get("ACS_HMAC_SECRET_FILE", "").strip()
    if path:
        try:
            raw = read_trusted_file(path, setting="ACS_HMAC_SECRET_FILE", max_bytes=MAX_SECRET_FILE_BYTES,
                                    mode_rule=owner_only, refused=SecretFilePermissionsError,
                                    unreadable=SecretFileUnreadableError)
            secret = raw.rstrip(b"\r\n\t ")
            if not secret:
                raise SecretFileUnreadableError(f"ACS_HMAC_SECRET_FILE {path!r} is configured but cannot be read "
                                                "(it is empty)")
            return secret
        except SecretFileUnreadableError as e:
            # Configured-but-unreadable is an incident, not a missing secret.
            audit_event("hmac_secret_file_unreadable", path=path, error=str(e))
            raise
    env_val = os.environ.get("ACS_HMAC_SECRET", "")
    return env_val.encode("utf-8") if env_val else b""


def load_key_id() -> str:
    """ACS_HMAC_KEY_ID, the deployment's label for the secret (§10); "" when unset."""
    return os.environ.get("ACS_HMAC_KEY_ID", "").strip()


def load_signing_material() -> tuple[bytes, str]:
    """The secret and the label that names it; raises SigningMaterialMissing when either is missing or the secret is under 32 bytes (§10)."""
    secret = load_hmac_secret()
    if not secret:
        raise SigningMaterialMissing("secret_missing", "no ACS_HMAC_SECRET_FILE or ACS_HMAC_SECRET is configured; "
                                                       "ACS-Core signs every request (§10)")
    if len(secret) < MIN_SECRET_BYTES:
        raise SigningMaterialMissing("secret_too_short", f"the secret is {len(secret)} bytes; "
                                                         f"§10 requires at least {MIN_SECRET_BYTES}")
    label = load_key_id()
    if not label:
        raise SigningMaterialMissing("key_id_missing", "ACS_HMAC_KEY_ID is not set; it names the configured secret (§10)")
    return secret, label
