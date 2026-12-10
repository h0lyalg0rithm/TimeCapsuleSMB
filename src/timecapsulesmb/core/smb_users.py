"""Additional SMB login accounts (Phase 1: every account maps to Unix root).

The device's Samba login today is a single `root` entry whose NT hash is the
AirPort admin password, with a wildcard username map (`root = *`) sending
every SMB username to Unix root. This module defines the optional extra
accounts: a spec string of `name:NTHASH` pairs kept in the .env as
TC_SMB_USERS and rendered into the Flash config as SMB_USERS. The native
manager appends each one to the RAM smbpasswd at boot. Extra accounts have
their own passwords (separate keychain/Time Machine identity per person) but
the same root filesystem access as the AirPort-password login; they are not
a permission boundary. Passwords are never stored: only NT hashes travel to
the device, in tcapsulesmb.conf, which deploy writes mode 0600.
"""
from __future__ import annotations

import re
import struct

MAX_SMB_USERS = 32
# The native config reader holds each value in 256 bytes including the NUL
# (TC_CONFIG_VALUE_MAX in build/native/common/config.h), so the rendered
# spec must fit beside it with room to spare.
MAX_SMB_USERS_SPEC_BYTES = 255
_USERNAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,31}")
_HASH_RE = re.compile(r"[0-9A-Fa-f]{32}")


def validate_smb_username(name: str) -> str:
    """The username as written to smbpasswd, or ValueError."""
    if not _USERNAME_RE.fullmatch(name or ""):
        raise ValueError(
            "SMB user name must be 1-32 characters: letters, digits, '.', '_' "
            f"or '-', starting with a letter or digit: {name!r}"
        )
    if name.lower() == "root":
        raise ValueError("SMB user name 'root' is the built-in AirPort-password login; pick another name")
    return name


def parse_smb_users(spec: str) -> list[tuple[str, str]]:
    """Parse `name:NTHASH,name:NTHASH` into [(name, HASH), ...] (hash uppercased).

    An empty spec is no extra accounts. Raises ValueError on any malformed
    entry: a bad name or hash, a duplicate name (case-insensitive), or more
    than MAX_SMB_USERS entries.
    """
    spec = (spec or "").strip()
    if not spec:
        return []
    entries: list[tuple[str, str]] = []
    seen: set[str] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            raise ValueError(f"empty entry in SMB users: {spec!r}")
        name, sep, nt_hash = part.partition(":")
        if not sep:
            raise ValueError(f"SMB user entry must be name:NTHASH: {part!r}")
        name = validate_smb_username(name.strip())
        nt_hash = nt_hash.strip()
        if not _HASH_RE.fullmatch(nt_hash):
            raise ValueError(f"SMB user {name} NT hash must be 32 hex characters: {nt_hash!r}")
        key = name.lower()
        if key in seen:
            raise ValueError(f"duplicate SMB user name: {name}")
        seen.add(key)
        entries.append((name, nt_hash.upper()))
    if len(entries) > MAX_SMB_USERS:
        raise ValueError(f"at most {MAX_SMB_USERS} extra SMB users are supported")
    rendered = ",".join(f"{name}:{nt_hash}" for name, nt_hash in entries)
    if len(rendered) > MAX_SMB_USERS_SPEC_BYTES:
        raise ValueError(
            f"SMB users list is too long for the device config ({len(rendered)} > "
            f"{MAX_SMB_USERS_SPEC_BYTES} characters); remove some users"
        )
    return entries


def render_smb_users(entries: list[tuple[str, str]]) -> str:
    return ",".join(f"{name}:{nt_hash.upper()}" for name, nt_hash in entries)


def validate_smb_users_value(value: str, field_name: str) -> str | None:
    """CONFIG_VALIDATORS-shaped validator: an error string, or None."""
    try:
        parse_smb_users(value or "")
    except ValueError as exc:
        return str(exc)
    return None


def merge_smb_user(spec: str, name: str, nt_hash: str) -> str:
    """The spec with `name`'s hash set (replacing any entry of that name)."""
    name = validate_smb_username(name)
    entries = [(n, h) for n, h in parse_smb_users(spec) if n.lower() != name.lower()]
    entries.append((name, nt_hash.upper()))
    # Re-parse through the renderer so limits and formats are checked once.
    return render_smb_users(parse_smb_users(render_smb_users(entries)))


def _md4(message: bytes) -> bytes:
    """RFC 1320 MD4. Pure python: OpenSSL 3 usually lacks MD4 for NT hashes."""
    def f(x, y, z):
        return (x & y) | (~x & z)
    def g(x, y, z):
        return (x & y) | (x & z) | (y & z)
    def h(x, y, z):
        return x ^ y ^ z
    def rol(v, n):
        return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF
    def add(*vals):
        return sum(vals) & 0xFFFFFFFF

    data = bytearray(message)
    bit_length = (len(data) * 8) & 0xFFFFFFFFFFFFFFFF
    data.append(0x80)
    while len(data) % 64 != 56:
        data.append(0)
    data += struct.pack("<Q", bit_length)

    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    rounds = [
        (f, [3, 7, 11, 19], list(range(16)), 0),
        (g, [3, 5, 9, 13], [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15], 0x5A827999),
        (h, [3, 9, 11, 15], [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15], 0x6ED9EBA1),
    ]
    for block_off in range(0, len(data), 64):
        x = struct.unpack_from("<16I", data, block_off)
        aa, bb, cc, dd = a, b, c, d
        for func, shifts, order, const in rounds:
            for i, k in enumerate(order):
                s = shifts[i % 4]
                if i % 4 == 0:
                    a = rol(add(a, func(b, c, d), x[k], const), s)
                elif i % 4 == 1:
                    d = rol(add(d, func(a, b, c), x[k], const), s)
                elif i % 4 == 2:
                    c = rol(add(c, func(d, a, b), x[k], const), s)
                else:
                    b = rol(add(b, func(c, d, a), x[k], const), s)
        a = add(a, aa)
        b = add(b, bb)
        c = add(c, cc)
        d = add(d, dd)
    return struct.pack("<4I", a, b, c, d)


def nt_hash(password: str) -> str:
    """The Samba NT hash (uppercase hex) of a password, as the device computes it."""
    return _md4(password.encode("utf-16-le")).hex().upper()
