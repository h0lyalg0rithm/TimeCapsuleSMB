from __future__ import annotations

import unittest

from timecapsulesmb.core.config import (
    CONFIGURE_VALIDATED_KEYS,
    CONFIG_VALIDATORS,
    DEFAULTS,
    ENV_FILE_KEYS,
    MANAGED_VALIDATED_KEYS,
    AppConfig,
)
from timecapsulesmb.core.runtime_settings import ManagedSettings, managed_flash_values
from timecapsulesmb.core.smb_users import (
    _md4,
    merge_smb_user,
    nt_hash,
    parse_smb_users,
    render_smb_users,
    validate_smb_users_value,
)
from timecapsulesmb.services.configure import build_managed_config_env_values
from timecapsulesmb.services.deploy import render_flash_runtime_config

ALICE_HASH = "8846F7EAEE8FB117AD06BDD830B7586C"  # NT hash of "password"
BOB_HASH = "31D6CFE0D16AE931B73C59D7E0C089C0"  # NT hash of ""


class NtHashTests(unittest.TestCase):
    def test_md4_rfc1320_vectors(self) -> None:
        self.assertEqual(_md4(b"").hex(), "31d6cfe0d16ae931b73c59d7e0c089c0")
        self.assertEqual(_md4(b"a").hex(), "bde52cb31de33e46245e05fbdbd6fb24")
        self.assertEqual(_md4(b"abc").hex(), "a448017aaf21d8525fc10ae87aa6729d")

    def test_nt_hash_vectors(self) -> None:
        self.assertEqual(nt_hash(""), "31D6CFE0D16AE931B73C59D7E0C089C0")
        self.assertEqual(nt_hash("password"), ALICE_HASH)

    def test_each_password_hashes_differently(self) -> None:
        self.assertNotEqual(nt_hash("alice-secret"), nt_hash("bob-secret"))
        self.assertNotEqual(nt_hash("alice-secret"), nt_hash(""))


class ParseSmbUsersTests(unittest.TestCase):
    def test_empty_spec_is_no_extra_accounts(self) -> None:
        self.assertEqual(parse_smb_users(""), [])
        self.assertEqual(parse_smb_users("  "), [])

    def test_parse_and_render_roundtrip_uppercases_hashes(self) -> None:
        entries = parse_smb_users(f"alice:{ALICE_HASH.lower()},bob:{BOB_HASH}")
        self.assertEqual(entries, [("alice", ALICE_HASH), ("bob", BOB_HASH)])
        self.assertEqual(render_smb_users(entries), f"alice:{ALICE_HASH},bob:{BOB_HASH}")

    def test_root_is_refused_in_any_case(self) -> None:
        for name in ("root", "Root", "ROOT"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                parse_smb_users(f"{name}:{ALICE_HASH}")

    def test_duplicate_names_are_refused_case_insensitively(self) -> None:
        with self.assertRaises(ValueError):
            parse_smb_users(f"alice:{ALICE_HASH},Alice:{BOB_HASH}")

    def test_bad_names_and_hashes_are_refused(self) -> None:
        for spec in (
            f"al ice:{ALICE_HASH}",
            f"-alice:{ALICE_HASH}",
            f"alice:{ALICE_HASH[:-1]}",
            f"alice:{'Z' * 32}",
            "alice",
            f"alice:{ALICE_HASH},",
            f"*:{ALICE_HASH}",
            f"{'a' * 33}:{ALICE_HASH}",
        ):
            with self.subTest(spec=spec), self.assertRaises(ValueError):
                parse_smb_users(spec)

    def test_spec_longer_than_the_device_config_value_is_refused(self) -> None:
        spec = ",".join(f"user{i}:{ALICE_HASH}" for i in range(8))
        with self.assertRaises(ValueError):
            parse_smb_users(spec)

    def test_validator_shape(self) -> None:
        self.assertIsNone(validate_smb_users_value(f"alice:{ALICE_HASH}", "TC_SMB_USERS"))
        self.assertIsInstance(validate_smb_users_value("alice:nope", "TC_SMB_USERS"), str)


class MergeSmbUserTests(unittest.TestCase):
    def test_add_then_replace_keeps_the_other_users(self) -> None:
        spec = merge_smb_user("", "alice", nt_hash("alice-secret"))
        spec = merge_smb_user(spec, "bob", nt_hash("bob-secret"))
        self.assertEqual(
            parse_smb_users(spec),
            [("alice", nt_hash("alice-secret")), ("bob", nt_hash("bob-secret"))],
        )
        spec = merge_smb_user(spec, "ALICE", nt_hash("alice-new-secret"))
        self.assertEqual(
            parse_smb_users(spec),
            [("bob", nt_hash("bob-secret")), ("ALICE", nt_hash("alice-new-secret"))],
        )


class ConfigPlumbingTests(unittest.TestCase):
    def test_env_key_default_and_validators(self) -> None:
        self.assertEqual(DEFAULTS["TC_SMB_USERS"], "")
        self.assertIn("TC_SMB_USERS", ENV_FILE_KEYS)
        self.assertIs(CONFIG_VALIDATORS["TC_SMB_USERS"], validate_smb_users_value)
        self.assertIn("TC_SMB_USERS", CONFIGURE_VALIDATED_KEYS)
        self.assertIn("TC_SMB_USERS", MANAGED_VALIDATED_KEYS)

    def test_managed_flash_values_from_env_and_override(self) -> None:
        spec = f"alice:{ALICE_HASH}"
        from_env = managed_flash_values(AppConfig.from_values({"TC_SMB_USERS": spec}))
        self.assertEqual(from_env["SMB_USERS"], spec)
        overridden = managed_flash_values(
            AppConfig.from_values({"TC_SMB_USERS": spec}),
            ManagedSettings(smb_users=f"bob:{BOB_HASH}"),
        )
        self.assertEqual(overridden["SMB_USERS"], f"bob:{BOB_HASH}")
        self.assertEqual(managed_flash_values(AppConfig.from_values({}))["SMB_USERS"], "")

    def test_invalid_override_is_refused_but_invalid_env_reads_as_none(self) -> None:
        with self.assertRaises(ValueError):
            managed_flash_values(AppConfig.from_values({}), ManagedSettings(smb_users="root:" + ALICE_HASH))
        self.assertEqual(
            managed_flash_values(AppConfig.from_values({"TC_SMB_USERS": "alice:nope"}))["SMB_USERS"], ""
        )

    def test_flash_config_carries_users_only_when_set(self) -> None:
        with_users = render_flash_runtime_config(
            AppConfig.from_values({"TC_SMB_USERS": f"alice:{ALICE_HASH}"}), None
        )
        self.assertIn("SMB_USERS=", with_users)
        self.assertIn(ALICE_HASH, with_users)
        without = render_flash_runtime_config(AppConfig.from_values({}), None)
        self.assertNotIn("SMB_USERS", without)

    def test_configure_values_preserve_or_replace_the_spec(self) -> None:
        existing = {"TC_SMB_USERS": f"alice:{ALICE_HASH}"}
        preserved = build_managed_config_env_values(existing)
        self.assertEqual(preserved["TC_SMB_USERS"], f"alice:{ALICE_HASH}")
        replaced = build_managed_config_env_values(existing, smb_users=f"bob:{BOB_HASH}")
        self.assertEqual(replaced["TC_SMB_USERS"], f"bob:{BOB_HASH}")
        cleared = build_managed_config_env_values(existing, smb_users="")
        self.assertEqual(cleared["TC_SMB_USERS"], "")
        invalid_saved = build_managed_config_env_values({"TC_SMB_USERS": "alice:nope"})
        self.assertEqual(invalid_saved["TC_SMB_USERS"], "")


if __name__ == "__main__":
    unittest.main()
