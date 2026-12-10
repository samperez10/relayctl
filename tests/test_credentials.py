import json
import os
import stat
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import support  # noqa: F401

from relayd.credentials import CredentialStore, Secret, generate, valid
from relayd.errors import StateError


class ValidationTests(unittest.TestCase):
    def test_generated_secrets_are_long_unique_and_line_safe(self):
        values = {generate() for _ in range(200)}
        self.assertEqual(len(values), 200)
        for value in values:
            self.assertTrue(valid(value), value)
            self.assertGreaterEqual(len(value), 32)

    def test_colon_and_space_are_refused(self):
        for bad in ("", "a:b", "a b", "tab\there", None):
            self.assertFalse(valid(bad), bad)
        self.assertTrue(valid("p@ss-1_ok"))


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.folder = TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.path = Path(self.folder.name) / "credentials.json"
        self.store = CredentialStore(self.path).load()

    def test_missing_file_starts_empty_with_the_default_user(self):
        self.assertEqual(self.store.username, "relayd")
        self.assertEqual(self.store.secrets, {})
        self.assertFalse(self.store.configured(4013))

    def test_ensure_is_idempotent(self):
        first = self.store.ensure(4013).password
        second = self.store.ensure(4013).password
        self.assertEqual(first, second)
        self.assertTrue(valid(first))

    def test_each_port_gets_a_different_secret(self):
        secrets_for = {port: self.store.ensure(port).password for port in range(4001, 4026)}
        self.assertEqual(len(set(secrets_for.values())), 25)

    def test_a_port_accepts_only_its_own_secret(self):
        self.store.ensure(4013)
        self.store.ensure(4014)
        self.assertTrue(self.store.accepts(4013, self.store.password(4013)))
        self.assertFalse(self.store.accepts(4014, self.store.password(4013)))
        self.assertFalse(self.store.accepts(4013, "guess"))

    def test_unset_port_accepts_nothing(self):
        self.assertFalse(self.store.accepts(4099, ""))
        self.assertFalse(self.store.accepts(4099, "anything"))

    def test_rotate_replaces_and_grace_keeps_the_old_one_alive(self):
        old = self.store.ensure(4013).password
        entry = self.store.rotate(4013, grace=900, now=1000.0)
        self.assertNotEqual(entry.password, old)
        self.assertEqual(entry.previous, old)
        self.assertTrue(self.store.accepts(4013, entry.password, now=1001))
        self.assertTrue(self.store.accepts(4013, old, now=1001))
        self.assertFalse(self.store.accepts(4013, old, now=1901))

    def test_rotate_without_grace_cuts_the_old_secret_immediately(self):
        old = self.store.ensure(4013).password
        self.store.rotate(4013, grace=0, now=1000.0)
        self.assertFalse(self.store.accepts(4013, old, now=1000.0))

    def test_set_password_validates_and_rotates(self):
        self.store.ensure(4013)
        self.store.set_password(4013, "explicit-secret", grace=0, now=5.0)
        self.assertEqual(self.store.password(4013), "explicit-secret")
        with self.assertRaises(StateError):
            self.store.set_password(4013, "bad:secret")
        with self.assertRaises(StateError):
            self.store.set_password(4013, "has space")

    def test_username_validation(self):
        self.store.set_username("relayd")
        self.assertEqual(self.store.username, "relayd")
        for bad in ("", "a:b", "two words"):
            with self.assertRaises(StateError):
                self.store.set_username(bad)

    def test_shared_password_is_an_explicit_override(self):
        ports = list(range(4001, 4013))
        self.store.apply_shared("one-secret", ports)
        self.assertEqual({self.store.password(port) for port in ports}, {"one-secret"})
        with self.assertRaises(StateError):
            self.store.apply_shared("bad:one", ports)

    def test_legacy_password_is_accepted_until_it_expires(self):
        self.store.ensure(4013)
        self.assertTrue(self.store.adopt_legacy("old-shared", grace=600, now=1000.0))
        self.assertTrue(self.store.accepts(4013, "old-shared", now=1500))
        self.assertTrue(self.store.accepts(4014, "old-shared", now=1500))
        self.assertFalse(self.store.accepts(4013, "old-shared", now=1601))
        self.assertFalse(self.store.legacy_active(now=1601))

    def test_adopt_legacy_is_idempotent_across_restarts(self):
        self.store.ensure(4013)
        self.assertTrue(self.store.adopt_legacy("old-shared", grace=600, now=1000.0))
        self.store.save()
        # Expire it, save, reload, and simulate daemon restart with the same env var.
        self.assertTrue(self.store.expire(now=2000.0))
        self.store.save()
        reloaded = CredentialStore(self.path).load()
        self.assertFalse(reloaded.adopt_legacy("old-shared", grace=600, now=2100.0))
        self.assertFalse(reloaded.accepts(4013, "old-shared", now=2100.0))

    def test_lines_are_formed_from_each_port(self):
        self.store.ensure(4001)
        self.store.ensure(4002)
        rows = self.store.lines("203.0.113.9", [4001, 4002])
        self.assertEqual(len(rows), 2)
        self.assertTrue(rows[0].startswith("203.0.113.9:4001:relayd:"))
        self.assertNotEqual(rows[0].split(":")[-1], rows[1].split(":")[-1])

    def test_lines_refuse_a_port_without_a_secret(self):
        self.store.ensure(4001)
        with self.assertRaises(StateError) as caught:
            self.store.lines("203.0.113.9", [4001, 4002])
        self.assertIn("4002", str(caught.exception))

    def test_describe_never_leaks_a_secret(self):
        self.store.ensure(4013)
        secret = self.store.password(4013)
        payload = json.dumps(self.store.describe([4013]))
        self.assertNotIn(secret, payload)
        self.assertIn("4013", payload)

    def test_retire_removes_only_what_it_is_given(self):
        self.store.ensure(4013)
        self.store.ensure(4014)
        self.assertEqual(self.store.retire([4013]), [4013])
        self.assertFalse(self.store.configured(4013))
        self.assertTrue(self.store.configured(4014))
        self.assertEqual(self.store.retire([4013]), [])

    def test_expire_drops_old_secrets_and_the_legacy_one(self):
        self.store.ensure(4013)
        self.store.rotate(4013, grace=60, now=1000.0)
        self.store.adopt_legacy("old-shared", grace=60, now=1000.0)
        self.assertEqual(self.store.expire(now=1100), 2)
        self.assertFalse(self.store.secret(4013).previous)
        self.assertEqual(self.store.legacy_password, "")


class PersistenceTests(unittest.TestCase):
    def setUp(self):
        self.folder = TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.path = Path(self.folder.name) / "credentials.json"

    def test_roundtrip_is_private(self):
        store = CredentialStore(self.path).load()
        store.set_username("relayd")
        store.ensure(4013)
        store.ensure(4014)
        store.save()
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)

        again = CredentialStore(self.path).load()
        self.assertEqual(again.username, "relayd")
        self.assertTrue(again.configured(4013))
        self.assertEqual(again.password(4013), store.password(4013))

    def test_corrupt_file_is_reported(self):
        self.path.write_text("[1, 2, 3]")
        with self.assertRaises(StateError):
            CredentialStore(self.path).load()
        self.path.write_text('{"ports": {"not-a-port": {}}}')
        with self.assertRaises(StateError):
            CredentialStore(self.path).load()

    def test_lock_is_reentrant(self):
        store = CredentialStore(self.path).load()
        with store.locked():
            with store.locked():
                store.ensure(4013)
        self.assertTrue(store.configured(4013))


class SecretTests(unittest.TestCase):
    def test_previous_secret_expires(self):
        entry = Secret(password="new", previous="old", previous_until=100.0)
        self.assertTrue(entry.accepts("new", now=50))
        self.assertTrue(entry.accepts("old", now=50))
        self.assertFalse(entry.accepts("old", now=200))

    def test_empty_secret_accepts_nothing(self):
        self.assertFalse(Secret().accepts("anything"))
        self.assertFalse(Secret().accepts(""))


if __name__ == "__main__":
    unittest.main()
