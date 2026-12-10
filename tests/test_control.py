import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import support  # noqa: F401

from relayd.control import ControlClient, ControlServer
from relayd.errors import ControlError, SlotError


class FakeService:
    def status(self):
        return {"version": "test", "slots": 2}

    async def ports(self):
        return [{"port": 4013}]

    def node_remove(self, node_id):
        raise SlotError(f"node {node_id} still serves port(s) [4013]")

    def settings_set(self, **changes):
        return {"changes": changes}


class ServerTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.folder = TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.path = Path(self.folder.name) / "relayd.sock"
        self.server = await ControlServer(self.path, FakeService()).start()
        self.addAsyncCleanup(self.server.stop)

    async def call(self, op, **args):
        """Run the blocking client off-loop, the way a separate process would."""
        import asyncio

        client = ControlClient(self.path, timeout=5)
        return await asyncio.to_thread(client.call, op, **args)

    async def test_round_trip(self):
        self.assertEqual(await self.call("status"), {"version": "test", "slots": 2})

    async def test_async_method_is_awaited(self):
        self.assertEqual(await self.call("ports"), [{"port": 4013}])

    async def test_relay_error_is_reported_without_killing_the_server(self):
        with self.assertRaises(ControlError) as caught:
            await self.call("node.rm", node_id="vl-x")
        self.assertIn("still serves", str(caught.exception))
        self.assertEqual((await self.call("status"))["slots"], 2)

    async def test_unknown_operation(self):
        with self.assertRaises(ControlError):
            await self.call("status.nope")

    async def test_socket_is_private(self):
        mode = self.path.stat().st_mode & 0o777
        self.assertEqual(mode, 0o600)

    async def test_missing_daemon_is_explained(self):
        client = ControlClient(Path(self.folder.name) / "absent.sock", timeout=2)
        with self.assertRaises(ControlError) as caught:
            client.call("status")
        self.assertIn("not running", str(caught.exception))

    async def test_malformed_line_is_answered(self):
        import asyncio

        reader, writer = await asyncio.open_unix_connection(str(self.path))
        writer.write(b"{not json}\n")
        await writer.drain()
        line = await asyncio.wait_for(reader.readline(), 5)
        payload = json.loads(line)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["code"], "bad_request")
        writer.close()

    async def test_read_only_socket_directory_names_the_cause(self):
        from unittest import mock

        path = Path(self.folder.name) / "ro" / "relayd.sock"
        server = ControlServer(path, FakeService())
        with mock.patch(
            "asyncio.start_unix_server",
            side_effect=OSError(30, "Read-only file system"),
        ):
            with self.assertRaises(ControlError) as caught:
                await server.start()
        message = str(caught.exception)
        self.assertIn("Read-only file system", message)
        self.assertIn("ReadWritePaths", message)

    async def test_unlink_failure_does_not_abort_startup(self):
        from unittest import mock

        fresh = Path(self.folder.name) / "fresh.sock"
        with mock.patch(
            "relayd.control.os.unlink", side_effect=OSError(30, "Read-only file system")
        ):
            server = await ControlServer(fresh, FakeService()).start()
        self.addAsyncCleanup(server.stop)
        client = ControlClient(fresh, timeout=5)
        self.assertEqual(
            (await __import__("asyncio").to_thread(client.call, "status"))["slots"], 2
        )

    async def test_every_reply_carries_the_daemon_version(self):
        import asyncio
        import json

        reader, writer = await asyncio.open_unix_connection(str(self.path))
        writer.write(json.dumps({"op": "status", "args": {}}).encode() + b"\n")
        await writer.drain()
        payload = json.loads(await asyncio.wait_for(reader.readline(), 5))
        writer.close()
        from relayd import VERSION

        self.assertTrue(payload["ok"])
        self.assertEqual(payload["daemon"], VERSION)

    async def fake_daemon(self, reply):
        """A hand-written socket that answers with ``reply``, whatever it is."""
        import asyncio
        import json

        path = Path(self.folder.name) / f"fake-{abs(hash(repr(reply)))}.sock"

        async def handler(reader, writer):
            try:
                await reader.readline()
                writer.write(json.dumps(reply).encode() + b"\n")
                await writer.drain()
            finally:
                writer.close()

        server = await asyncio.start_unix_server(handler, path=str(path))

        async def shutdown():
            server.close()
            await server.wait_closed()

        self.addAsyncCleanup(shutdown)
        return ControlClient(path, timeout=5)

    async def test_a_daemon_without_the_handshake_is_refused(self):
        """This is the real 0.1.0-daemon case: no 'daemon' key in the reply."""
        import asyncio

        client = await self.fake_daemon(
            {"ok": False, "error": "unknown operation 'cred.list'", "code": "control_error"}
        )
        with self.assertRaises(ControlError) as caught:
            await asyncio.to_thread(client.call, "cred.list")
        message = str(caught.exception)
        self.assertIn("predates the version handshake", message)
        self.assertIn("systemctl restart relayd", message)

    async def test_a_daemon_with_the_wrong_version_is_refused(self):
        import asyncio

        client = await self.fake_daemon({"ok": True, "daemon": "0.0.9", "result": {}})
        with self.assertRaises(ControlError) as caught:
            await asyncio.to_thread(client.call, "status")
        message = str(caught.exception)
        self.assertIn("daemon is 0.0.9", message)
        self.assertIn("systemctl restart relayd", message)

    async def test_a_matching_daemon_is_accepted(self):
        import asyncio

        from relayd import VERSION

        client = await self.fake_daemon({"ok": True, "daemon": VERSION, "result": {"fine": 1}})
        self.assertEqual(await asyncio.to_thread(client.call, "status"), {"fine": 1})

    async def test_settings_changes_are_forwarded(self):
        result = await self.call("settings.set", probe_interval=30)
        self.assertEqual(result["changes"], {"probe_interval": 30})


if __name__ == "__main__":
    unittest.main()
