import asyncio
import json
import os
import tempfile
import unittest

from honeypot import Honeypot


class HoneypotTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.log = os.path.join(self.dir.name, "test.jsonl")
        self.servers = await Honeypot(self.log).start("127.0.0.1", 0, 0)
        self.ssh, self.telnet = [s.sockets[0].getsockname()[1] for s in self.servers]

    async def asyncTearDown(self):
        for s in self.servers:
            s.close()
        self.dir.cleanup()

    def events(self):
        with open(self.log) as f:
            return [json.loads(line) for line in f]

    async def test_ssh_banner(self):
        r, w = await asyncio.open_connection("127.0.0.1", self.ssh)
        self.assertTrue((await r.readline()).startswith(b"SSH-2.0"))
        w.write(b"SSH-2.0-TestClient\r\n")
        await r.read()
        w.close()
        self.assertEqual(self.events()[-1]["data"], "SSH-2.0-TestClient")

    async def test_telnet_login(self):
        r, w = await asyncio.open_connection("127.0.0.1", self.telnet)
        await r.readuntil(b"login: ")
        w.write(b"admin\r\n")
        await r.readuntil(b"Password: ")
        w.write(b"test123\r\n")
        self.assertIn(b"Login incorrect", await r.read())
        w.close()
        last = self.events()[-1]
        self.assertEqual((last["username"], last["password"]), ("admin", "test123"))


if __name__ == "__main__":
    unittest.main()
