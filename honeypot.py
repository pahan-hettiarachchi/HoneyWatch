
"""Low-interaction honeypot: fake SSH banner and fake Telnet login. Logs JSON lines."""
import argparse
import asyncio
import json
from datetime import datetime, timezone

TIMEOUT = 30            # seconds to wait for each line
MAX_LINE = 256          # longest input accepted, in bytes
MAX_CONNECTIONS = 50    # simultaneous sessions


class Honeypot:
    def __init__(self, logfile):
        self.logfile = logfile
        self.active = 0

    def log(self, **event):
        event = {"time": datetime.now(timezone.utc).isoformat(), **event}
        line = json.dumps(event)  # escapes control characters sent by attackers
        print(line, flush=True)
        with open(self.logfile, "a", encoding="utf-8") as f:
            f.write(line + "\n")

    async def read_line(self, reader):
        data = await asyncio.wait_for(reader.readline(), TIMEOUT)
        return data[:MAX_LINE].decode("utf-8", errors="replace").strip()

    async def ssh(self, reader, writer, base):
        writer.write(b"SSH-2.0-OpenSSH_8.9p1\r\n")
        await writer.drain()
        self.log(**base, event="client_banner", data=await self.read_line(reader))

    async def telnet(self, reader, writer, base):
        writer.write(b"login: ")
        await writer.drain()
        user = await self.read_line(reader)
        writer.write(b"Password: ")
        await writer.drain()
        password = await self.read_line(reader)
        self.log(**base, event="login_attempt", username=user, password=password)
        writer.write(b"\r\nLogin incorrect\r\n")
        await writer.drain()

    def handler(self, service):
        async def handle(reader, writer):
            ip, port = writer.get_extra_info("peername")[:2]
            base = {"service": service, "ip": ip, "port": port}
            if self.active >= MAX_CONNECTIONS:
                writer.close()
                return
            self.active += 1
            try:
                self.log(**base, event="connect")
                await getattr(self, service)(reader, writer, base)
            except (asyncio.TimeoutError, ConnectionError, ValueError) as e:
                self.log(**base, event="ended", reason=type(e).__name__)
            finally:
                self.active -= 1
                writer.close()
        return handle

    async def start(self, host, ssh_port, telnet_port):
        return [
            await asyncio.start_server(self.handler("ssh"), host, ssh_port, limit=4096),
            await asyncio.start_server(self.handler("telnet"), host, telnet_port, limit=4096),
        ]


async def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--host", default="127.0.0.1", help="address to listen on")
    p.add_argument("--ssh-port", type=int, default=2222)
    p.add_argument("--telnet-port", type=int, default=2323)
    p.add_argument("--log", default="honeypot.jsonl")
    a = p.parse_args()
    servers = await Honeypot(a.log).start(a.host, a.ssh_port, a.telnet_port)
    print(f"Listening on {a.host}: SSH {a.ssh_port}, Telnet {a.telnet_port}. Ctrl+C to stop.", flush=True)
    await asyncio.gather(*(s.serve_forever() for s in servers))


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nStopped.")
