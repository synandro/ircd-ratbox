"""Run the resolver protocol against a private scripted nameserver."""

import fcntl
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
import time
import unittest

HELPER = Path(sys.argv.pop(1)).resolve()
A, CNAME, PTR, TXT, AAAA = 1, 5, 12, 16, 28
OWNER = b"\xc0\x0c"


def name(text):
    wire = bytearray()
    for label in text.rstrip(".").split("."):
        encoded = label.encode("ascii")
        wire.append(len(encoded))
        wire.extend(encoded)
    return bytes(wire) + b"\x00"


def record(kind, data, owner=OWNER):
    return owner + struct.pack("!HHIH", kind, 1, 60, len(data)) + data


class Resolver(unittest.TestCase):
    def setUp(self):
        self.peers = []
        inherited = []
        try:
            # The helper closes unused descriptors below MAXFD at startup.
            # Each connected pair represents a new resolver source port.
            for _ in range(3):
                peer, client = socket.socketpair(type=socket.SOCK_DGRAM)
                self.addCleanup(peer.close)
                self.peers.append(peer)
                with client:
                    client.setblocking(False)
                    inherited.append(fcntl.fcntl(client, fcntl.F_DUPFD, 32))
            env = dict(os.environ, IFD="0", OFD="1", MAXFD="32",
                       TEST_DNS_FDS=",".join(map(str, inherited)))
            self.child = subprocess.Popen([HELPER], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                          env=env, pass_fds=inherited)
        finally:
            for fd in inherited:
                os.close(fd)
        self.addCleanup(self.stop)
        self.pending = b""
        self.servers = self.line()
        self.assertIn(self.servers, ("A 192.0.2.53", "A 2001:db8::53"))

    def stop(self):
        self.child.kill()
        self.child.wait(timeout=5)
        self.child.stdin.close()
        self.child.stdout.close()

    def command(self, line):
        self.child.stdin.write((line + "\n").encode("ascii"))
        self.child.stdin.flush()

    def line(self):
        deadline = time.monotonic() + 5
        while b"\n" not in self.pending:
            ready, _, _ = select.select([self.child.stdout], [], [],
                                        max(0, deadline - time.monotonic()))
            self.assertTrue(ready, "timed out waiting for helper output")
            data = os.read(self.child.stdout.fileno(), 4096)
            self.assertTrue(data, "helper closed its output")
            self.pending += data
        line, self.pending = self.pending.split(b"\n", 1)
        return line.decode("ascii").strip()

    def question(self, host, kind):
        ready, _, _ = select.select(self.peers, [], [], 8)
        self.assertTrue(ready, "timed out waiting for a DNS question")
        peer = ready[0]
        packet = os.read(peer.fileno(), 2048)
        self.assertEqual(packet[12:], name(host) + struct.pack("!HH", kind, 1))
        return packet, peer

    def answer(self, question, *records, rcode=0, truncated=False):
        packet, peer = question
        flags = 0x8180 | rcode | (0x0200 if truncated else 0)
        header = packet[:2] + struct.pack("!HHHHH", flags, 1, len(records), 0, 0)
        os.write(peer.fileno(), header + packet[12:] + b"".join(records))

    def test_rehash(self):
        self.command("B 0 0 0")
        self.command("R")
        self.assertEqual(self.line(), self.servers)

    def test_forward(self):
        host = ".".join(["a" * 60, "b" * 60, "example", "test"])
        self.command("H ab 4 " + host + ".")
        q = self.question(host, A)
        self.answer(q, record(TXT, b"\x02ok"), record(A, socket.inet_aton("192.0.2.7")))
        self.assertEqual(self.line(), "R ab 1 4 192.0.2.7")

    def test_alias(self):
        self.command("H c 4 alias.test")
        q = self.question("alias.test", A)
        target = name("canonical.test")
        self.answer(q, record(A, socket.inet_aton("192.0.2.8"), owner=target),
                    record(CNAME, target))
        self.assertEqual(self.line(), "R c 1 4 192.0.2.8")

    def test_reverse(self):
        self.command("I de 4 192.0.2.9")
        host = "a" * 58 + ".test"
        self.answer(self.question("9.2.0.192.in-addr.arpa", PTR), record(PTR, name(host)))
        self.answer(self.question(host, A), record(A, socket.inet_aton("192.0.2.8")),
                    record(A, socket.inet_aton("192.0.2.9")))
        self.assertEqual(self.line(), "R de 1 4 " + host)

    def test_reverse_mismatch(self):
        self.command("I 4 4 192.0.2.17")
        self.answer(self.question("17.2.0.192.in-addr.arpa", PTR), record(PTR, name("host.test")))
        self.answer(self.question("host.test", A), record(A, socket.inet_aton("192.0.2.9")))
        self.assertEqual(self.line(), "R 4 0 0 FAILED")

    def test_alias_without_address(self):
        self.command("H 5 4 alias.test")
        self.answer(self.question("alias.test", A), record(CNAME, name("canonical.test")))
        self.assertEqual(self.line(), "R 5 0 0 FAILED")

    def test_request_failure(self):
        self.command("I 6 4 invalid")
        self.assertEqual(self.line(), "R 6 0 0 FAILED")
        self.command("H 7 4")
        self.assertEqual(self.line(), "R 7 0 0 FAILED")
        self.command("R")
        self.assertEqual(self.line(), self.servers)

    def test_ipv6_reverse(self):
        if self.servers == "A 192.0.2.53":
            self.skipTest("IPv4-only build")
        ip = socket.inet_pton(socket.AF_INET6, "2001:db8::7")
        self.command("I f 6 2001:db8::7")
        reverse = ".".join(reversed(ip.hex())) + ".ip6.arpa"
        self.answer(self.question(reverse, PTR), record(PTR, name("v6.test")))
        self.answer(self.question("v6.test", AAAA), record(AAAA, ip))
        self.assertEqual(self.line(), "R f 1 6 v6.test")

    def test_interleaved(self):
        self.command("H 1 4 first.test")
        first = self.question("first.test", A)
        self.command("H 2 4 second.test")
        second = self.question("second.test", A)
        self.answer(second, rcode=3)
        self.assertEqual(self.line(), "R 2 0 0 FAILED")
        self.answer(first, record(A, socket.inet_aton("192.0.2.10")))
        self.assertEqual(self.line(), "R 1 1 4 192.0.2.10")

    def test_truncated(self):
        self.command("H 8 4 incomplete.test")
        question = self.question("incomplete.test", A)
        self.answer(question, truncated=True)
        self.answer(question, record(A, socket.inet_aton("192.0.2.12")))
        self.assertEqual(self.line(), "R 8 1 4 192.0.2.12")

    def test_retry(self):
        self.command("H 3 4 retry.test")
        first = self.question("retry.test", A)
        self.answer(first, rcode=2)
        retry = self.question("retry.test", A)
        self.assertEqual(first[1], retry[1])
        self.assertNotEqual(first[0][:2], retry[0][:2])
        self.answer(retry, record(A, socket.inet_aton("192.0.2.11")))
        self.assertEqual(self.line(), "R 3 1 4 192.0.2.11")


if __name__ == "__main__":
    unittest.main()
