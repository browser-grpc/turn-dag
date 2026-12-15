"""Bounded allocation churn against the isolated rehearsal relay only."""
import concurrent.futures
import hashlib
import hmac
import json
import os
import socket
import statistics
import struct
import sys
import time

def attr(tag, value):
    return struct.pack("!HH", tag, len(value)) + value + bytes(-len(value) % 4)

def request(conn, method, body, key=None):
    tx = os.urandom(12)
    head = struct.pack("!HHI", method, len(body) + (24 if key else 0), 0x2112A442) + tx
    if key:
        body += attr(8, hmac.digest(key, head + body, "sha1"))
    conn.sendall(head + body)
    reply = conn.recv(20, socket.MSG_WAITALL)
    assert reply[8:] == tx
    size = int.from_bytes(reply[2:4], "big")
    data = conn.recv(size, socket.MSG_WAITALL)
    assert len(data) == size
    attrs = {}
    while data:
        tag, length = struct.unpack("!HH", data[:4])
        attrs[tag] = data[4:4+length]
        data = data[4+length+(-length % 4):]
    return int.from_bytes(reply[:2], "big"), attrs

def run(pair):
    user, password = pair
    with socket.create_connection(("10.99.1.1", 3478), timeout=5) as conn:
        transport = attr(25, bytes([17, 0, 0, 0]))
        code, challenge = request(conn, 3, transport)
        assert code == 0x113 and challenge[9][2:4] == bytes([4, 1])
        realm = challenge[20]
        auth = attr(6, user.encode()) + attr(20, realm) + attr(21, challenge[21])
        key = hashlib.md5(b":".join((user.encode(), realm, password.encode()))).digest()
        times = []
        until = time.monotonic() + seconds
        while not times or time.monotonic() < until:
            start = time.monotonic()
            code, result = request(conn, 3, transport + auth, key)
            assert code == 0x103, f"allocate error {result.get(9)}"
            assert 0 < int.from_bytes(result[13], "big") <= 120
            times.append(1000 * (time.monotonic() - start))
            code, _ = request(conn, 4, attr(13, bytes(4)) + auth, key)
            assert code == 0x104
            if seconds:
                time.sleep(0.05)
        return times

seconds = int(sys.argv[1])
pairs = json.load(sys.stdin)
assert 0 <= seconds <= 60 and 1 <= len(pairs) <= 8
start = time.monotonic()
with concurrent.futures.ThreadPoolExecutor(max_workers=len(pairs)) as pool:
    times = sorted(t for batch in pool.map(run, pairs) for t in batch)
elapsed = time.monotonic() - start
print(f"clients={len(pairs)} elapsed={elapsed:.2f}s allocations={len(times)} "
      f"rate={len(times)/elapsed:.2f}/s p50={statistics.median(times):.2f}ms "
      f"p95={times[int(len(times)*0.95)]:.2f}ms max={times[-1]:.2f}ms")
