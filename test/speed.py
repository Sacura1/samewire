# SPDX-License-Identifier: Apache-2.0
# speed.py serve / speed.py ask ADDRESS WHAT SECONDS: how fast a TCP service is.
# WHAT is "up" or "down", in Mbit/s over two connections as counted by the one
# that receives, or "asks", the median and 99th percentile in microseconds of
# 100 bytes there and back on one connection.
import socket, struct, sys, threading, time

PORT = 5004
CHUNK = bytes(1 << 17)


def take(c, end=None):
    got, room = 0, bytearray(1 << 18)
    while end is None or time.monotonic() < end:
        n = c.recv_into(room)
        if not n:
            break
        got += n
    return got


def talk(c):
    c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    what = c.recv(1)
    try:
        if what == b"u":
            c.sendall(struct.pack("!Q", take(c))) # and no time, on which two would differ
        elif what == b"d":
            while True:
                c.sendall(CHUNK)
        else:
            while True:
                said = c.recv(1000)
                if not said:
                    break
                c.sendall(said)
    except OSError:
        pass
    c.close()


def serve():
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("", PORT))
    server.listen(20)
    while True:
        threading.Thread(target=talk, args=(server.accept()[0],), daemon=True).start()


def one(address, what, seconds, rates):
    c = socket.create_connection((address, PORT), 5)
    c.settimeout(20)
    c.sendall(what[0].encode())
    began = time.monotonic()
    if what == "up":
        while time.monotonic() < began + seconds:
            c.sendall(CHUNK)
        c.shutdown(socket.SHUT_WR)
        got, = struct.unpack("!Q", c.recv(8, socket.MSG_WAITALL))
    else:
        got = take(c, began + seconds)
    took = time.monotonic() - began
    rates.append(got * 8e-6 / took)


def ask(address, what, seconds):
    if what == "asks":
        c = socket.create_connection((address, PORT), 5)
        c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        c.sendall(b"a")
        waits, end = [], time.monotonic() + seconds
        while time.monotonic() < end:
            began = time.perf_counter()
            c.sendall(bytes(100))
            left = 100
            while left:
                left -= len(c.recv(left))
            waits.append(time.perf_counter() - began)
        waits.sort()
        print("%.0f %.0f" % (waits[len(waits) // 2] * 1e6, waits[len(waits) * 99 // 100] * 1e6))
        return
    rates = []
    all = [threading.Thread(target=one, args=(address, what, seconds, rates)) for _ in range(2)]
    [t.start() for t in all]
    [t.join() for t in all]
    print("%.0f" % sum(rates) if len(rates) == 2 else "broken")


serve() if sys.argv[1] == "serve" else ask(sys.argv[2], sys.argv[3], float(sys.argv[4]))
