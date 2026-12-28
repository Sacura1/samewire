# SPDX-License-Identifier: Apache-2.0
# bulk.py serve            answers each message with a digest of all it was told
#                          on that connection, repeated for as long as was asked
# bulk.py ask ADDRESS CONNECTIONS SECONDS SEND WANT
#                          checks every byte of every answer, on connections
#                          that are opened once and never again; ends sooner
#                          when there is a file /stop, and keeps in /waits
#                          when it waited for more than 0.3 s
import hashlib, os, socket, struct, sys, threading, time

PORT = 5003


def take(c, n):
    parts = []
    while n:
        part = c.recv(min(n, 1 << 20))
        if not part:
            raise EOFError("ended")
        parts.append(part)
        n -= len(part)
    return b"".join(parts)


def answer(c):
    c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    told = hashlib.sha256()
    try:
        while True:
            head = take(c, 8)
            send, want = struct.unpack("!II", head)
            told.update(head + take(c, send))
            c.sendall(told.digest() * (want // 32 + 1))
    except (OSError, EOFError):
        c.close()


def serve():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("", PORT))
    s.listen(500)
    while True:
        threading.Thread(target=answer, args=(s.accept()[0],), daemon=True).start()


def ask(address, connections, seconds, send, want):
    since = [None] * connections
    said, longest, wrong, moved = [0] * connections, [0.0] * connections, [], [0] * connections

    def one(i):
        told, n = hashlib.sha256(), 0
        try:
            c = socket.create_connection((address, PORT), 10)
            c.settimeout(30)
            ports[i] = c.getsockname()[1]
            c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            while time.time() < end and not os.path.exists("/stop"):
                body = struct.pack("!I", n) * (send // 4)
                head = struct.pack("!II", len(body), want)
                told.update(head + body)
                began = since[i] = time.time()
                c.sendall(head + body)
                got = take(c, 32 * (want // 32 + 1))
                since[i], waited = None, time.time() - began
                longest[i] = max(longest[i], waited)
                if waited > 0.3:
                    waits.write("%.3f %.3f\n" % (began + waited, waited))
                if got != told.digest() * (want // 32 + 1):
                    raise ValueError("a wrong answer")
                n += 1
                said[i] = n
                moved[i] += len(head) + len(body) + len(got)
                if send + want < 10000:
                    time.sleep(0.01)
        except Exception as e:
            wrong.append("connection %d after %d answers: %s %s" % (i, n, type(e).__name__, e))

    def look():  # at those that still wait
        while True:
            time.sleep(0.5)
            now = time.time()
            for i, began in enumerate(list(since)):
                if began and now - began > 0.3:
                    waits.write("%.3f %.3f port %d\n" % (now, now - began, ports[i]))

    waits, ports = open("/waits", "a", buffering=1), [0] * connections
    threading.Thread(target=look, daemon=True).start()
    end = time.time() + seconds
    threads = [threading.Thread(target=one, args=(i,)) for i in range(connections)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    print("%d answers, %d broken, longest wait %.2f, %.0f Mbit/s" % (sum(said), len(wrong), max(longest), sum(moved) * 8e-6 / seconds))
    for each in wrong[:5]:
        print(each)


if sys.argv[1] == "serve":
    serve()
else:
    ask(sys.argv[2], *map(int, sys.argv[3:]))
