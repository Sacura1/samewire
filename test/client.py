# SPDX-License-Identifier: Apache-2.0
# client.py ADDRESS [NAME SECONDS]: keeps one TCP connection open and says a
# number on it ten times a second, or every SECONDS, or when there is a file
# /now. It never connects again: when the connection ends, it says so.
import os, socket, sys, time
name, rest = (sys.argv[2], float(sys.argv[3])) if len(sys.argv) > 3 else ("talk", 0.1)
c = socket.create_connection((sys.argv[1], 5002), 5)
c.settimeout(60)
n = 0
log = open("/" + name, "w", buffering=1)
while True:
    n += 1
    try:
        c.sendall(b"%d\n" % n)
        said = b""
        while not said.endswith(b"\n"):
            more = c.recv(999)
            if not more:
                raise OSError("closed")
            said += more
        log.write("%d %s" % (n, said.decode()))
    except OSError as e:
        log.write("ENDED %s\n" % e)
        break
    until = time.time() + rest
    while time.time() < until and not os.path.exists("/now"):
        time.sleep(0.1)
