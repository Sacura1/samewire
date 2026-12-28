# SPDX-License-Identifier: Apache-2.0
# client.py ADDRESS: keeps one TCP connection open and says a number on it ten
# times a second. It never connects again: when the connection ends, it says so.
import socket, sys, time
c = socket.create_connection((sys.argv[1], 5002), 5)
c.settimeout(60)
n = 0
log = open("/talk", "w", buffering=1)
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
    time.sleep(0.1)
