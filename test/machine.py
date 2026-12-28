# SPDX-License-Identifier: Apache-2.0
# What each test machine runs: it writes down every datagram it is sent, by
# port, and answers TCP connections with its own name and what it was told.
import os, select, socket, struct, threading, time

BROADCAST, MULTICAST, TCP = 5000, 5001, 5002
GROUP = os.environ.get("GROUP", "")
sockets = []
for port in (BROADCAST, MULTICAST):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    s.bind(("", port))
    sockets.append(s)
while GROUP:
    try:
        sockets[1].setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                              socket.inet_aton(GROUP) + socket.inet_aton("0.0.0.0"))
        break
    except OSError:
        time.sleep(0.2)
# What reaches the network card, whether or not a program asked for it.
card = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
sockets.append(card)


def talk(connection):
    count = 0
    while True:
        said = connection.recv(1000)
        if not said:
            return
        # What ends with a line's end is lines, each with its own answer, however
        # many come at once; anything else is answered as it is read.
        while said.count(b"\n") and not said.endswith(b"\n"):
            said += connection.recv(1000)
        for each in said.splitlines(True):
            count += 1
            connection.sendall(b"%s %d %s" % (socket.gethostname().encode(), count, each))


def serve():
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("", TCP))
    server.listen(50)
    while True:
        threading.Thread(target=talk, args=(server.accept()[0],), daemon=True).start()


threading.Thread(target=serve, daemon=True).start()
log = open("/heard", "a", buffering=1)
open("/ready", "w").close()
while True:
    for s in select.select(sockets, [], [])[0]:
        data, sender = s.recvfrom(9000)
        if s is card:
            at = 14 + (data[14] & 15) * 4
            if data[23] == 17 and struct.unpack("!H", data[at + 2:at + 4])[0] == MULTICAST and sender[2] != 4:
                log.write("card %s\n" % data[at + 8:].decode(errors="replace")[:200])
        else:
            log.write("%s from %s\n" % (data.decode(errors="replace")[:200], sender[0]))
