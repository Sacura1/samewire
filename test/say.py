# SPDX-License-Identifier: Apache-2.0
# say.py TEXT ADDRESS PORT [SOURCE] [COUNT] [SIZE]: sends datagrams from inside a test machine.
import socket, sys
text, address, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
source = sys.argv[4] if len(sys.argv) > 4 else ""
count = int(sys.argv[5]) if len(sys.argv) > 5 else 1
size = int(sys.argv[6]) if len(sys.argv) > 6 else 0
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 << 20)
if source:
    s.bind((source, 0))
for _ in range(count):
    s.sendto(text.encode().ljust(size, b"."), (address, port))
