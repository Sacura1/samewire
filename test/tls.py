# SPDX-License-Identifier: Apache-2.0
# tls.py serve: answers each line on a TLS connection with a digest of all that
# was ever said on that connection.
# On port 5444 it mixes the time into its random numbers for each connection, so
# that two copies of it never pick the same keys. On 5443 it is as it comes.
# tls.py ask ADDRESS PORT NAME: opens one, says a number ten times a second and
# checks every answer. It never connects again. What it saw is in /tls.NAME.
# tls.py asks ADDRESS: does so for every file /ask.NAME that comes, which has the port in it.
import hashlib, os, socket, ssl, sys, threading, time


def serve(port):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("/tls.pem")
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("", port))
    server.listen(50)

    def talk(connection):
        with context.wrap_socket(connection, server_side=True) as connection:
            said = hashlib.sha256()
            for line in connection.makefile("rb"):
                said.update(line)
                connection.sendall(said.hexdigest().encode() + b"\n")

    while True:
        connection = server.accept()[0]
        if port == 5444:
            ssl.RAND_add(b"%d" % time.time_ns(), 0.0)
        threading.Thread(target=talk, args=(connection,), daemon=True).start()


def ask(address, port, name):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    said, right, longest = hashlib.sha256(), 0, 0.0
    how = "goes on"
    try:
        connection = context.wrap_socket(socket.create_connection((address, int(port)), 5))
        connection.settimeout(30)
        answers = connection.makefile("rb")
        while True:
            line = b"%d\n" % (right + 1)
            said.update(line)
            began = time.monotonic()
            connection.sendall(line)
            answer = answers.readline()
            longest = max(longest, time.monotonic() - began)
            if not answer:
                raise OSError("closed")
            if answer != said.hexdigest().encode() + b"\n":
                raise OSError("a wrong answer")
            right += 1
            with open("/tls.%s.new" % name, "w") as out:
                out.write("%d right, longest wait %.2f s, %s, %s\n" % (right, longest, connection.version(), how))
            os.rename("/tls.%s.new" % name, "/tls.%s" % name)
            time.sleep(0.1)
    except OSError as e:
        with open("/tls.%s.new" % name, "w") as out:
            out.write("%d right, ENDED: %s\n" % (right, e))
        os.rename("/tls.%s.new" % name, "/tls.%s" % name)


if sys.argv[1] == "serve":
    threading.Thread(target=serve, args=(5444,), daemon=True).start()
    serve(5443)
elif sys.argv[1] == "asks":
    while True:
        for each in os.listdir("/"):
            if each.startswith("ask."):
                port = open("/" + each).read().strip()
                if port:
                    os.unlink("/" + each)
                    threading.Thread(target=ask, args=(sys.argv[2], port, each[4:]), daemon=True).start()
        time.sleep(0.05)
else:
    ask(*sys.argv[2:])
