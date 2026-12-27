# Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.
"""An SSH server for the tests of the login user. It lets any user in with any key or password, and
every session answers who it logged in as, which login it was and with what, "<user> <number> <proof>":
to any command, on a command line that looks like Cisco IOS to Ansible, and in the <login> element of a
NETCONF get. The proof is "key", or the start of the password's SHA-256, which a job does not mask.

Usage: login_recorder.py <address>... It listens on one free port of each address and prints the port."""

import hashlib
import itertools
import re
import socket
import sys
import threading
import time

import paramiko

PROMPT = b"device#"
END = b"]]>]]>"
BASE = "urn:ietf:params:xml:ns:netconf:base:1.0"
NUMBERS = itertools.count(1)


class Login(paramiko.ServerInterface):
    def __init__(self):
        self.number = next(NUMBERS)
        self.answer = None

    def get_allowed_auths(self, username):
        return "publickey,password"

    def check_auth_publickey(self, username, key):
        self.answer = f"{username} {self.number} key"
        return paramiko.AUTH_SUCCESSFUL

    def check_auth_password(self, username, password):
        self.answer = f"{username} {self.number} {hashlib.sha256(password.encode()).hexdigest()[:12]}"
        return paramiko.AUTH_SUCCESSFUL

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED

    def check_channel_pty_request(self, *args):
        return True

    def start(self, serve, *args):
        threading.Thread(target=serve, args=args, daemon=True).start()
        return True

    def check_channel_exec_request(self, channel, command):
        return self.start(self.execute, channel)

    def check_channel_shell_request(self, channel):
        return self.start(self.command_line, channel)

    def check_channel_subsystem_request(self, channel, name):
        return name == "netconf" and self.start(self.netconf, channel)

    def execute(self, channel):
        channel.sendall(self.answer.encode() + b"\n")
        channel.send_exit_status(0)
        # A moment for the client to end its side, which paramiko's fails to do on a closed channel.
        time.sleep(0.2)
        channel.close()

    def command_line(self, channel):
        channel.sendall(b"\r\n" + PROMPT)
        pending = b""
        while data := channel.recv(4096):
            pending += data
            while match := re.search(rb"\r\n|\r|\n", pending):
                line, pending = pending[: match.start()], pending[match.end() :]
                answer = self.answer.encode() + b"\r\n" if line == b"show login" else b""
                channel.sendall(line + b"\r\n" + answer + PROMPT)

    def netconf(self, channel):
        channel.sendall(
            f'<?xml version="1.0" encoding="UTF-8"?><hello xmlns="{BASE}"><capabilities><capability>{BASE}</capability>'
            f"</capabilities><session-id>1</session-id></hello>".encode() + END
        )
        pending = b""
        while data := channel.recv(4096):
            pending += data
            while END in pending:
                message, pending = pending.split(END, 1)
                request = re.search(rb"message-id=[\"']([^\"']+)[\"']", message)
                if request is None:
                    continue
                body = f'<data><login xmlns="urn:stackweaver:test">{self.answer}</login></data>'
                channel.sendall(f'<rpc-reply xmlns="{BASE}" message-id="{request[1].decode()}">{body}</rpc-reply>'.encode() + END)


def session(key, connection):
    transport = paramiko.Transport(connection)
    transport.add_server_key(key)
    try:
        transport.start_server(server=Login())
        transport.join()
    except (paramiko.SSHException, EOFError, OSError) as err:
        print(f"ended: {err}", file=sys.stderr, flush=True)


def accept(key, listener):
    while True:
        connection, _ = listener.accept()
        threading.Thread(target=session, args=(key, connection), daemon=True).start()


key = paramiko.ECDSAKey.generate()
port = 0
listeners = []
for address in sys.argv[1:]:
    listeners.append(socket.create_server((address, port)))
    port = listeners[0].getsockname()[1]
print(port, flush=True)
for listener in listeners[1:]:
    threading.Thread(target=accept, args=(key, listener), daemon=True).start()
accept(key, listeners[0])
