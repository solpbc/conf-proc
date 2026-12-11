# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 sol pbc
"""Linux-local lifetime witness for a single outer TLS transport."""
import hashlib
import math
import os
import select
import socket
import struct
import threading
import time

EXPORTER = b"EXPORTER-solstone-spp-cache-v1"


def address(key):
    # /proc/net/unix exposes abstract socket names. Do not publish the exporter.
    return b"\0spp-cache-" + hashlib.sha256(key).hexdigest().encode()


class GatewayLease:
    def __init__(self, connection, deadline):
        self.key = connection.export_keying_material(EXPORTER, 32, None)
        self.end, wake = socket.socketpair()
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            listener.bind(address(self.key))
            listener.listen(1)
            poll = select.poll()
            poll.register(connection.fileno(), select.POLLRDHUP | select.POLLHUP | select.POLLERR)
            poll.register(wake, select.POLLIN)
            def watch():
                with wake, listener:
                    poll.poll(max(0, math.ceil((deadline - time.monotonic()) * 1000)))
            self.thread = threading.Thread(target=watch, daemon=True)
            self.thread.start()
        except BaseException:
            listener.close()
            wake.close()
            self.end.close()
            raise

    def close(self):
        self.end.close()
        self.thread.join()


class SchedulerLeases:
    def __init__(self, gateway_uid):
        self.gateway_uid = gateway_uid
        self.epoll = select.epoll()
        self.keys = {}
        self.sockets = {}

    def attach(self, namespace):
        if namespace in self.sockets:
            return True
        if not namespace or not namespace.startswith("spp:") or len(namespace) != 68:
            return False
        conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            conn.setblocking(False)
            conn.connect(address(bytes.fromhex(namespace[4:])))
            creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            if struct.unpack("3i", creds)[1] != self.gateway_uid:
                conn.close()
                return False
            self.epoll.register(conn, select.EPOLLRDHUP | select.EPOLLHUP | select.EPOLLERR)
        except (OSError, ValueError):
            conn.close()
            return False
        self.keys[conn.fileno()] = namespace
        self.sockets[namespace] = conn
        return True

    def ended(self):
        for fd, _ in self.epoll.poll(0):
            namespace = self.keys.pop(fd)
            self.epoll.unregister(fd)
            self.sockets.pop(namespace).close()
            yield namespace
