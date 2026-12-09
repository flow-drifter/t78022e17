"""Exits 0 when something listens on 127.0.0.1:PORT: the proxy test's health checks."""
import socket
import sys

socket.create_connection(("127.0.0.1", int(sys.argv[1])), 1).close()
