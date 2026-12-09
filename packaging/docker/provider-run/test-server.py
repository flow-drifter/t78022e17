"""The list server of the runner image's proxy test (proxy-test.sh): HTTPS on port 8443, serving
/srv/www with the certificate in /srv/tls."""
import functools
import http.server
import ssl

handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory="/srv/www")
server = http.server.ThreadingHTTPServer(("0.0.0.0", 8443), handler)
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain("/srv/tls/server.pem", "/srv/tls/server.key")
server.socket = tls.wrap_socket(server.socket, server_side=True)
server.serve_forever()
