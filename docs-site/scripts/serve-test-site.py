from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import os


class Server(ThreadingHTTPServer):
    request_queue_size = 128


class Handler(SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        pass


handler = partial(Handler, directory=os.environ["LASA_DOCS_TEST_SITE"])
with Server(("127.0.0.1", int(os.environ.get("LASA_DOCS_PORT", "4500"))), handler) as server:
    server.serve_forever()
