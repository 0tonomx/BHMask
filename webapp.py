"""Loopback-only BHMask application server with a fixed set of public routes."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import webbrowser

from masking import Problem


def make_server(port):
    page = Path(__file__).with_name('web') / 'index.html'
    if not page.is_file():
        raise Problem('Extract the complete BHMask package, including the web directory.')
    content = page.read_bytes()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            self.respond(True)

        def do_HEAD(self):
            self.respond(False)

        def respond(self, body):
            allowed = {'127.0.0.1', f'127.0.0.1:{self.server.server_port}',
                       'localhost', f'localhost:{self.server.server_port}'}
            if self.headers.get('Host', '') not in allowed:
                self.send_error(403, 'Use the local BHMask address.')
                return
            if self.path.split('?', 1)[0] not in ('/', '/index.html'):
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(content)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('X-Frame-Options', 'DENY')
            self.send_header('Referrer-Policy', 'no-referrer')
            self.end_headers()
            if body:
                self.wfile.write(content)

    try:
        return ThreadingHTTPServer(('127.0.0.1', port), Handler)
    except OSError as exc:
        raise Problem(f'Cannot start BHMask on port {port}. Try --port 8766. {exc.strerror or "Port unavailable"}') from None


def serve(args, log):
    if not 0 <= args.port <= 65535:
        raise Problem('Port must be between 0 and 65535. Use 0 to choose a free port.')
    with make_server(args.port) as server:
        address = f'http://127.0.0.1:{server.server_port}'
        log('OK', f'BHMask app running at {address}')
        log('INFO', 'Keep this terminal open. Press Ctrl+C to stop the app.')
        if not args.no_browser:
            try:
                opened = webbrowser.open(address, new=2)
            except webbrowser.Error:
                opened = False
            if not opened:
                log('INFO', f'Open {address} in your desktop browser.')
        try:
            server.serve_forever(poll_interval=0.25)
        except KeyboardInterrupt:
            log('INFO', 'BHMask app stopped.')
    return 0
