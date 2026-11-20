"""
serve_dashboard.py
==================
Lightweight localhost web server that serves the Insider Threat Detection Dashboard
(HTML, CSS, JavaScript, and generated report plots) and automatically opens your browser.

Usage:
    python serve_dashboard.py [--port 8080]
"""

import os
import sys
import argparse
import webbrowser
import pathlib
from http.server import SimpleHTTPRequestHandler, HTTPServer

_project_root = pathlib.Path(__file__).resolve().parent
_dashboard_dir = _project_root / 'dashboard'
_reports_dir = _project_root / 'reports'


class DashboardHandler(SimpleHTTPRequestHandler):
    def translate_path(self, path):
        # Strip query parameters
        clean_path = path.split('?', 1)[0].split('#', 1)[0]
        
        if clean_path in ['/', '/index.html', '/dashboard']:
            return str(_dashboard_dir / 'index.html')
            
        if clean_path.startswith('/reports/'):
            relative_sub = clean_path[len('/reports/'):]
            return str(_reports_dir / relative_sub)
            
        # Default fallback to project root
        return super().translate_path(path)

    def log_message(self, format, *args):
        # Clean logging
        sys.stderr.write(f"[Dashboard Server] {args[0]} -> {args[1]}\n")


def run_server(port=8080):
    server_address = ('127.0.0.1', port)
    
    # Try preferred port, fallback if busy
    httpd = None
    for p in [port, 8081, 8082, 8888, 5000]:
        try:
            server_address = ('127.0.0.1', p)
            httpd = HTTPServer(server_address, DashboardHandler)
            port = p
            break
        except OSError:
            continue
            
    if not httpd:
        print("Error: Could not bind to an available local port.")
        sys.exit(1)

    url = f"http://localhost:{port}"
    print("=" * 70)
    print(f"  AI INSIDER THREAT DETECTION - WEB DASHBOARD READY")
    print(f"  Serving on: {url}")
    print(f"  HTML File : {_dashboard_dir / 'index.html'}")
    print("=" * 70)
    print("Opening browser...")
    webbrowser.open(url)
    print("Press Ctrl+C to stop the server.\n")

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping dashboard server.")
        httpd.server_close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--port', type=int, default=8080)
    args = parser.parse_args()
    run_server(args.port)
