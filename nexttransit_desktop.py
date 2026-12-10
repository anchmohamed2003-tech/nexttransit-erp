"""NextTransit ERP desktop launcher: opens the ERP in its own window (no browser, no console).

The application only works with an internet connection. At start-up, and every few seconds
afterwards, it checks that the NextTransit server is reachable. When it is not, the window shows
an "offline" screen / overlay until the connection is back.
"""
from __future__ import annotations

import argparse
import os
import socket
import sys
import threading
import time
import webbrowser
from urllib.parse import urlsplit
from wsgiref.simple_server import WSGIRequestHandler, make_server

import app as erp
from license_check import is_online

PREFERRED_PORT = 48731
HOST = "127.0.0.1"

OVERLAY_ON = """
(function(){
  if(document.getElementById('nt-offline-overlay')) return;
  var d=document.createElement('div'); d.id='nt-offline-overlay';
  d.style.cssText='position:fixed;inset:0;z-index:2147483647;background:rgba(15,23,42,.96);color:#e2e8f0;'
   +'display:flex;align-items:center;justify-content:center;font-family:Segoe UI,Arial,sans-serif;text-align:center';
  d.innerHTML='<div style="max-width:420px;padding:24px"><div style="font-size:48px">&#128268;</div>'
   +'<h1 style="font-size:22px;margin:8px 0 12px">You are offline</h1>'
   +'<p style="line-height:1.5;color:#cbd5e1">NextTransit ERP needs an internet connection. '
   +'Your work is kept - it continues automatically when you are back online.</p>'
   +'<p style="font-size:13px;color:#94a3b8">Vous &ecirc;tes hors ligne. Reconnectez-vous &agrave; internet pour continuer.</p></div>';
  document.documentElement.appendChild(d);
})();
"""
OVERLAY_OFF = "var o=document.getElementById('nt-offline-overlay'); if(o) o.remove();"


class QuietHandler(WSGIRequestHandler):
    def log_message(self, *args):  # no console output in the windowed build
        pass


def pick_port() -> int:
    for port in (PREFERRED_PORT, 0):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            try:
                probe.bind((HOST, port))
                return probe.getsockname()[1]
            except OSError:
                continue
    raise RuntimeError("No free local port available.")


def create_application(local_test: bool = False):
    return erp.create_app({"LICENSE_REQUIRED": not local_test})


def validate_saas_url(value: str) -> str:
    parsed = urlsplit(value.strip())
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("The SaaS address must be an HTTPS service origin without a path.")
    return "https://{}/".format(parsed.netloc)


def configured_saas_url() -> str:
    value = os.environ.get("NEXTTRANSIT_SAAS_URL", "").strip()
    return validate_saas_url(value) if value else ""


def start_server(local_test: bool = False):
    application = create_application(local_test=local_test)
    port = pick_port()
    server = make_server(HOST, port, application, handler_class=QuietHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, port


def watch_connection(window) -> None:
    """Show/hide an offline overlay on the open window while the user is working."""
    shown = False
    while True:
        time.sleep(5)
        try:
            online = is_online(force=True)
            if not online and not shown:
                window.evaluate_js(OVERLAY_ON)
                shown = True
            elif online and shown:
                window.evaluate_js(OVERLAY_OFF)
                shown = False
        except Exception:
            return  # window closed


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the NextTransit ERP desktop app.")
    parser.add_argument(
        "--local-test",
        action="store_true",
        default=os.environ.get("NEXTTRANSIT_LOCAL_TESTING", "").lower() in {"1", "true", "yes"},
        help="run a local test instance without internet or machine-license checks",
    )
    parser.add_argument(
        "--saas-url",
        default=os.environ.get("NEXTTRANSIT_SAAS_URL", "").strip(),
        help="open a hosted SaaS HTTPS service origin instead of starting a local server",
    )
    args = parser.parse_args()

    if args.local_test and args.saas_url:
        parser.error("--local-test cannot be used with --saas-url.")
    if args.saas_url:
        try:
            url = validate_saas_url(args.saas_url)
        except ValueError as exc:
            parser.error(str(exc))
        server = None
    else:
        server, port = start_server(local_test=args.local_test)
        url = "http://{}:{}/".format(HOST, port)
    try:
        import webview
    except ImportError:
        webbrowser.open(url)  # fallback: default browser
        if server:
            threading.Event().wait()
        return 0
    try:
        webview.settings["ALLOW_DOWNLOADS"] = True
    except Exception:
        pass
    window = webview.create_window(
        "NextTransit ERP", url, width=1366, height=840, min_size=(1000, 650), text_select=True,
    )
    if server is None or args.local_test:
        webview.start()
    else:
        webview.start(lambda: threading.Thread(target=watch_connection, args=(window,), daemon=True).start())
    if server:
        server.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
