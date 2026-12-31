"""Serve the generated dashboard to this computer, and to no other."""

from __future__ import annotations

from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

# The page names private repositories and counts their vulnerabilities.
# There is no option for another address on purpose.
ADDRESS = "127.0.0.1"


def make_server(folder: Path, port: int) -> ThreadingHTTPServer:
    """Open a server for the files in ``folder``, on this computer only.

    Args:
        folder: Folder that holds the dashboard.
        port: Port to listen on; 0 takes a free one.

    Returns:
        A server that listens, and answers once ``serve_forever`` runs.

    Raises:
        OSError: If the port is taken or not allowed.
        OverflowError: If the port is not between 0 and 65535.
    """
    handler = partial(SimpleHTTPRequestHandler, directory=str(folder))
    return ThreadingHTTPServer((ADDRESS, port), handler)
