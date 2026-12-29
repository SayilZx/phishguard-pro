"""
config/web_server.py
====================
What deploy/gunicorn_web.py and deploy/gunicorn_admin.py have in common.  The names are those of
gunicorn's settings.

Caddy is the only one that talks to these processes, over a Unix socket.

Standard library only: gunicorn reads this in its main process, which loads no models.
"""

from __future__ import annotations

import os
import sys

from config.private_log import set_up, shorten_gunicorn

__all__ = [
    "workers", "worker_class", "umask", "timeout", "graceful_timeout", "keepalive", "worker_tmp_dir",
    "limit_request_line", "limit_request_fields", "limit_request_field_size", "forwarder_headers",
    "secure_scheme_headers", "accesslog", "errorlog", "loglevel", "control_socket_disable", "worker_exit",
]

set_up()
shorten_gunicorn()

# Exactly one process.  The order of sign-ups and emails is only kept inside one process, see
# backend/accounts/background.py, and each further process would load the models once more.
# More people at the same time need more threads.  There is no max_requests either: a process
# that is replaced after some requests would lose the emails that are waiting in it.
workers = 1
worker_class = "gthread"

# Owner and group of the socket may connect, nobody else
umask = 0o117

# Seconds.  "timeout" is for a process that doesn't answer gunicorn any more; loading the models
# at the start counts too.  At a stop, open requests and then waiting emails share graceful_timeout.
timeout = 120
graceful_timeout = 60
FINISH_SECONDS = 45

# Longer than the two minutes after which Caddy closes an idle connection.  The other way round,
# Caddy would now and then send a request into a connection that is just being closed.
keepalive = 130

# gunicorn touches a file here every second to show that it is alive: in memory, not on the disk
worker_tmp_dir = "/dev/shm" if os.access("/dev/shm", os.W_OK) else None

# A checked link travels in the body and not in the address, so addresses and headers stay short
limit_request_line = 4094
limit_request_fields = 60
limit_request_field_size = 8190

# Over a Unix socket gunicorn trusts whoever sends these headers.  No header may change the path,
# and only the one that Caddy sets itself says whether the visitor came with https.
forwarder_headers = ""
secure_scheme_headers = {"X-FORWARDED-PROTO": "https"}

# No line per request: it would hold addresses of visitors
accesslog = None
errorlog = "-"
loglevel = "info"

# A second socket to steer gunicorn with.  systemd does that here.
control_socket_disable = True


def worker_exit(server, worker) -> None:
    """Emails that are still waiting get their chance before the process ends."""
    background = sys.modules.get("backend.accounts.background")
    if background is not None:
        background.finish(FINISH_SECONDS)
