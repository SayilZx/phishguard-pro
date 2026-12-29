"""
The admin site for a WSGI server, see deploy/gunicorn_admin.py.  For development there is
python admin/app.py.
"""

from config.private_log import set_up

set_up()        # before the libraries are imported

# Sets up the log of the admin site before anything of backend is imported
from admin.app import create_app  # noqa: E402

app = create_app()
