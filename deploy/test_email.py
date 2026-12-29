"""
Sends one short email to CONTACT_EMAIL with the settings of the public site, to see if the
mail server takes them.  Run by "sudo tabbas test-email".  Standard library only.
"""

import os
import smtplib
import ssl
import sys
from email.message import EmailMessage
from email.utils import format_datetime, localtime, make_msgid


def main() -> int:
    env = os.environ
    message = EmailMessage()
    message["From"], message["To"] = env["MAIL_FROM"], env["CONTACT_EMAIL"]
    message["Subject"], message["Date"] = "Test from your Tabbas server", format_datetime(localtime())
    message["Message-ID"] = make_msgid(domain=env["CONTACT_EMAIL"].rpartition("@")[2])
    message.set_content("This email came from your server, so its email settings work.\n")
    host, port, context = env["SMTP_HOST"], int(env["SMTP_PORT"]), ssl.create_default_context()
    try:
        if env["SMTP_SECURITY"] == "tls":
            server = smtplib.SMTP_SSL(host, port, timeout=20, context=context)
        else:
            server = smtplib.SMTP(host, port, timeout=20)
        with server:
            if env["SMTP_SECURITY"] != "tls":
                server.starttls(context=context)
            if env.get("SMTP_USER"):
                server.login(env["SMTP_USER"], env["SMTP_PASSWORD"])
            server.send_message(message)
    except smtplib.SMTPAuthenticationError:
        print("The mail server refused the user name or the password.", file=sys.stderr)
    except (OSError, smtplib.SMTPException) as exc:
        print(f"The email could not be sent: {type(exc).__name__}. Check SMTP_HOST, SMTP_PORT and SMTP_SECURITY.",
              file=sys.stderr)
    else:
        print(f"Sent. Look into the mailbox of {env['CONTACT_EMAIL']}, also in the spam folder.")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
