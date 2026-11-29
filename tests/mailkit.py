"""Builds small test messages."""

from email.message import EmailMessage


def make_email(text="Hello.", html=None, subject="Test", sender="Ada <ada@sender.example>",
               to="owner@home.example", headers=(), attachments=()) -> bytes:
    message = EmailMessage()
    for name, value in headers:
        message[name] = value
    message["From"], message["To"], message["Subject"] = sender, to, subject
    message["Date"] = "Mon, 09 Nov 2026 10:00:00 +0000"
    message.set_content(text)
    if html:
        message.add_alternative(html, subtype="html")
    for filename, data in attachments:
        message.add_attachment(data, maintype="application", subtype="octet-stream", filename=filename)
    return message.as_bytes()
