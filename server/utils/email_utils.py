"""
utils/email_utils.py

Sends transactional emails to third-party requestors: approval (with
their API key + expiry) and rejection notices. Uses Python's built-in
smtplib - no extra dependency needed.

This is intentionally a "best effort" sender: if email sending fails
for any reason (wrong app password, no internet, Gmail rate limit),
it logs the error and returns False rather than crashing the request.
The requester can always still see their key via /check-status in the
portal - email is a convenience on top of that, not the only path.
"""

import smtplib
from email.message import EmailMessage
from email.utils import make_msgid, formatdate

from utils.config import (
    EMAIL_ENABLED,
    SMTP_HOST,
    SMTP_PORT,
    SMTP_USERNAME,
    SMTP_PASSWORD,
    SMTP_FROM_NAME,
    SMTP_FROM_EMAIL,
)
from utils.logger import get_logger

logger = get_logger('Email')


def _send(to_email: str, subject: str, body: str) -> bool:
    if not EMAIL_ENABLED:
        logger.info(f"Email disabled (EMAIL_ENABLED=False) - skipped sending '{subject}' to {to_email}")
        return False

    # Reserved/demo domains (RFC 2606) can never receive mail - attempting
    # to send to them just produces a "Address not found" bounce in the
    # project inbox. Demo signups (e.g. run_distributed.py's
    # run_distributed_demo@example.com) fall in this category.
    domain = to_email.rsplit('@', 1)[-1].lower()
    reserved = (
        domain in ('example.com', 'example.net', 'example.org', 'localhost')
        or domain.endswith(('.test', '.invalid', '.example', '.local'))
    )
    if reserved:
        logger.info(
            f"Demo/reserved address '{to_email}' - email intentionally "
            f"skipped (would only bounce). Key is still available via Check Status."
        )
        return False

    if not SMTP_PASSWORD:
        logger.warning(
            f"SMTP_PASSWORD is not set (FLEHR_SMTP_PASSWORD env var) - "
            f"could not send '{subject}' to {to_email}. The requester can "
            f"still get their key via the portal's Check Status page."
        )
        return False

    msg = EmailMessage()
    msg['Subject'] = subject
    msg['From'] = f"{SMTP_FROM_NAME} <{SMTP_FROM_EMAIL}>"
    msg['To'] = to_email
    # Raw smtplib doesn't add these automatically the way a normal mail
    # client does - missing Date/Message-ID is a common, easy-to-fix
    # signal spam filters use to flag a message as script-generated.
    msg['Date'] = formatdate(localtime=True)
    msg['Message-ID'] = make_msgid(domain='gmail.com')
    msg['Reply-To'] = SMTP_FROM_EMAIL
    msg.set_content(body)

    try:
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=15) as server:
            server.starttls()
            server.login(SMTP_USERNAME, SMTP_PASSWORD)
            server.send_message(msg)
        logger.info(f"Email sent to {to_email}: '{subject}'")
        return True
    except Exception as exc:
        logger.error(f"Failed to send email to {to_email}: {exc}")
        return False


def send_approval_email(to_email: str, name: str, api_key: str, expires_at: str, duration_hours: int) -> bool:
    """Sends the requester their API key + expiry the moment Bright approves them."""
    subject = "Your FL-EHR access key"
    body = (
        f"Hi {name},\n\n"
        f"You're approved. Here's your key:\n\n"
        f"    {api_key}\n\n"
        f"Valid for {duration_hours} hours (until {expires_at}). "
        f"Paste it into the Connect box on the portal, or sign in again "
        f"with this email and it'll be pulled in automatically.\n\n"
        f"Keep it to yourself, it's tied to your account.\n\n"
        f" - FL-EHR Project\n"
    )
    return _send(to_email, subject, body)


def send_rejection_email(to_email: str, name: str) -> bool:
    """Lets a requester know their request was declined, instead of leaving them guessing."""
    subject = "Your FL-EHR request"
    body = (
        f"Hi {name},\n\n"
        f"Your access request wasn't approved this time.\n\n"
        f"Reach out to the project team if you'd like more detail.\n\n"
        f" - FL-EHR Project\n"
    )
    return _send(to_email, subject, body)


def send_revocation_email(to_email: str, name: str, reason: str = None) -> bool:
    """Tells a third party their key has been switched off, and what to do next.
    Sent when the admin revokes access after an audit finding - the person is
    signed out immediately and the old key will never work again."""
    subject = "Your FL-EHR access has been revoked"
    why = f"\nReason given: {reason}\n" if reason else ""
    body = (
        f"Hi {name},\n\n"
        f"Your FL-EHR API key has been revoked by the administrator and is no "
        f"longer valid. Any session you had open has been signed out.\n"
        f"{why}\n"
        f"If you still need access, submit a new request on the portal. Once it "
        f"is approved you'll receive a brand new key by email - the old one "
        f"cannot be reactivated.\n\n"
        f" - FL-EHR Project\n"
    )
    return _send(to_email, subject, body)
