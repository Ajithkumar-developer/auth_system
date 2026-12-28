"""Email template builders for verification, password reset, and security alerts."""

import html
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class EmailMessage:
    """Structured outbound email message."""

    to_email: str
    subject: str
    text_body: str
    html_body: str


def build_verification_email(
    *,
    to_email: str,
    name: str,
    token: str,
    frontend_url: str,
    expire_hours: int,
) -> EmailMessage:
    safe_name = html.escape(name)
    verify_url = f"{frontend_url.rstrip('/')}/verify-email?token={token}"
    safe_url = html.escape(verify_url)
    subject = "Verify your email address"
    text_body = (
        f"Hello {name},\n\n"
        f"Thank you for registering. Please verify your email address using the link below:\n"
        f"{verify_url}\n\n"
        f"Or use this verification token directly: {token}\n\n"
        f"This link expires in {expire_hours} hours. If you did not create an account, ignore this email."
    )
    html_body = (
        f"<p>Hello {safe_name},</p>"
        f"<p>Thank you for registering. Please verify your email address by clicking below:</p>"
        f'<p><a href="{safe_url}">Verify Email Address</a></p>'
        f"<p>This link expires in {expire_hours} hours.</p>"
        f"<p>If you did not create an account, you can safely ignore this email.</p>"
    )
    return EmailMessage(to_email=to_email, subject=subject, text_body=text_body, html_body=html_body)


def build_password_reset_email(
    *,
    to_email: str,
    name: str,
    token: str,
    frontend_url: str,
    expire_minutes: int,
) -> EmailMessage:
    safe_name = html.escape(name)
    reset_url = f"{frontend_url.rstrip('/')}/reset-password?token={token}"
    safe_url = html.escape(reset_url)
    subject = "Reset your password"
    text_body = (
        f"Hello {name},\n\n"
        f"We received a request to reset your password. Use the link below:\n"
        f"{reset_url}\n\n"
        f"Or use this reset token directly: {token}\n\n"
        f"This single-use link expires in {expire_minutes} minutes. "
        f"If you did not request a password reset, please ignore this email."
    )
    html_body = (
        f"<p>Hello {safe_name},</p>"
        f"<p>We received a request to reset your password. Click the link below to proceed:</p>"
        f'<p><a href="{safe_url}">Reset Password</a></p>'
        f"<p>This single-use link expires in {expire_minutes} minutes.</p>"
        f"<p>If you did not request a password reset, you can safely ignore this email.</p>"
    )
    return EmailMessage(to_email=to_email, subject=subject, text_body=text_body, html_body=html_body)


def build_password_changed_email(*, to_email: str, name: str) -> EmailMessage:
    safe_name = html.escape(name)
    subject = "Your password has been changed"
    text_body = (
        f"Hello {name},\n\n"
        f"This is a confirmation that your account password was recently changed. "
        f"If this was not you, please reset your password immediately and contact support."
    )
    html_body = (
        f"<p>Hello {safe_name},</p>"
        f"<p>This is a confirmation that your account password was recently changed.</p>"
        f"<p>If this was not you, please reset your password immediately and contact support.</p>"
    )
    return EmailMessage(to_email=to_email, subject=subject, text_body=text_body, html_body=html_body)


def build_reactivation_email(
    *,
    to_email: str,
    name: str,
    token: str,
    frontend_url: str,
    expire_hours: int,
) -> EmailMessage:
    safe_name = html.escape(name)
    reactivate_url = f"{frontend_url.rstrip('/')}/reactivate?token={token}"
    safe_url = html.escape(reactivate_url)
    subject = "Reactivate your account"
    text_body = (
        f"Hello {name},\n\n"
        f"We received a request to reactivate your deactivated account. Use the link below:\n"
        f"{reactivate_url}\n\n"
        f"Or use this reactivation token directly: {token}\n\n"
        f"This single-use link expires in {expire_hours} hours. "
        f"If you did not request this, you can safely ignore this email."
    )
    html_body = (
        f"<p>Hello {safe_name},</p>"
        f"<p>We received a request to reactivate your deactivated account. Click below to restore it:</p>"
        f'<p><a href="{safe_url}">Reactivate Account</a></p>'
        f"<p>This single-use link expires in {expire_hours} hours.</p>"
        f"<p>If you did not request this, you can safely ignore this email.</p>"
    )
    return EmailMessage(to_email=to_email, subject=subject, text_body=text_body, html_body=html_body)
