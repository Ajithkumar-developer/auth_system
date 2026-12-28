"""Email dispatch service supporting console, SMTP, and in-memory test backends."""

import asyncio
import logging
import smtplib
from email.message import EmailMessage as MimeEmailMessage

from fastapi import BackgroundTasks

from app.core.config import Settings
from app.utils.email import (
    EmailMessage,
    build_password_changed_email,
    build_password_reset_email,
    build_reactivation_email,
    build_verification_email,
)

logger = logging.getLogger(__name__)


class EmailService:
    """Delivers transactional authentication emails without ever leaking secrets to logs."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self.outbox: list[EmailMessage] = []

    def clear_outbox(self) -> None:
        self.outbox.clear()

    async def send(self, message: EmailMessage) -> None:
        backend = self._settings.EMAIL_BACKEND
        if backend == "memory":
            self.outbox.append(message)
            logger.info("Captured email in memory backend", extra={"to": message.to_email, "subject": message.subject})
            return

        if backend == "console":
            # Never log raw tokens in production; in dev console mode log metadata only unless DEBUG
            if self._settings.DEBUG and self._settings.ENVIRONMENT == "development":
                logger.info(
                    "Console email dispatched",
                    extra={"to": message.to_email, "subject": message.subject, "body": message.text_body},
                )
            else:
                logger.info(
                    "Console email dispatched",
                    extra={"to": message.to_email, "subject": message.subject},
                )
            return

        await asyncio.to_thread(self._send_smtp_sync, message)

    def _send_smtp_sync(self, message: EmailMessage) -> None:
        mime = MimeEmailMessage()
        mime["Subject"] = message.subject
        mime["From"] = f"{self._settings.EMAIL_FROM_NAME} <{self._settings.EMAIL_FROM_ADDRESS}>"
        mime["To"] = message.to_email
        mime.set_content(message.text_body)
        mime.add_alternative(message.html_body, subtype="html")

        smtp_cls = smtplib.SMTP_SSL if self._settings.SMTP_USE_SSL else smtplib.SMTP
        with smtp_cls(
            self._settings.SMTP_HOST,
            self._settings.SMTP_PORT,
            timeout=self._settings.SMTP_TIMEOUT_SECONDS,
        ) as smtp:
            if self._settings.SMTP_USE_TLS and not self._settings.SMTP_USE_SSL:
                smtp.starttls()
            if self._settings.SMTP_USERNAME and self._settings.SMTP_PASSWORD:
                smtp.login(self._settings.SMTP_USERNAME, self._settings.SMTP_PASSWORD)
            smtp.send_message(mime)

        logger.info("SMTP email sent", extra={"to": message.to_email, "subject": message.subject})

    async def send_safely(self, message: EmailMessage) -> None:
        """Send email in background tasks, logging failures without raising unhandled errors."""
        try:
            await self.send(message)
        except Exception:
            logger.exception(
                "Background email delivery failed",
                extra={"to": message.to_email, "subject": message.subject},
            )

    async def _dispatch(
        self,
        message: EmailMessage,
        background_tasks: BackgroundTasks | None = None,
    ) -> None:
        if background_tasks is not None:
            background_tasks.add_task(self.send_safely, message)
        else:
            await self.send(message)

    async def send_verification_email(
        self,
        *,
        to_email: str,
        name: str,
        token: str,
        background_tasks: BackgroundTasks | None = None,
    ) -> None:
        msg = build_verification_email(
            to_email=to_email,
            name=name,
            token=token,
            frontend_url=self._settings.FRONTEND_URL,
            expire_hours=self._settings.EMAIL_VERIFICATION_EXPIRE_HOURS,
        )
        await self._dispatch(msg, background_tasks)

    async def send_password_reset_email(
        self,
        *,
        to_email: str,
        name: str,
        token: str,
        background_tasks: BackgroundTasks | None = None,
    ) -> None:
        msg = build_password_reset_email(
            to_email=to_email,
            name=name,
            token=token,
            frontend_url=self._settings.FRONTEND_URL,
            expire_minutes=self._settings.PASSWORD_RESET_EXPIRE_MINUTES,
        )
        await self._dispatch(msg, background_tasks)

    async def send_password_changed_email(
        self,
        *,
        to_email: str,
        name: str,
        background_tasks: BackgroundTasks | None = None,
    ) -> None:
        msg = build_password_changed_email(to_email=to_email, name=name)
        await self._dispatch(msg, background_tasks)

    async def send_reactivation_email(
        self,
        *,
        to_email: str,
        name: str,
        token: str,
        background_tasks: BackgroundTasks | None = None,
    ) -> None:
        msg = build_reactivation_email(
            to_email=to_email,
            name=name,
            token=token,
            frontend_url=self._settings.FRONTEND_URL,
            expire_hours=self._settings.EMAIL_VERIFICATION_EXPIRE_HOURS,
        )
        await self._dispatch(msg, background_tasks)
