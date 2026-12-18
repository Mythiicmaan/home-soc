"""Email alerts, sent only when a scan creates new findings.

Settings come from the [email] section of config.toml. The SMTP password is
read from Windows Credential Manager with keyring.get_password(keyring_service,
sender) and is never logged, stored elsewhere, or shown.
"""

from __future__ import annotations

import logging
import smtplib
import ssl
from email.message import EmailMessage
from typing import TYPE_CHECKING, Any, Callable

from homesoc import config as config_mod
from homesoc.rules import technique_url
from homesoc.timeutil import local_text

if TYPE_CHECKING:
    from homesoc.scan import ScanResult

log = logging.getLogger(__name__)

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


def _default_get_password(service: str, user: str) -> str | None:
    import keyring

    return keyring.get_password(service, user)


def subject_for(new_findings: list) -> str:
    count = len(new_findings)
    headline = "Action needed" if any(f.severity == "high" for f in new_findings) else "Review"
    return f"HomeSOC: {headline} - {count} new finding{'s' if count != 1 else ''}"


def build_message(result: "ScanResult", sender: str, recipient: str) -> EmailMessage:
    findings = sorted(result.new_findings, key=lambda f: (SEVERITY_ORDER.get(f.severity, 3), f.last_time))
    lines = [
        f"HomeSOC found {len(findings)} new finding{'s' if len(findings) != 1 else ''} on this PC.",
        "",
        f"Status: {result.status_text}",
        f"Scan: #{result.scan_id}, {local_text(result.finished)}",
        "",
    ]
    for f in findings:
        lines.append(f"[{f.severity.upper()}] {f.title} ({f.technique_id})")
        when = local_text(f.last_time)
        lines.append(f"  When: {when} ({f.event_count} event{'s' if f.event_count != 1 else ''})")
        for key, value in f.key_fields.items():
            lines.append(f"  {key}: {value}")
        lines.append(f"  ATT&CK: {technique_url(f.technique_id)}")
        lines.append("")
    if result.report_path:
        lines.append(f"Report: {result.report_path.name}")
    lines.append("Open HomeSOC to review each finding, add it to the baseline, or dismiss it.")

    msg = EmailMessage()
    msg["Subject"] = subject_for(findings)
    msg["From"] = sender
    msg["To"] = recipient
    msg.set_content("\n".join(lines))
    return msg


def _scrub(text: str, secret: str | None) -> str:
    return text.replace(secret, "***") if secret else text


def send_scan_email(
    result: "ScanResult",
    cfg: dict[str, Any] | None = None,
    smtp_factory: Callable[..., Any] = smtplib.SMTP,
    get_password: Callable[[str, str], str | None] = _default_get_password,
) -> str:
    """Send the alert if needed. Returns a short outcome for the report and UI."""
    cfg = cfg or config_mod.load_config()
    email = cfg["email"]
    if not result.new_findings:
        return "not needed (no new findings)"
    if not email.get("enabled", True):
        return "off (Settings)"
    sender = str(email.get("sender") or "").strip()
    recipient = str(email.get("recipient") or "").strip()
    if not sender or not recipient:
        return "not sent: set the sender and recipient in Settings"
    service = str(email.get("keyring_service") or "homeapps-smtp")
    try:
        password = get_password(service, sender)
    except Exception as exc:  # keyring backends raise their own error types
        log.warning("Could not read Credential Manager: %s", type(exc).__name__)
        return f"not sent: could not read Credential Manager ({type(exc).__name__})"
    if not password:
        return f"not sent: no Credential Manager entry for service '{service}' and the sender address"

    message = build_message(result, sender, recipient)
    try:
        with smtp_factory(str(email.get("smtp_host")), int(email.get("smtp_port", 587)), timeout=30) as smtp:
            smtp.ehlo()
            smtp.starttls(context=ssl.create_default_context())
            smtp.ehlo()
            smtp.login(sender, password)
            smtp.send_message(message)
    except (smtplib.SMTPException, OSError) as exc:
        detail = _scrub(f"{type(exc).__name__}: {exc}", password)
        log.warning("Email failed: %s", detail)
        return f"failed: {detail}"
    log.info("Alert email sent (%d new findings)", len(result.new_findings))
    return "sent"
