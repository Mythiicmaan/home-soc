"""M4: email alerts. SMTP is always mocked: tests never send anything."""

from __future__ import annotations

import logging
import smtplib
from datetime import timedelta
from functools import partial

from helpers import NOW, defender_event, task_event, write_events
from homesoc import config, notify
from homesoc.collectors import FixtureCollector
from homesoc.scan import run_scan

SECRET = "app-password-123"


class FakeSMTP:
    instances: list["FakeSMTP"] = []

    def __init__(self, host, port, timeout=None):
        self.host, self.port, self.timeout = host, port, timeout
        self.calls = []
        self.sent = []
        FakeSMTP.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def ehlo(self):
        self.calls.append("ehlo")

    def starttls(self, context=None):
        self.calls.append("starttls")

    def login(self, user, password):
        self.calls.append(("login", user, password))

    def send_message(self, msg):
        self.sent.append(msg)


class FailingSMTP(FakeSMTP):
    def login(self, user, password):
        raise smtplib.SMTPAuthenticationError(535, f"bad credentials for {password}".encode())


def configured(enabled=True):
    cfg = config.load_config()
    cfg["email"].update(enabled=enabled, sender="sender@example.com", recipient="me@example.com")
    config.save_config(cfg)
    return cfg


def mailer(smtp=FakeSMTP, password=SECRET):
    return partial(notify.send_scan_email, smtp_factory=smtp, get_password=lambda service, user: password)


def run(folder, now=NOW, mail=None):
    return run_scan(collector=FixtureCollector(folder), now=now, since=timedelta(hours=24), mailer=mail or mailer())


def setup_function():
    FakeSMTP.instances.clear()


def test_no_email_for_all_clear(tmp_path):
    configured()
    result = run(write_events(tmp_path / "fx", []))
    assert result.status_text == "All clear"
    assert FakeSMTP.instances == []
    assert result.email == "not needed (no new findings)"


def test_one_email_for_new_findings_with_subject(tmp_path):
    configured()
    result = run(write_events(tmp_path / "fx", [defender_event(1, "now-1h"), task_event(2, "now-1h")]))
    assert result.email == "sent"
    [smtp] = FakeSMTP.instances
    assert (smtp.host, smtp.port) == ("smtp.gmail.com", 587)
    assert smtp.calls[:3] == ["ehlo", "starttls", "ehlo"]
    assert smtp.calls[3] == ("login", "sender@example.com", SECRET)
    [msg] = smtp.sent
    assert msg["Subject"] == "HomeSOC: Action needed - 2 new findings"
    assert msg["To"] == "me@example.com"
    body = msg.get_content()
    assert "T1204.002" in body and "https://attack.mitre.org/techniques/T1204/002/" in body
    assert SECRET not in body


def test_review_subject_for_low_and_medium_only(tmp_path):
    configured()
    run(write_events(tmp_path / "fx", [task_event(1, "now-1h")]))
    [smtp] = FakeSMTP.instances
    assert smtp.sent[0]["Subject"] == "HomeSOC: Review - 1 new finding"


def test_email_off_in_settings(tmp_path):
    configured(enabled=False)
    result = run(write_events(tmp_path / "fx", [task_event(1, "now-1h")]))
    assert result.email == "off (Settings)"
    assert FakeSMTP.instances == []


def test_email_enabled_by_default():
    assert config.load_config()["email"]["enabled"] is True


def test_missing_sender_is_reported(tmp_path):
    result = run(write_events(tmp_path / "fx", [task_event(1, "now-1h")]))
    assert "set the sender and recipient" in result.email
    assert FakeSMTP.instances == []


def test_missing_keyring_entry_is_reported(tmp_path):
    configured()
    result = run(write_events(tmp_path / "fx", [task_event(1, "now-1h")]), mail=mailer(password=None))
    assert "no Credential Manager entry" in result.email
    assert "homeapps-smtp" in result.email
    assert FakeSMTP.instances == []


def test_keyring_lookup_uses_service_and_sender(tmp_path):
    configured()
    seen = []
    mail = partial(notify.send_scan_email, smtp_factory=FakeSMTP, get_password=lambda s, u: seen.append((s, u)) or SECRET)
    run(write_events(tmp_path / "fx", [task_event(1, "now-1h")]), mail=mail)
    assert seen == [("homeapps-smtp", "sender@example.com")]


def test_smtp_failure_never_leaks_password(tmp_path, caplog):
    configured()
    caplog.set_level(logging.DEBUG)
    result = run(write_events(tmp_path / "fx", [task_event(1, "now-1h")]), mail=mailer(smtp=FailingSMTP))
    assert result.email.startswith("failed: SMTPAuthenticationError")
    assert SECRET not in result.email
    assert SECRET not in caplog.text
    report = result.report_path.read_text(encoding="utf-8")
    assert SECRET not in report


def test_email_problem_never_breaks_the_scan(tmp_path):
    configured()

    def explode(result):
        raise RuntimeError("boom")

    result = run(write_events(tmp_path / "fx", [task_event(1, "now-1h")]), mail=explode)
    assert result.email == "failed: RuntimeError"
    assert result.status_text == "Review"


def test_baseline_scan_never_emails(tmp_path):
    configured()
    run_scan(collector=FixtureCollector(write_events(tmp_path / "fx", [defender_event(1, "now-1h")])), now=NOW, baseline=True, mailer=mailer())
    assert FakeSMTP.instances == []
