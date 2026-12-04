"""Testes da notificação por e-mail ao técnico (app.core.notifier).

O SMTP é substituído por um falso que guarda as mensagens enviadas.
"""

import logging
import smtplib
import sys
from typing import ClassVar

import pytest

from app.core import logging_config, notifier
from app.core.config import settings
from app.core.notifier import EmailAlertHandler, alert


class FakeSMTP:
    """Substituto de smtplib.SMTP: registra conexões e mensagens."""

    sent: ClassVar[list] = []
    instances: ClassVar[list] = []
    fail_with: ClassVar[Exception | None] = None

    def __init__(self, host, port, timeout=None, **kwargs):
        if FakeSMTP.fail_with is not None:
            raise FakeSMTP.fail_with
        self.host, self.port, self.timeout = host, port, timeout
        self.started_tls = False
        self.logged_in = None
        FakeSMTP.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def starttls(self, context=None):
        self.started_tls = True

    def login(self, user, password):
        self.logged_in = (user, password)

    def send_message(self, message):
        FakeSMTP.sent.append(message)


@pytest.fixture
def smtp(monkeypatch):
    FakeSMTP.sent = []
    FakeSMTP.instances = []
    FakeSMTP.fail_with = None
    monkeypatch.setattr(notifier.smtplib, "SMTP", FakeSMTP)
    monkeypatch.setattr(settings, "SMTP_HOST", "smtp.exemplo.test")
    monkeypatch.setattr(settings, "SMTP_PORT", 587)
    monkeypatch.setattr(settings, "SMTP_USER", "alertas@exemplo.test")
    monkeypatch.setattr(settings, "SMTP_PASSWORD", "segredo")
    monkeypatch.setattr(settings, "SMTP_STARTTLS", True)
    monkeypatch.setattr(settings, "SMTP_SSL", False)
    monkeypatch.setattr(
        settings, "ALERT_EMAIL_TO", "tecnico@exemplo.test, plantao@exemplo.test"
    )
    monkeypatch.setattr(settings, "ALERT_EMAIL_FROM", None)
    return FakeSMTP


@pytest.fixture
def make_logger(tmp_path):
    """Cria um logger isolado com um EmailAlertHandler; devolve (logger, handler)."""
    created = []

    def make(cooldown: int = 0):
        handler = EmailAlertHandler(
            state_file=tmp_path / "alert_state.json", cooldown=cooldown
        )
        log = logging.getLogger(f"teste.notifier.{len(created)}")
        log.setLevel(logging.DEBUG)
        log.propagate = False
        log.addHandler(handler)
        created.append((log, handler))
        return log, handler

    yield make
    for log, handler in created:
        log.removeHandler(handler)
        handler.buffer = []
        handler.close()


def test_alert_is_buffered_and_sent_on_flush(smtp, make_logger):
    log, handler = make_logger()
    log.error(
        "SECURITY ALERT: força bruta em '%s'.", "bob", extra=alert("SECURITY_ALERT")
    )
    assert smtp.sent == []  # nada sai antes do flush

    handler.flush()

    assert len(smtp.sent) == 1
    msg = smtp.sent[0]
    assert msg["To"] == "tecnico@exemplo.test, plantao@exemplo.test"
    assert msg["From"] == "alertas@exemplo.test"
    assert "SECURITY_ALERT" in msg["Subject"]
    body = msg.get_content()
    assert "força bruta em 'bob'" in body
    conn = smtp.instances[0]
    assert conn.started_tls and conn.logged_in == ("alertas@exemplo.test", "segredo")
    assert conn.timeout == notifier.SMTP_TIMEOUT


def test_several_alerts_become_a_single_email(smtp, make_logger):
    log, handler = make_logger()
    for i in range(5):
        log.error("AUDIT_TAMPER: evento %d adulterado.", i, extra=alert("AUDIT_TAMPER"))
    log.warning("KEK_FAIL: chave inválida.", extra=alert("KEK_FAIL"))
    handler.flush()

    assert len(smtp.sent) == 1
    assert "6 alerta(s)" in smtp.sent[0]["Subject"]
    assert "AUDIT_TAMPER, KEK_FAIL" in smtp.sent[0]["Subject"]


def test_unmarked_error_is_not_notified(smtp, make_logger):
    log, handler = make_logger()
    log.error("Usuário ou senha inválidos.")
    log.warning("USER_LIST FAIL: acesso negado.")
    handler.flush()
    assert smtp.sent == []


def test_critical_without_mark_is_notified_with_traceback(smtp, make_logger):
    log, handler = make_logger()
    try:
        raise RuntimeError("falha inesperada")
    except RuntimeError:
        log.critical("erro grave", exc_info=sys.exc_info())
    handler.flush()

    assert len(smtp.sent) == 1
    body = smtp.sent[0].get_content()
    assert notifier.CRITICAL_CODE in body
    assert "RuntimeError: falha inesperada" in body


def test_send_failure_does_not_raise_and_is_logged(smtp, make_logger, caplog):
    smtp.fail_with = smtplib.SMTPConnectError(421, "indisponível")
    log, handler = make_logger()
    log.error("LOGIN BLOCKED", extra=alert("LOGIN_BLOCKED"))

    handler.flush()  # não propaga

    warnings = [r for r in caplog.records if "ALERT_SEND_FAIL" in r.getMessage()]
    assert warnings and not getattr(warnings[0], "alert", None)


def test_cooldown_suppresses_repeated_alert_across_handlers(smtp, make_logger):
    """A janela vale entre processos: o estado fica em disco."""
    log, handler = make_logger(cooldown=300)
    log.error("SECURITY ALERT 1", extra=alert("SECURITY_ALERT"))
    handler.flush()

    log2, handler2 = make_logger(cooldown=300)  # novo "processo", mesmo arquivo
    log2.error("SECURITY ALERT 2", extra=alert("SECURITY_ALERT"))
    log2.error("INTEGRITY_FAIL", extra=alert("INTEGRITY_FAIL"))
    handler2.flush()

    assert len(smtp.sent) == 2
    second = smtp.sent[1].get_content()
    assert "INTEGRITY_FAIL" in second
    assert "SECURITY ALERT 2" not in second
    assert "1 alerta(s) repetido(s) omitido(s)" in second


def test_cooldown_zero_always_sends(smtp, make_logger):
    log, handler = make_logger(cooldown=0)
    for _ in range(2):
        log.error("SECURITY ALERT", extra=alert("SECURITY_ALERT"))
        handler.flush()
    assert len(smtp.sent) == 2


def test_control_characters_are_escaped_in_email(smtp, make_logger):
    log, handler = make_logger()
    log.error("LOGIN BLOCKED: '%s'", "bob\x1b[2J\x07", extra=alert("LOGIN_BLOCKED"))
    handler.flush()
    body = smtp.sent[0].get_content()
    assert "\x1b" not in body and "\x07" not in body
    assert "\\x1b[2J" in body


def test_close_flushes_pending_alerts(smtp, tmp_path):
    handler = EmailAlertHandler(state_file=tmp_path / "s.json", cooldown=0)
    handler.handle(
        logging.makeLogRecord(
            {
                "msg": "AUDIT_GAP",
                "levelno": logging.ERROR,
                "levelname": "ERROR",
                "alert": "AUDIT_GAP",
            }
        )
    )
    handler.close()
    assert len(smtp.sent) == 1


def test_send_test_email(smtp):
    notifier.send_test_email(requested_by="admin")
    assert len(smtp.sent) == 1
    assert "Teste de notificação" in smtp.sent[0]["Subject"]
    assert "Solicitado por: admin" in smtp.sent[0].get_content()


def test_send_test_email_requires_configuration(monkeypatch):
    monkeypatch.setattr(settings, "SMTP_HOST", None)
    with pytest.raises(RuntimeError, match="SMTP_HOST"):
        notifier.send_test_email()


# TLS direto (SMTP_SSL, porta 465) e credenciais opcionais ----------------- #
@pytest.fixture
def smtp_ssl(monkeypatch, smtp):
    sent_fake = smtp

    class FakeSMTPSSL:
        def __init__(self, host, port, timeout=None, context=None):
            sent_fake.instances.append(self)
            self.host = host

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def send_message(self, message):
            sent_fake.sent.append(message)

    monkeypatch.setattr(settings, "SMTP_SSL", True)
    monkeypatch.setattr(settings, "SMTP_USER", None)
    monkeypatch.setattr(settings, "SMTP_PASSWORD", None)
    monkeypatch.setattr(notifier.smtplib, "SMTP_SSL", FakeSMTPSSL)
    return sent_fake


def test_ssl_mode_skips_starttls_and_login(smtp_ssl):
    notifier.send_test_email(requested_by="admin")

    conn = smtp_ssl.instances[0]
    assert conn.host == "smtp.exemplo.test"
    assert len(smtp_ssl.sent) == 1


def test_sender_falls_back_to_hostname(smtp, monkeypatch):
    monkeypatch.setattr(settings, "ALERT_EMAIL_FROM", None)
    monkeypatch.setattr(settings, "SMTP_USER", None)
    monkeypatch.setattr(notifier.socket, "gethostname", lambda: "host.test")
    assert notifier._sender() == "criptofile@host.test"


def test_sender_prefers_alert_email_from(smtp, monkeypatch):
    monkeypatch.setattr(settings, "ALERT_EMAIL_FROM", "cripto@org.test")
    assert notifier._sender() == "cripto@org.test"


def test_recipients_ignore_empty_entries(smtp, monkeypatch):
    monkeypatch.setattr(
        settings, "ALERT_EMAIL_TO", " a@x.test , , b@x.test,  "
    )
    assert notifier._recipients() == ["a@x.test", "b@x.test"]


def test_is_configured_requires_host_and_recipients(smtp, monkeypatch):
    assert notifier.is_configured()
    monkeypatch.setattr(settings, "ALERT_EMAIL_TO", None)
    assert not notifier.is_configured()
    monkeypatch.setattr(settings, "ALERT_EMAIL_TO", "a@x.test")
    monkeypatch.setattr(settings, "SMTP_HOST", None)
    assert not notifier.is_configured()


@pytest.fixture
def restore_root_logging(monkeypatch, tmp_path):
    """setup_logging() reconfigura o logger raiz: restaura-o após o teste."""
    monkeypatch.setattr(settings, "CRIPTOFILE_HOME", str(tmp_path))
    root = logging.getLogger()
    saved_handlers, saved_level = root.handlers[:], root.level
    yield root
    for handler in root.handlers:
        if handler not in saved_handlers:
            handler.close()
    root.handlers[:] = saved_handlers
    root.setLevel(saved_level)


def test_setup_logging_without_smtp_does_not_install_handler(
    monkeypatch, restore_root_logging
):
    monkeypatch.setattr(settings, "SMTP_HOST", None)
    logging_config.setup_logging()
    assert not any(
        isinstance(h, EmailAlertHandler) for h in restore_root_logging.handlers
    )


def test_setup_logging_with_smtp_installs_handler(smtp, restore_root_logging):
    logging_config.setup_logging()
    assert any(isinstance(h, EmailAlertHandler) for h in restore_root_logging.handlers)


def test_console_does_not_show_traceback():
    try:
        raise RuntimeError("detalhe interno")
    except RuntimeError:
        record = logging.LogRecord(
            "t", logging.CRITICAL, __file__, 1, "UNEXPECTED_ERROR", None, sys.exc_info()
        )
    out = logging_config.ColorFormatter().format(record)
    assert "detalhe interno" not in out
    assert "app.log" in out


# Estado do cooldown persiste até quando não dá para ler/gravar -------------- #

@pytest.mark.parametrize(
    ("conteudo",),
    [
        pytest.param("não é json", id="json-corrompido"),
        pytest.param('["1", "2"]', id="json-nao-dicionario"),
    ],
)
def test_corrupt_cooldown_state_starts_fresh(smtp, make_logger, tmp_path, conteudo):
    """O state do cooldown ilegível (JSON corrompido ou non-dict) é ignorado e
    o alerta sai normalmente."""
    tmp_path.joinpath("alert_state.json").write_text(conteudo, encoding="utf-8")
    log, handler = make_logger()

    log.error("SECURITY ALERT: x", extra=alert("SECURITY_ALERT"))
    handler.flush()

    assert len(smtp.sent) == 1
    assert "SECURITY_ALERT" in smtp.sent[0]["Subject"]


def test_cooldown_suppressing_everything_sends_nothing(smtp, make_logger, tmp_path):
    """Todos os alertas dentro da janela do cooldown: nenhum e-mail sai."""
    state = tmp_path / "alert_state.json"
    log, handler = make_logger(cooldown=600)
    log.error("SECURITY ALERT 1", extra=alert("SECURITY_ALERT"))
    handler.flush()
    assert len(smtp.sent) == 1

    log2, handler2 = make_logger(cooldown=600)  # novo "processo", mesmo state
    log2.error("SECURITY ALERT 2", extra=alert("SECURITY_ALERT"))
    handler2.flush()
    assert len(smtp.sent) == 1  # nada de novo foi enviado

    # A partir de agora a janela passou... simulada por state sem cooldown:
    state.unlink(missing_ok=True)
    log3, handler3 = make_logger(cooldown=600)
    log3.error("SECURITY ALERT 3", extra=alert("SECURITY_ALERT"))
    handler3.flush()
    assert len(smtp.sent) == 2


def test_unwritable_cooldown_state_logs_warning_and_sends(smtp, make_logger, tmp_path, caplog):
    """Não conseguir gravar o state (diretório sem permissão) não impede o
    envio do alerta; o problema vira aviso `ALERT_STATE`."""
    import os

    log, handler = make_logger(cooldown=60)

    try:
        os.chmod(tmp_path, 0o500)
        log.error("SECURITY ALERT: invasão", extra=alert("SECURITY_ALERT"))
        handler.flush()
    finally:
        os.chmod(tmp_path, 0o700)

    assert len(smtp.sent) == 1
    assert any(
        getattr(r, "alert", None) is None and "ALERT_STATE" in r.getMessage()
        for r in caplog.records
    )


def test_flush_alerts_from_root_logger(smtp, tmp_path):
    """`flush_alerts()` varre os handlers do logger raiz installed pelo
    setup_logging e envia o que estiver bufferizado."""
    import os

    handler = EmailAlertHandler(state_file=tmp_path / "state.json", cooldown=0)
    raiz = logging.getLogger()
    raiz.addHandler(handler)
    raiz.setLevel(logging.DEBUG)
    try:
        logging.getLogger("teste.raiz").error(
            "SECURITY ALERT: bufferizado", extra=alert("SECURITY_ALERT")
        )
        assert smtp.sent == []

        notifier.flush_alerts()
    finally:
        raiz.removeHandler(handler)
        handler.buffer = []
        handler.close()

    assert len(smtp.sent) == 1
