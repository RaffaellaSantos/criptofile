"""Notificação por e-mail ao técnico responsável sobre eventos críticos.

Só registros de log *marcados* como alerta (``extra=alert("CÓDIGO")``) ou de
nível CRITICAL geram notificação. A marca é posta no código, nunca derivada do
texto da mensagem: mensagens carregam entradas do usuário (usernames tentados,
nomes de arquivo) e não podem forjar um alerta.

Os alertas são acumulados e enviados num único e-mail no ``flush()`` (ao fim
de cada comando e no encerramento do processo), para que uma verificação que
encontre vários registros adulterados não dispare uma rajada de mensagens.
Uma janela anti-repetição, persistida em disco, evita que ataques feitos em
várias execuções da CLI (força bruta) inundem a caixa do técnico.

Falhas de envio nunca interrompem a aplicação: viram um aviso no log.
"""

import json
import logging
import logging.handlers
import os
import smtplib
import socket
import ssl
import time
from datetime import UTC, datetime
from email.message import EmailMessage
from pathlib import Path

from app.core.config import data_dir, settings

logger = logging.getLogger(__name__)

ALERT_ATTR = "alert"
# Código usado para registros CRITICAL que não trazem marca própria.
CRITICAL_CODE = "CRITICAL"
STATE_FILE = ".alert_state.json"
SMTP_TIMEOUT = 10
# Limite de segurança do buffer; acima disso o e-mail sai antes do fim do comando.
BUFFER_CAPACITY = 50


def alert(code: str) -> dict:
    """Marca um registro de log como alerta: ``logger.error(..., extra=alert("X"))``."""
    return {ALERT_ATTR: code}


def alert_code(record: logging.LogRecord) -> str | None:
    """Código do alerta do registro, ou None se ele não deve ser notificado."""
    code = getattr(record, ALERT_ATTR, None)
    if code:
        return str(code)
    if record.levelno >= logging.CRITICAL:
        return CRITICAL_CODE
    return None


def is_configured() -> bool:
    """A notificação só é ativada com servidor SMTP e destinatário definidos."""
    return bool(settings.SMTP_HOST and _recipients())


def _recipients() -> list[str]:
    raw = settings.ALERT_EMAIL_TO or ""
    return [addr.strip() for addr in raw.split(",") if addr.strip()]


def _sender() -> str:
    return (
        settings.ALERT_EMAIL_FROM
        or settings.SMTP_USER
        or f"criptofile@{socket.gethostname()}"
    )


def _send(message: EmailMessage) -> None:
    """Entrega a mensagem pelo SMTP configurado (exceções propagam)."""
    message["From"] = _sender()
    message["To"] = ", ".join(_recipients())
    context = ssl.create_default_context()
    if settings.SMTP_SSL:
        smtp = smtplib.SMTP_SSL(
            settings.SMTP_HOST,
            settings.SMTP_PORT,
            timeout=SMTP_TIMEOUT,
            context=context,
        )
    else:
        smtp = smtplib.SMTP(
            settings.SMTP_HOST, settings.SMTP_PORT, timeout=SMTP_TIMEOUT
        )
    with smtp:
        if not settings.SMTP_SSL and settings.SMTP_STARTTLS:
            smtp.starttls(context=context)
        if settings.SMTP_USER and settings.SMTP_PASSWORD:
            smtp.login(settings.SMTP_USER, settings.SMTP_PASSWORD)
        smtp.send_message(message)


def send_test_email(requested_by: str | None = None) -> None:
    """Envia uma mensagem de teste ao técnico (exceções propagam ao chamador)."""
    if not is_configured():
        raise RuntimeError(
            "Notificação não configurada: defina SMTP_HOST e ALERT_EMAIL_TO no .env."
        )
    host = socket.gethostname()
    message = EmailMessage()
    message["Subject"] = f"[criptofile] Teste de notificação em {host}"
    body = [
        "Esta é uma mensagem de teste do criptofile.",
        "Se você a recebeu, as notificações de segurança estão funcionando.",
        "",
        f"Host: {host}",
        f"Data/hora (UTC): {datetime.now(UTC):%Y-%m-%d %H:%M:%S}",
    ]
    if requested_by:
        body.append(f"Solicitado por: {_clean(requested_by)}")
    message.set_content("\n".join(body))
    _send(message)


def flush_alerts() -> None:
    """Envia os alertas acumulados pelos handlers de e-mail do logger raiz."""
    for handler in logging.getLogger().handlers:
        if isinstance(handler, EmailAlertHandler):
            handler.flush()


def _clean(text: str) -> str:
    # Importação tardia: logging_config importa este módulo.
    from app.core.logging_config import _escape_control_chars

    return _escape_control_chars(text)


class EmailAlertHandler(logging.handlers.BufferingHandler):
    """Acumula registros de alerta e os envia num único e-mail no ``flush()``."""

    def __init__(
        self,
        capacity: int = BUFFER_CAPACITY,
        state_file: str | os.PathLike | None = None,
        cooldown: int | None = None,
    ):
        super().__init__(capacity)
        self._state_file = Path(state_file) if state_file else data_dir() / STATE_FILE
        self._cooldown = (
            settings.ALERT_COOLDOWN_SECONDS if cooldown is None else cooldown
        )

    def emit(self, record: logging.LogRecord) -> None:
        if alert_code(record) is None:
            return
        super().emit(record)

    def flush(self) -> None:
        self.acquire()
        try:
            records, self.buffer = self.buffer, []
        finally:
            self.release()
        if not records:
            return
        try:
            self._deliver(records)
        except Exception as err:  # noqa: BLE001 - notificar nunca derruba a CLI
            # Sem marca de alerta: o aviso não volta para este handler.
            logger.warning(
                "ALERT_SEND_FAIL: não foi possível notificar o técnico (%s: %s).",
                type(err).__name__,
                err,
            )

    def close(self) -> None:
        try:
            self.flush()
        finally:
            logging.Handler.close(self)

    # ------------------------------------------------------------------ #
    def _deliver(self, records: list[logging.LogRecord]) -> None:
        now = time.time()
        state = self._load_state()
        fresh, suppressed = [], 0
        for record in records:
            code = alert_code(record)
            if self._cooldown > 0 and now - state.get(code, 0) < self._cooldown:
                suppressed += 1
            else:
                fresh.append(record)
        if not fresh:
            return

        _send(self._build_message(fresh, suppressed))

        for record in fresh:
            state[alert_code(record)] = now
        self._save_state(state)

    def _build_message(
        self, records: list[logging.LogRecord], suppressed: int
    ) -> EmailMessage:
        host = socket.gethostname()
        codes = sorted({alert_code(r) for r in records})
        message = EmailMessage()
        message["Subject"] = (
            f"[criptofile] {len(records)} alerta(s) em {host}: {', '.join(codes)}"
        )
        lines = [
            "O criptofile registrou eventos que exigem atenção do técnico responsável.",
            f"Host: {host}",
            "",
        ]
        for record in records:
            when = datetime.fromtimestamp(record.created, UTC)
            lines += [
                f"[{when:%Y-%m-%d %H:%M:%S} UTC] {record.levelname} {alert_code(record)}",
                f"  {_clean(record.getMessage())}",
            ]
            if record.exc_info:
                trace = logging.Formatter().formatException(record.exc_info)
                lines += ["  " + line for line in _clean(trace).splitlines()]
            lines.append("")
        if suppressed:
            lines.append(
                f"{suppressed} alerta(s) repetido(s) omitido(s) (janela de "
                f"{self._cooldown}s); veja o app.log e o audit-report."
            )
        lines.append("Detalhes completos: app.log e `criptofile audit-report`.")
        message.set_content("\n".join(lines))
        return message

    def _load_state(self) -> dict[str, float]:
        try:
            data = json.loads(self._state_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        if not isinstance(data, dict):
            return {}
        return {str(k): float(v) for k, v in data.items() if isinstance(v, int | float)}

    def _save_state(self, state: dict[str, float]) -> None:
        try:
            tmp = self._state_file.with_suffix(".tmp")
            tmp.write_text(json.dumps(state), encoding="utf-8")
            os.replace(tmp, self._state_file)
        except OSError as err:
            logger.warning(
                "ALERT_STATE: não foi possível gravar '%s': %s", self._state_file, err
            )
