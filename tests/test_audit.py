import os
from datetime import UTC, datetime, timedelta

os.environ["DATABASE_URL"] = "sqlite://"

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core import security
from app.core.database import Base
from app.exceptions.audit_exceptions import AuditError
from app.exceptions.iam_exceptions import AuthenticationError
from app.model.audit_log_model import AuditAction, AuditLog, AuditStatus
from app.service import AuditService, IAMService
from app.service.audit_service import AUDIT_GENESIS, AUDIT_TRUNCATED

ADMIN_PW = "Admin12345"
TEST_HMAC_KEY = bytes(range(32))


def _alerts(caplog) -> set[str]:
    """Códigos de alerta (notificação ao técnico) presentes nos logs capturados."""
    return {r.alert for r in caplog.records if getattr(r, "alert", None)}


@pytest.fixture
def factory():
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    yield sessionmaker(bind=engine)
    engine.dispose()


@pytest.fixture
def audit(factory, tmp_path):
    return AuditService(
        factory, hmac_key=TEST_HMAC_KEY, key_file=str(tmp_path / ".audit_key")
    )


@pytest.fixture
def iam(factory, audit, monkeypatch):
    # Parâmetros reduzidos apenas para acelerar os testes.
    monkeypatch.setattr(security, "TIME_COST", 1)
    monkeypatch.setattr(security, "MEMORY_COST", 8)
    monkeypatch.setattr(security, "PARALLELISM", 1)
    svc = IAMService(factory, audit_service=audit)
    svc.bootstrap_admin("admin", ADMIN_PW)
    return svc


def _events(factory):
    with factory() as db:
        return db.scalars(select(AuditLog)).all()


def _event_by_action(factory, action: str):
    """Retorna o único evento de uma ação no banco (ignora USER_CREATE do bootstrap)."""
    events = [e for e in _events(factory) if e.action_type == action]
    assert len(events) == 1
    return events[0]


# Registro de eventos ------------------------------------------------------ #
def test_record_persists_signed_event(audit, factory):
    ts = datetime.now(UTC)
    audit.record(
        AuditAction.FILE_ENCRYPT,
        username="alice",
        resource_id="doc.pdf",
        timestamp=ts,
        details={"path": "/tmp/doc.pdf"},
    )
    (event,) = _events(factory)

    assert event.action_type == "FILE_ENCRYPT"
    assert event.username == "alice"
    assert event.resource_id == "doc.pdf"
    assert event.status == "SUCCESS"
    # SQLite devolve datetime sem timezone; compara em UTC.
    assert event.timestamp.replace(tzinfo=UTC) == ts
    assert event.details == '{"path": "/tmp/doc.pdf"}'
    # Assinatura HMAC-SHA256 em hex (64 caracteres) + origem registrada.
    assert len(event.signature_hmac) == 64
    assert event.ip_address == "127.0.0.1" and event.hostname


def test_failed_login_of_unknown_user_records_fail_without_user_id(iam, factory):
    with pytest.raises(AuthenticationError):
        iam.authenticate("ghost", "Senha12345")

    event = _event_by_action(factory, "LOGIN")
    assert event.action_type == "LOGIN" and event.status == "FAIL"
    assert event.username == "ghost" and event.user_id is None


def test_login_success_and_logout_are_recorded(iam, factory):
    session = iam.authenticate("admin", ADMIN_PW)
    iam.logout(session)

    login = _event_by_action(factory, "LOGIN")
    logout = _event_by_action(factory, "LOGOUT")
    assert login.status == "SUCCESS" and login.username == "admin"
    assert logout.action_type == "LOGOUT"


# Verificação de integridade ------------------------------------------------ #
def test_verify_integrity_passes_on_untouched_log(audit, iam):
    iam.authenticate("admin", ADMIN_PW)
    with pytest.raises(AuthenticationError):
        iam.authenticate("nobody", ADMIN_PW)  # falha também é registrada

    assert audit.verify_integrity() == []


def test_verify_integrity_detects_tampering(audit, factory, caplog):
    audit.record(AuditAction.LOGIN, username="alice")
    audit.record(AuditAction.LOGOUT, username="alice")

    # Adulteração: muda o status de um evento direto no banco.
    with factory() as db:
        event = db.scalar(select(AuditLog).where(AuditLog.action_type == "LOGOUT"))
        event.status = AuditStatus.FAIL
        db.commit()

    forged = audit.verify_integrity()
    assert len(forged) == 1 and forged != []
    assert "AUDIT_TAMPER" in _alerts(caplog)


def test_verify_integrity_detects_deletion_timestamp_change(audit, factory):
    audit.record(AuditAction.USER_CREATE, username="bob")

    # Adulteração: recua o timestamp para apagar a trilha do momento real.
    with factory() as db:
        event = db.scalars(select(AuditLog)).first()
        event.timestamp -= timedelta(hours=1)
        db.commit()

    assert audit.verify_integrity() != []


def test_foreign_key_fails_verification(audit, factory, tmp_path):
    audit.record(AuditAction.USER_CREATE, username="bob")
    # Mesmo registro visto por outro serviço com chave diferente: a assinatura
    # não confere, provando que a chave realmente participa do HMAC.
    other = AuditService(
        factory, hmac_key=bytes(32), key_file=str(tmp_path / ".audit_key2")
    )
    assert other.verify_integrity() != []


def test_invalid_env_key_raises_audit_error(factory, monkeypatch, tmp_path):
    from app.core.config import settings

    monkeypatch.setattr(settings, "AUDIT_HMAC_KEY", "zzzz")
    with pytest.raises(AuditError):
        AuditService(factory, key_file=str(tmp_path / ".audit_key3"))


def test_key_file_is_created_and_reused(factory, monkeypatch, tmp_path):
    from app.core.config import settings

    monkeypatch.setattr(settings, "AUDIT_HMAC_KEY", None)
    key_file = tmp_path / ".audit_key"
    first = AuditService(factory, key_file=str(key_file))
    first.record(AuditAction.LOGIN, username="admin")

    # Um novo processo relê a mesma chave e valida os eventos já assinados.
    second = AuditService(factory, key_file=str(key_file))
    assert len(bytes.fromhex(key_file.read_text())) == 32
    assert second.verify_integrity() == []


@pytest.mark.parametrize(
    "content", ["nao-e-hex", "abcd"], ids=["hex-invalido", "tamanho-errado"]
)
def test_corrupted_key_file_raises_audit_error(factory, monkeypatch, tmp_path, content):
    from app.core.config import settings

    monkeypatch.setattr(settings, "AUDIT_HMAC_KEY", None)
    key_file = tmp_path / ".audit_key"
    key_file.write_text(content)
    with pytest.raises(AuditError, match="corrompido|bytes"):
        AuditService(factory, key_file=str(key_file))


# Encadeamento dos eventos (detecção de remoção) --------------------------- #
def _chain(factory) -> list[AuditLog]:
    """Eventos na ordem da cadeia, seguindo prev_hmac a partir da gênese."""
    by_prev = {e.prev_hmac: e for e in _events(factory)}
    chain, link = [], AUDIT_GENESIS
    while link in by_prev:
        chain.append(by_prev[link])
        link = chain[-1].signature_hmac
    return chain


def test_events_form_a_signed_chain(audit, factory):
    for name in ("a", "b", "c"):
        audit.record(AuditAction.LOGIN, username=name)

    chain = _chain(factory)
    assert [e.username for e in chain] == ["a", "b", "c"]
    assert chain[0].prev_hmac == AUDIT_GENESIS
    assert chain[1].prev_hmac == chain[0].signature_hmac
    assert audit.verify_integrity() == []


def test_chain_follows_insertion_not_timestamp(audit, factory):
    """Eventos com timestamp retroativo (ex.: testes de janela) seguem encadeados."""
    audit.record(AuditAction.LOGIN, username="a")
    audit.record(
        AuditAction.LOGIN,
        username="b",
        timestamp=datetime.now(UTC) - timedelta(hours=1),
    )
    assert [e.username for e in _chain(factory)] == ["a", "b"]
    assert audit.verify_integrity() == []


def test_deleting_a_middle_event_is_detected(audit, factory, caplog):
    for name in ("a", "b", "c"):
        audit.record(AuditAction.LOGIN, username=name)
    with factory() as db:
        db.delete(db.scalar(select(AuditLog).where(AuditLog.username == "b")))
        db.commit()
        successor = db.scalar(select(AuditLog).where(AuditLog.username == "c")).event_id

    assert audit.verify_integrity() == [successor]
    assert "AUDIT_GAP" in _alerts(caplog)


def test_relinking_around_a_deleted_event_is_detected(audit, factory):
    """Religar a cadeia sem a chave invalida a assinatura do evento alterado."""
    for name in ("a", "b", "c"):
        audit.record(AuditAction.LOGIN, username=name)
    with factory() as db:
        a = db.scalar(select(AuditLog).where(AuditLog.username == "a"))
        b = db.scalar(select(AuditLog).where(AuditLog.username == "b"))
        c = db.scalar(select(AuditLog).where(AuditLog.username == "c"))
        db.delete(b)
        db.flush()
        c.prev_hmac = a.signature_hmac
        db.commit()
        relinked = c.event_id

    assert audit.verify_integrity() == [relinked]


def test_deleting_the_newest_events_is_detected(audit, factory, caplog):
    """A ponta não tem sucessor, mas está registrada fora do banco (.head)."""
    for name in ("a", "b", "c"):
        audit.record(AuditAction.LOGIN, username=name)
    with factory() as db:
        for name in ("b", "c"):
            db.delete(db.scalar(select(AuditLog).where(AuditLog.username == name)))
        db.commit()
    assert audit.verify_integrity() == [AUDIT_TRUNCATED]
    assert "AUDIT_TRUNCATED" in _alerts(caplog)


def test_truncation_alarm_survives_new_events(audit, factory):
    """Eventos gravados depois do truncamento não apagam a evidência."""
    for name in ("a", "b"):
        audit.record(AuditAction.LOGIN, username=name)
    with factory() as db:
        db.delete(db.scalar(select(AuditLog).where(AuditLog.username == "b")))
        db.commit()

    audit.record(AuditAction.LOGIN, username="depois")
    audit.record(AuditAction.LOGOUT, username="depois")

    assert AUDIT_TRUNCATED in audit.verify_integrity()


def test_head_file_tracks_latest_signature(audit, factory, tmp_path):
    audit.record(AuditAction.LOGIN, username="a")
    audit.record(AuditAction.LOGIN, username="b")
    signature, mac = (tmp_path / ".audit_key.head").read_text().split()
    assert signature == _chain(factory)[-1].signature_hmac
    assert len(mac) == 64
    assert list(tmp_path.glob(".audit_head-*")) == []  # nenhum temporário restante


@pytest.mark.parametrize(
    "content",
    ["lixo", "0" * 64 + " " + "f" * 64],
    ids=["formato-invalido", "mac-forjado"],
)
def test_forged_head_file_is_detected(audit, factory, tmp_path, content):
    audit.record(AuditAction.LOGIN, username="a")
    (tmp_path / ".audit_key.head").write_text(content)
    assert audit.verify_integrity() == [AUDIT_TRUNCATED]


def test_missing_head_file_is_not_an_alarm(audit, factory, tmp_path):
    """Logs anteriores ao registro da ponta (ou sem o arquivo) seguem verificáveis."""
    audit.record(AuditAction.LOGIN, username="a")
    (tmp_path / ".audit_key.head").unlink()
    assert audit.verify_integrity() == []


def test_head_write_failure_does_not_lose_event(factory, tmp_path, caplog):
    audit = AuditService(
        factory,
        hmac_key=TEST_HMAC_KEY,
        key_file=str(tmp_path / ".audit_key"),
        head_file=str(tmp_path / "pasta-inexistente" / "head"),
    )
    audit.record(AuditAction.LOGIN, username="a")
    assert [e.username for e in _events(factory)] == ["a"]
    assert "AUDIT_HEAD" in caplog.text


def test_default_key_file_lives_in_data_dir(factory, monkeypatch, tmp_path):
    """Sem caminho explícito, a chave fica em CRIPTOFILE_HOME, não na pasta atual."""
    from app.core.config import settings

    monkeypatch.setattr(settings, "AUDIT_HMAC_KEY", None)
    monkeypatch.setattr(settings, "CRIPTOFILE_HOME", str(tmp_path / "dados"))
    monkeypatch.chdir(tmp_path)
    AuditService(factory).record(AuditAction.LOGIN, username="a")

    assert (tmp_path / "dados" / ".audit_key").exists()
    assert (tmp_path / "dados" / ".audit_key.head").exists()
    assert not (tmp_path / ".audit_key").exists()


def test_legacy_unchained_events_still_verify(audit, factory):
    """Registros gravados antes do encadeamento (prev_hmac nulo) seguem válidos."""
    legacy = AuditLog(
        event_id="legado-1",
        timestamp=datetime.now(UTC),
        username="antigo",
        action_type="LOGIN",
        status="SUCCESS",
        signature_hmac="",
    )
    legacy.signature_hmac = audit._sign(legacy)
    with factory() as db:
        db.add(legacy)
        db.commit()
    audit.record(AuditAction.LOGIN, username="novo")

    assert audit.verify_integrity() == []
    assert _chain(factory)[0].username == "novo"


def test_concurrent_append_retries_on_new_head(audit, factory, monkeypatch):
    """Duas gravações na mesma ponta: a UNIQUE de prev_hmac rejeita uma, que
    é refeita na ponta nova (a cadeia nunca bifurca)."""
    audit.record(AuditAction.LOGIN, username="a")
    real_head = AuditService._chain_head
    stale = iter([AUDIT_GENESIS])  # primeira tentativa usa uma ponta já ocupada

    monkeypatch.setattr(
        AuditService,
        "_chain_head",
        staticmethod(lambda db: next(stale, None) or real_head(db)),
    )
    audit.record(AuditAction.LOGIN, username="b")

    assert [e.username for e in _chain(factory)] == ["a", "b"]
    assert audit.verify_integrity() == []


def test_append_gives_up_after_repeated_conflicts(audit, factory, monkeypatch):
    audit.record(AuditAction.LOGIN, username="a")
    monkeypatch.setattr(
        AuditService, "_chain_head", staticmethod(lambda db: AUDIT_GENESIS)
    )
    with pytest.raises(AuditError, match="encadear"):
        audit.record(AuditAction.LOGIN, username="b")


# Falhas na resolução da chave do log (AUDIT_HMAC_KEY / key file) ------------ #

def test_env_key_with_wrong_byte_length_raises_audit_error(factory, monkeypatch, tmp_path):
    """AUDIT_HMAC_KEY válido como hex, mas com tamanho diferente de 32 bytes:
    rejeitada com mensagem explícita (evita chave truncada silenciosamente)."""
    from app.core.config import settings

    monkeypatch.setattr(settings, "AUDIT_HMAC_KEY", "00" * 10)
    with pytest.raises(AuditError, match="exatamente 32 bytes"):
        AuditService(factory, key_file=str(tmp_path / ".audit_key_len"))


def test_key_file_created_by_concurrent_process_is_reused(factory, monkeypatch, tmp_path):
    """Outro processo cria o key file entre o `exists()` e o `open(O_EXCL)`:
    a chave existente é lida em vez de sobrescrever, e o log antigo validado."""
    from app.core.config import settings

    monkeypatch.setattr(settings, "AUDIT_HMAC_KEY", None)
    key_file = tmp_path / ".audit_key"
    first = AuditService(factory, key_file=str(key_file))
    first.record(AuditAction.LOGIN, username="admin")
    real_exists = os.path.exists

    def exists_que_nega(path):
        """Corrida: na hora do exists() o arquivo ainda 'não existe'."""
        return False if path == str(key_file) else real_exists(path)

    monkeypatch.setattr("app.service.audit_service.os.path.exists", exists_que_nega)

    second = AuditService(factory, key_file=str(key_file))
    assert second.verify_integrity() == []


# Evidência de truncamento e ponta forjada ---------------------------------- #


def test_new_event_after_forged_head_keeps_evidence(audit, factory, tmp_path):
    """Ponta registrada com MAC forjado (formato válido): `_head_is_valid`
    recusa, e novos eventos NÃO sobrescrevem a evidência do truncamento."""
    audit.record(AuditAction.LOGIN, username="a")
    head = tmp_path / ".audit_key.head"
    signature = audit._read_head()[0]
    head.write_text(f"{signature} {'ab' * 32}")

    audit.record(AuditAction.LOGIN, username="b")

    # A ponta forjada segue intocada como evidência.
    assert head.read_text().split()[1] == "ab" * 32
    assert audit.verify_integrity() == [AUDIT_TRUNCATED]


@pytest.mark.parametrize(
    ("writer",),
    [
        pytest.param(lambda p: p.write_text("não-é-assiiï"), id="bytes-nao-ascii"),
        pytest.param(lambda p: os.chmod(p, 0o000), id="permissao-negada"),
    ],
)
def test_unreadable_head_is_reported_as_truncation(audit, factory, tmp_path, writer):
    """Head ilegível (binário ou sem permissão) não pode silenciar o alarme:
    tratado como ponte indeterminada → truncamento reportado."""
    audit.record(AuditAction.LOGIN, username="a")
    head = tmp_path / ".audit_key.head"
    writer(head)

    try:
        assert audit.verify_integrity() == [AUDIT_TRUNCATED]
    finally:
        if head.exists():
            head.chmod(0o600)


# Exportação CEF ------------------------------------------------------------ #

def test_export_cef_fail_event_uses_high_severity(audit):
    """Evento comum com status FAIL tem severidade CEF alta (7), entre o
    informativo (3) e o de alerta (10)."""
    audit.record(AuditAction.LOGIN, username="bob", status=AuditStatus.FAIL)

    line = next(
        l
        for l in audit.export_cef(audit.list_events()).splitlines()
        if "LOGIN" in l
    )
    assert "|LOGIN|7|" in line


def test_env_key_with_exact_byte_length_is_used(factory, monkeypatch, tmp_path):
    """AUDIT_HMAC_KEY hex de exatamente 32 bytes é respeitada (o key file nem
    é criado), e os eventos assinados com ela validam."""
    from app.core.config import settings

    monkeypatch.setattr(settings, "AUDIT_HMAC_KEY", "ab" * 32)
    key_file = tmp_path / ".audit_key_env"
    audit_ref = AuditService(factory, key_file=str(key_file))

    audit_ref.record(AuditAction.LOGIN, username="admin")

    assert audit_ref.verify_integrity() == []
    assert not key_file.exists()  # a chave do ambiente não migrou para arquivo
