"""Testes de rotação de senha com re-encriptação (IAMService.change_password).

A alteração de senha deriva uma nova KEK e re-encripta (1) a chave privada
local e (2) todas as DEKs envolvidas com a KEK do usuário no banco.
"""

import os

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core import security
from app.core.config import settings
from app.core.database import Base
from app.model.audit_log_model import AuditAction, AuditLog, AuditStatus
from app.model.user_model import Role
from app.service import IAMService
from app.service import iam_service as iam_module
from app.service.audit_service import AuditService
from app.utils.cryptography_utils import decrypt_with_kek, encrypt_with_kek

ADMIN_PW = "Admin12345"
ALICE_PW = "Alice12345"
NOVA_SENHA = "NovaSenha123"
TEST_HMAC_KEY = bytes(range(32))


@pytest.fixture
def env(monkeypatch, tmp_path):
    """IAM + workspace isolado: admin e alice, esta com chave privada local."""
    monkeypatch.setattr(security, "TIME_COST", 1)
    monkeypatch.setattr(security, "MEMORY_COST", 8)
    monkeypatch.setattr(security, "PARALLELISM", 1)
    monkeypatch.setattr(settings, "CRIPTOFILE_HOME", str(tmp_path))

    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    audit = AuditService(
        factory, hmac_key=TEST_HMAC_KEY, key_file=str(tmp_path / ".audit_key")
    )
    iam = IAMService(factory, audit_service=audit)
    iam.bootstrap_admin("admin", ADMIN_PW)
    iam.register_user(iam.authenticate("admin", ADMIN_PW), "alice", ALICE_PW)

    for name in ("admin", "alice"):
        workspace = tmp_path / "workspace" / name
        workspace.mkdir(parents=True, exist_ok=True)

    yield factory, iam, audit, tmp_path
    engine.dispose()


def _last_event(factory, action: AuditAction):
    with factory() as db:
        events = db.scalars(select(AuditLog).where(AuditLog.action_type == action)).all()
    assert events
    return events[-1]


# Caminho feliz ------------------------------------------------------------ #
def test_old_password_stops_working_and_new_one_logs_in(env):
    _, iam, _, _ = env

    from app.exceptions.iam_exceptions import AuthenticationError

    iam.change_password("alice", ALICE_PW, NOVA_SENHA)

    with pytest.raises(AuthenticationError, match="Usuário ou senha inválidos"):
        iam.authenticate("alice", ALICE_PW)
    alice = iam.authenticate("alice", NOVA_SENHA)
    assert alice.role == Role.USER


def test_private_key_is_reencrypted_with_new_kek(env):
    _, iam, _, tmp_path = env
    old_kek = bytes(iam.authenticate("alice", ALICE_PW).kek)
    priv_path = tmp_path / "workspace" / "alice" / "private.pem"
    priv_path.write_bytes(encrypt_with_kek(b"-----PEM-----", old_kek))

    iam.change_password("alice", ALICE_PW, NOVA_SENHA)

    alice = iam.authenticate("alice", NOVA_SENHA)
    stored = priv_path.read_bytes()
    # A KEK nova abre o mesmo conteúdo original e nada de texto claro ficou.
    assert b"-----PEM-----" not in stored
    assert decrypt_with_kek(stored, bytes(alice.kek)) == b"-----PEM-----"
    assert os.listdir(priv_path.parent) == ["private.pem"]  # sem temporários


def test_kek_is_derived_from_new_password(env):
    _, iam, _, tmp_path = env
    alice = iam.authenticate("alice", ALICE_PW)
    old_kek = bytes(alice.kek)
    priv_path = tmp_path / "workspace" / "alice" / "private.pem"
    priv_path.write_bytes(encrypt_with_kek(b"chave", old_kek))

    iam.change_password("alice", ALICE_PW, NOVA_SENHA)

    assert bytes(iam.authenticate("alice", NOVA_SENHA).kek) != old_kek


def test_change_is_audited_and_log_stays_signed(env):
    factory, iam, audit, tmp_path = env
    alice = iam.authenticate("alice", ALICE_PW)
    private = tmp_path / "workspace" / "alice" / "private.pem"
    private.write_bytes(encrypt_with_kek(b"qualquer", bytes(alice.kek)))

    iam.change_password("alice", ALICE_PW, NOVA_SENHA)

    event = _last_event(factory, AuditAction.PASSWORD_CHANGE)
    assert event.status == AuditStatus.SUCCESS
    assert event.username == "alice"
    assert '"rekeyed_files": 0' in event.details
    assert audit.verify_integrity() == []


# Erros esperados ----------------------------------------------------------- #
def test_wrong_current_password_is_rejected_and_audited(env):
    factory, iam, _, _ = env

    from app.exceptions.iam_exceptions import AuthenticationError

    with pytest.raises(AuthenticationError):
        iam.change_password("alice", "Errada12345", NOVA_SENHA)

    event = _last_event(factory, AuditAction.PASSWORD_CHANGE)
    assert event.status == AuditStatus.FAIL
    assert '"senha atual incorreta"' in event.details
    # Nada mudou: a senha antiga continua válida.
    assert iam.authenticate("alice", ALICE_PW) is not None


def test_unknown_user_looks_like_wrong_password(env):
    factory, iam, _, _ = env

    from app.exceptions.iam_exceptions import AuthenticationError

    with pytest.raises(AuthenticationError, match="Usuário ou senha atual inválidos"):
        iam.change_password("fantasma", ALICE_PW, NOVA_SENHA)

    event = _last_event(factory, AuditAction.PASSWORD_CHANGE)
    assert '"usuário inexistente"' in event.details


def test_same_password_is_refused(env):
    _, iam, _, _ = env

    import app.exceptions.iam_exceptions as exc

    with pytest.raises(exc.IAMError, match="diferente"):
        iam.change_password("alice", ALICE_PW, ALICE_PW)


def test_weak_new_password_follows_the_policy(env):
    _, iam, _, _ = env

    import app.exceptions.iam_exceptions as exc

    with pytest.raises(exc.CredentialValidationError):
        iam.change_password("alice", ALICE_PW, "curta1")
    # A senha antiga segue válida: nada foi parcialmente alterado.
    assert iam.authenticate("alice", ALICE_PW) is not None


def test_reencrypt_failure_rolls_back_and_keeps_old_password(env, monkeypatch):
    """Falha ao re-encriptar a chave privada aborta com RuntimeError antes de
    alterar o banco; a antiga sigue válida e o evento é auditado como falha."""
    factory, iam, _, tmp_path = env
    priv_path = tmp_path / "workspace" / "alice" / "private.pem"
    priv_path.write_bytes(encrypt_with_kek(b"chave", b"\xAA" * 32))

    def broken(value, kek):
        raise RuntimeError("simulando queda")

    with pytest.MonkeyPatch.context() as m:
        m.setattr(iam_module, "decrypt_with_kek", broken)

        with pytest.raises(RuntimeError):
            iam.change_password("alice", ALICE_PW, NOVA_SENHA)

    event = _last_event(factory, AuditAction.PASSWORD_CHANGE)
    assert event.status == AuditStatus.FAIL
    assert '"falha ao re-encriptar chave privada"' in event.details
    assert iam.authenticate("alice", ALICE_PW) is not None
    assert os.listdir(priv_path.parent) == ["private.pem"]


def test_locked_account_cannot_change_password(env):
    _, iam, audit, _ = env
    for _ in range(6):
        audit.record(
            AuditAction.LOGIN,
            username="alice",
            status=AuditStatus.FAIL,
            details={"reason": "senha incorreta"},
        )

    import app.exceptions.iam_exceptions as exc

    with pytest.raises(exc.AccountLockedError, match="bloqueada"):
        iam.change_password("alice", ALICE_PW, NOVA_SENHA)
