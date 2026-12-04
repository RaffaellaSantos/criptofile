"""Testes do núcleo: sessão em memória e criação da conexão com o banco."""

import os

os.environ["DATABASE_URL"] = "sqlite://"

import pytest
from sqlalchemy import create_engine, text

from app.core import database
from app.core.config import settings
from app.core.session import SessionManager
from app.model.user_model import Role


# Sessão em memória (4.2.1) ------------------------------------------------- #
def test_session_role_helpers():
    manager = SessionManager()
    admin = manager.create("u1", "admin", Role.ADMIN, b"\x01" * 32)
    user = manager.create("u2", "bob", Role.USER, b"\x02" * 32)
    assert admin.is_admin and not user.is_admin


def test_revoke_all_wipes_every_kek():
    manager = SessionManager()
    sessions = [
        manager.create(f"u{i}", f"user{i}", Role.USER, b"\x07" * 32) for i in range(3)
    ]
    manager.revoke_all()
    assert all(not any(s.kek) for s in sessions)


def test_revoking_a_copy_also_wipes_the_registered_session():
    """Revogar por uma cópia do objeto zera também a KEK guardada no registro."""
    manager = SessionManager()
    registered = manager.create("u1", "bob", Role.USER, b"\x09" * 32)
    copy = type(registered)(**{**registered.__dict__, "kek": bytearray(registered.kek)})
    manager.revoke(copy)
    assert not any(registered.kek) and not any(copy.kek)


# Conexão com o banco ------------------------------------------------------- #
@pytest.fixture
def fresh_engine(monkeypatch):
    database.get_engine.cache_clear()
    yield
    engine_cache = database.get_engine.cache_info().currsize
    if engine_cache:
        database.get_engine().dispose()
    database.get_engine.cache_clear()


def test_get_engine_binds_session_factory(fresh_engine, monkeypatch):
    monkeypatch.setattr(settings, "DATABASE_URL", "sqlite://")
    engine = database.get_engine()
    assert database.get_engine() is engine  # criado uma única vez
    with database.SessionLocal() as db:
        assert db.execute(text("select 1")).scalar() == 1


def test_get_engine_sets_postgres_connect_timeout(fresh_engine, monkeypatch):
    """Sem timeout o psycopg esperaria ~2 min por um banco inacessível."""
    captured = {}

    def fake_create_engine(url, **kwargs):
        captured.update(kwargs)
        return create_engine("sqlite://")

    monkeypatch.setattr(
        settings, "DATABASE_URL", "postgresql+psycopg2://u:p@localhost:1/db"
    )
    monkeypatch.setattr(database, "create_engine", fake_create_engine)
    database.get_engine()
    assert captured["connect_args"] == {"connect_timeout": database.CONNECT_TIMEOUT}


def test_get_engine_without_url_raises_clear_error(fresh_engine, monkeypatch):
    monkeypatch.setattr(settings, "DATABASE_URL", None)
    with pytest.raises(ValueError, match="DATABASE_URL não configurada"):
        database.get_engine()


# main: caminho feliz ------------------------------------------------------- #

def test_main_success_returns_without_exit(monkeypatch):
    """Execução sem exceção: `main` retorna normalmente (código 0 do processo)."""
    from app import main as main_module

    finalizado = [False]

    def run():
        finalizado[0] = True

    monkeypatch.setattr(main_module, "setup_logging", lambda: None)
    monkeypatch.setattr(main_module, "run", run)

    main_module.main()

    assert finalizado[0]


# __repr__ dos modelos (depuração/erros de chave duplicada) ------------------ #

def test_model_reprs_expose_identity_fields():
    import uuid
    from datetime import UTC, datetime

    from app.model.file_model import File, FilePermission, WrapAlg
    from app.model.user_model import User

    file_id = str(uuid.uuid4())
    user = User(username="ana", role="USER")
    file_row = File(
        file_id=file_id,
        original_name="doc.pdf",
        sha256_hash="a" * 64,
        version=3,
        encrypted_path="users/u/x.enc",
    )
    grant = FilePermission(
        file_id=file_id,
        user_id="u1",
        permission=1,
        wrap_alg=WrapAlg.KEK.value,
    )
    file_row.created_at = datetime.now(UTC)
    grant.created_at = datetime.now(UTC)

    r_file, r_grant, r_user = repr(file_row), repr(grant), repr(user)
    assert file_id in r_file and "doc.pdf" in r_file and "3" in r_file
    assert file_id in r_grant and "wrap_alg='KEK'" in r_grant and "permission=1" in r_grant
    assert "ana" in r_user and "USER" in r_user


def test_audit_log_repr_exposes_identity_fields(tmp_path):
    from sqlalchemy import create_engine, select
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from app.core.database import Base
    from app.model.audit_log_model import AuditAction, AuditLog
    from app.service import AuditService

    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    audit_ref = AuditService(
        factory, hmac_key=bytes(range(32)), key_file=str(tmp_path / ".audit_key")
    )
    audit_ref.record(AuditAction.LOGIN, username="ana")
    with factory() as db:
        evento = db.scalars(select(AuditLog)).one()
    r = repr(evento)
    assert "LOGIN" in r and "ana" in r and "SUCCESS" in r
    engine.dispose()
