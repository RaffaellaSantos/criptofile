"""Fixtures compartilhadas da suíte.

O SILO (armazenamento MinIO/S3 do .enc) é substituído por um cliente falso
em memória: os testes exercitam o `FileCryptoService` de ponta a ponta
(cifragem, DEK, auditoria, recuperação), mas os objetos ficam em um dict,
sem rede nem Docker.
"""

import os

import pytest
from minio import S3Error
from urllib3.response import BaseHTTPResponse


class _FakeResponse(BaseHTTPResponse):
    """Corpo de leitura que `_silo_get` consume (`read`/`close`/`release_conn`)."""

    def __init__(self, data: bytes):
        self._data = data

    def read(self, amt=None) -> bytes:
        data, self._data = self._data, b""
        return data

    def close(self) -> None: ...

    def release_conn(self) -> None: ...

    def stream(self, chunk_size=1, decode_unicode=False):
        return iter([self._data])


class FakeSilo:
    """Substituto do cliente MinIO: dicionário objeto -> bytes."""

    def __init__(self):
        self.data: dict[str, bytes] = {}
        self.fail_next: S3Error | None = None
        # Operações que devem consumir `fail_next` (vazio = a próxima qualquer).
        self.fail_on: set[str] = set()

    # Clientes como os usados por FileCryptoService._silo_* #
    def put_object(self, bucket_name, object_name, data, length=None, **kwargs):
        self._check("put_object")
        self.data[object_name] = data.read() if hasattr(data, "read") else bytes(data)

    def get_object(self, bucket_name, object_name):
        self._check("get_object")
        try:
            payload = self.data[object_name]
        except KeyError:
            error = _error("NoSuchKey")
            raise error from None
        return _FakeResponse(payload)

    def remove_object(self, bucket_name, object_name):
        self._check("remove_object")
        self.data.pop(object_name, None)

    def bucket_exists(self, bucket_name):
        self._check("bucket_exists")
        return True

    def make_bucket(self, bucket_name, **kwargs):
        self._check("make_bucket")

    # Auxiliares para os testes #
    def put(self, object_name: str, data: bytes) -> None:
        self.data[object_name] = data

    def get(self, object_name: str) -> bytes:
        return self.data[object_name]

    def exists(self, object_name: str) -> bool:
        return object_name in self.data

    def tamper_last_byte(self, object_name: str) -> None:
        """Corrompe o último byte do objeto (a tag AES-GCM deixa de conferir)."""
        payload = self.data[object_name]
        self.data[object_name] = payload[:-1] + bytes([payload[-1] ^ 0xFF])

    def _check(self, op: str):
        if self.fail_next is not None and (not self.fail_on or op in self.fail_on):
            error, self.fail_next = self.fail_next, None
            raise error


def _error(code: str) -> S3Error:
    return S3Error(None, code, code, "/", "req", "host")


def install_fake_silo(monkeypatch) -> FakeSilo:
    """Coloca o cliente falso no lugar de `get_silo_client` no serviço de arquivos."""
    from app.service import file_cryptography_service as fcs

    fake = FakeSilo()
    monkeypatch.setattr(fcs, "get_silo_client", lambda: fake)
    return fake


@pytest.fixture(autouse=True)
def fake_silo(monkeypatch) -> FakeSilo:
    """Cliente SILO falso, individual por teste; usado como `fake_silo.get(key)`."""
    return install_fake_silo(monkeypatch)


os.environ.setdefault("DATABASE_URL", "sqlite://")

ADMIN_PW = "Admin12345"
TEST_HMAC_KEY = bytes(range(32))


class _AskOnce:
    """Cadeia de prompts fake: devolve a próxima resposta scriptada.

    O pop acontece no `.ask()`, não na construção: `questionary.form(...,
    text(...), ...)` avalia os prompts aninhados na chamada, e só o form
    consome a resposta (o dict completo).
    """

    def __init__(self, queue: list):
        self._queue = queue

    def ask(self):
        if not self._queue:
            return None
        value = self._queue.pop(0)
        if isinstance(value, Exception):
            raise value
        return value

    unsafe_ask = ask


@pytest.fixture
def qscript(monkeypatch):
    """Scripta respostas para os menus questionary (None = Ctrl-C/EOF).

    Cada `.ask()` consome a próxima resposta de `qscript(...)`; esgotada a
    sequência, os prompts devolvem None. `questionary.form(...)` consome UMA
    resposta (o dict completo), e os prompts aninhados na construção não.
    """
    import questionary

    queue: list = []

    def script(*answers):
        queue.extend(answers)
        return queue

    def make(name):
        def fn(*args, **kwargs):
            return _AskOnce(queue)

        return fn

    for name in ("select", "text", "password", "confirm", "path", "form"):
        monkeypatch.setattr(questionary, name, make(name))
    return script


@pytest.fixture
def iam_env(monkeypatch, tmp_path):
    """Banco SQLite em memória com ADMIN criado; o `_service` das CLIs aponta
    para ele. Devolve um Namespace com factory, iam, audit, tmp_path e uma
    lista `passwords` consumida por `getpass` na ordem dada."""
    from types import SimpleNamespace

    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from app.cli import audit_commands, file_cryptography_commands, iam_commands
    from app.core import security
    from app.core.database import Base
    from app.service import AuditService, IAMService
    from app.service.file_cryptography_service import FileCryptoService

    monkeypatch.setattr(security, "TIME_COST", 1)
    monkeypatch.setattr(security, "MEMORY_COST", 8)
    monkeypatch.setattr(security, "PARALLELISM", 1)

    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    audit = AuditService(
        factory, hmac_key=TEST_HMAC_KEY, key_file=str(tmp_path / ".audit_key")
    )

    def service():
        return IAMService(factory, audit_service=audit)

    for module in (iam_commands, file_cryptography_commands, audit_commands):
        monkeypatch.setattr(module, "_service", service)
    monkeypatch.setattr(file_cryptography_commands, "SessionLocal", factory)
    monkeypatch.setattr(
        FileCryptoService,
        "_get_user_workspace",
        lambda self, username: str(tmp_path / username),
    )

    passwords = []

    def getpass(prompt=""):
        return passwords.pop(0) if passwords else ""

    monkeypatch.setattr("getpass.getpass", getpass)

    (tmp_path / "admin").mkdir()
    iam = service()
    iam.bootstrap_admin("admin", ADMIN_PW)

    env = SimpleNamespace(
        factory=factory, iam=iam, audit=audit, tmp_path=tmp_path, passwords=passwords
    )
    yield env
    engine.dispose()
