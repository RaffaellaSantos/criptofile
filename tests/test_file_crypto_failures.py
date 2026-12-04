"""Falhas externas do FileCryptoService: SILO (S3 e rede), corridas de
metadados e de gravação simultânea. O SILO é o cliente falso do conftest;
`urllib3.exceptions.HTTPError` é como o cliente Minio reporta falha de rede
(sem `S3Error`), e cada teste programa `fake_silo.fail_next`/`fail_on`."""

import os
import time

os.environ["DATABASE_URL"] = "sqlite://"

import builtins
import io
import unittest.mock
import uuid

import pytest
from minio import S3Error
from sqlalchemy import create_engine, delete, select, update
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from urllib3.exceptions import HTTPError

from app.core import security
from app.core.database import Base
from app.exceptions.file_cryptography_exceptions import (
    ConcurrentModificationError,
    IntegrityError,
    InvalidKeyError,
)
from app.exceptions.file_cryptography_exceptions import (
    FileNotFoundError as CryptoFileNotFoundError,
)
from app.exceptions.file_cryptography_exceptions import (
    PermissionError as FilePermissionError,
)
from app.model.audit_log_model import AuditAction, AuditLog, AuditStatus
from app.model.file_model import File, FilePermission, Permission
from app.model.user_model import Role
from app.service import AuditService, IAMService
from app.service import file_cryptography_service as fcs
from app.service.file_cryptography_service import FileCryptoService
from app.utils.cryptography_utils import (
    decrypt_with_kek,
    encrypt_stream,
    encrypt_with_kek,
)

ADMIN_PW = "Admin12345"
BOB_PW = "Bob123456"
TEST_HMAC_KEY = bytes(range(32))


def _last_event(factory, *actions: str) -> AuditLog:
    with factory() as db:
        events = db.scalars(select(AuditLog)).all()
    events = [e for e in events if e.action_type in actions]
    assert events, f"nenhum evento em {actions}"
    return events[-1]


def _file_row(factory) -> File:
    with factory() as db:
        return db.scalars(select(File)).one()


def _wrapped_dek_of(factory, user_id) -> bytes:
    with factory() as db:
        return db.scalar(
            select(FilePermission.wrapped_dek).where(
                FilePermission.user_id == user_id
            )
        )


def _source_file(tmp_path, name: str, content: bytes = b"dados secretos") -> str:
    path = tmp_path / name
    path.write_bytes(content)
    return str(path)


def _read(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def _network_error() -> HTTPError:
    """Falha de rede do cliente Minio: exceção crua, sem code nem S3Error."""
    return HTTPError("Falha de rede: tentativas esgotadas.")


def _s3_unavailable() -> S3Error:
    return S3Error(None, "ServiceUnavailable", "indisponível", "/", "req", "host")


@pytest.fixture
def env(monkeypatch, tmp_path):
    """Serviço de criptografia com workspace isolado e chaves para ADMIN e BOB."""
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

    iam = IAMService(factory, audit_service=audit)
    iam.bootstrap_admin("admin", ADMIN_PW)
    admin_session = iam.authenticate("admin", ADMIN_PW)
    iam.register_user(admin_session, "bob", BOB_PW, Role.USER)
    bob_session = iam.authenticate("bob", BOB_PW)

    monkeypatch.setattr(
        FileCryptoService,
        "_get_user_workspace",
        lambda self, username: str(tmp_path / username),
    )
    (tmp_path / "admin").mkdir()
    (tmp_path / "bob").mkdir()

    crypto = FileCryptoService(factory, iam.sessions, audit)
    crypto.generate_keys(admin_session)
    crypto.generate_keys(bob_session)
    yield factory, crypto, admin_session, bob_session, tmp_path
    engine.dispose()


# Falhas de rede e de SILO na gravação ------------------------------------- #


def test_encrypt_network_fail_audits_and_keeps_source_file(env, fake_silo):
    """Envio ao SILO falhando como erro de rede (HTTPError): nada é gravado,
    o arquivo origem é preservado e o evento de auditoria marca falha."""
    factory, crypto, admin_session, _, tmp_path = env
    source = _source_file(tmp_path, "doc.pdf")
    fake_silo.fail_on = {"put_object"}
    fake_silo.fail_next = _network_error()

    with pytest.raises(FilePermissionError, match="Falha ao gravar o arquivo cifrado"):
        crypto.encrypt_file(admin_session, source)

    assert os.path.exists(source)  # o texto claro não é descartado em falha
    assert not fake_silo.data
    event = _last_event(factory, AuditAction.FILE_ENCRYPT)
    assert event.status == AuditStatus.FAIL
    assert "falha de rede no storage remoto" in event.details


def test_update_network_fail_restores_version_hash_and_audits(env, fake_silo):
    """Envio do conteúdo novo falhando como rede: versão e hash da versão
    anterior são restaurados no banco, o objeto antigo segue no SILO."""
    factory, crypto, admin_session, bob_session, tmp_path = env
    original, novo = b"conteudo original", b"conteudo modificado"
    enc_path = crypto.encrypt_file(
        admin_session, _source_file(tmp_path, "doc.pdf", original)
    )
    crypto.share_file(admin_session, enc_path, "bob", Permission.MODIFY)
    row = _file_row(factory)
    before, objeto = (row.version, row.sha256_hash), fake_silo.get(
        row.encrypted_path
    )
    fake_silo.fail_on = {"put_object"}
    fake_silo.fail_next = _network_error()

    with pytest.raises(FilePermissionError, match="Não foi possível atualizar"):
        crypto.update_file(
            bob_session, enc_path, _source_file(tmp_path, "novo.txt", novo)
        )

    # A versão é monotônica: a falha incrementa a versão duas vezes (antes e
    # no rollback) mas o hash volta a ser o do conteúdo original.
    row = _file_row(factory)
    assert row.version == before[0] + 2
    assert row.sha256_hash == before[1]
    assert fake_silo.get(row.encrypted_path) == objeto
    event = _last_event(factory, AuditAction.FILE_MODIFY)
    assert event.status == AuditStatus.FAIL
    assert "falha de rede ao gravar no SILO" in event.details


def test_update_content_unreadable_between_checks_fails_and_audits(env):
    """O conteúdo legível na checagem prévia fica sem permissão durante a
    leitura da cifração (corrida com `chmod` de outro processo): a falha ao
    ler o novo conteúdo é auditada e nada muda. O `open` é interceptado para
    aplicar o `chmod` simultâneo entre a checagem e a leitura de cifração."""
    factory, crypto, admin_session, bob_session, tmp_path = env

    origem = _source_file(tmp_path, "doc.pdf", b"conteudo original")
    enc_path = crypto.encrypt_file(admin_session, origem)
    crypto.share_file(admin_session, enc_path, "bob", Permission.MODIFY)
    row = _file_row(factory)
    before = (row.version, row.sha256_hash)

    novo = tmp_path / "novo.txt"
    novo.write_bytes(b"conteudo modificado")
    real_open, abertas = open, [0]

    def open_e_chmod(path, *args, **kwargs):
        if path == str(novo) and (not args or args[0] == "rb"):
            abertas[0] += 1
            if abertas[0] == 2:  # checagem prévia passou; a leitura nova falha
                os.chmod(str(novo), 0o000)
        return real_open(path, *args, **kwargs)

    with unittest.mock.patch.object(builtins, "open", side_effect=open_e_chmod):
        with pytest.raises(FilePermissionError, match="Sem permissão ao ler"):
            crypto.update_file(bob_session, enc_path, str(novo))
    os.chmod(str(novo), 0o600)

    row = _file_row(factory)
    assert (row.version, row.sha256_hash) == before
    event = _last_event(factory, AuditAction.FILE_MODIFY)
    assert event.status == AuditStatus.FAIL
    assert "falha ao ler arquivo de conteúdo" in event.details


def test_verify_missing_silo_object_records_fail(env, fake_silo):
    """Objeto .enc removido do SILO por fora: `verify` devolve
    CryptoFileNotFoundError e audita falha de objeto ausente."""
    factory, crypto, admin_session, _, tmp_path = env
    enc_path = crypto.encrypt_file(admin_session, _source_file(tmp_path, "doc.pdf"))
    storage_key = _file_row(factory).encrypted_path
    fake_silo.data.pop(storage_key)

    with pytest.raises(CryptoFileNotFoundError, match="não encontrado no armazenamento"):
        crypto.verify_file(admin_session, enc_path)

    event = _last_event(factory, AuditAction.FILE_VERIFY)
    assert event.status == AuditStatus.FAIL
    assert "objeto ausente no SILO" in event.details


# Identificação por file_id (além da `.enc`) -------------------------------- #


def test_decrypt_by_file_id_uuid_opens_file(env, fake_silo):
    """O identificador pode ser o `file_id` UUID diretamente (registro em
    `files`); o comportamento é o mesmo da `.enc`."""
    factory, crypto, admin_session, _, tmp_path = env
    conteudo = b"dados secretos"
    crypto.encrypt_file(admin_session, _source_file(tmp_path, "doc.pdf", conteudo))
    file_id = _file_row(factory).file_id
    uuid.UUID(file_id)  # é um UUID válido

    out = crypto.decrypt_file(admin_session, file_id, output_path=str(tmp_path / "out"))

    assert _read(out) == conteudo


# Corrida: metadados apagados entre a resolução e a leitura ----------------- #


def race_metadata_deletion(factory, monkeypatch):
    """Simula outro processo apagando o registro em `files` entre
    `_resolve_file_id` e `_load_access` (leitura feita em sessões distintas).
    Instalar APÓS o preparo do cenário: toda resolução apaga o registro."""
    real_resolve = FileCryptoService._resolve_file_id

    def resolve_and_drop(self, session, identifier, action):
        file_id = real_resolve(self, session, identifier, action)
        with factory() as db:
            db.execute(delete(File).where(File.file_id == file_id))
            db.commit()
        return file_id

    monkeypatch.setattr(FileCryptoService, "_resolve_file_id", resolve_and_drop)


def test_decrypt_race_deletes_metadata_records_fail(env, monkeypatch):
    factory, crypto, admin_session, _, tmp_path = env
    enc_path = crypto.encrypt_file(admin_session, _source_file(tmp_path, "doc.pdf"))
    race_metadata_deletion(factory, monkeypatch)

    with pytest.raises(IntegrityError, match="metadados de integridade"):
        crypto.decrypt_file(admin_session, enc_path)

    event = _last_event(factory, AuditAction.FILE_DECRYPT)
    assert event.status == AuditStatus.FAIL
    assert "arquivo sem metadados registrados" in event.details


def test_share_race_deletes_metadata_records_fail(env, monkeypatch):
    factory, crypto, admin_session, _, tmp_path = env
    enc_path = crypto.encrypt_file(admin_session, _source_file(tmp_path, "doc.pdf"))
    race_metadata_deletion(factory, monkeypatch)

    with pytest.raises(IntegrityError, match="metadados de integridade"):
        crypto.share_file(admin_session, enc_path, "bob", Permission.READ)

    event = _last_event(factory, AuditAction.FILE_SHARE)
    assert event.status == AuditStatus.FAIL


def test_revoke_race_deletes_metadata_records_fail(env, monkeypatch):
    factory, crypto, admin_session, _, tmp_path = env
    enc_path = crypto.encrypt_file(admin_session, _source_file(tmp_path, "doc.pdf"))
    crypto.share_file(admin_session, enc_path, "bob", Permission.READ)
    race_metadata_deletion(factory, monkeypatch)

    with pytest.raises(IntegrityError, match="metadados de integridade"):
        crypto.revoke_share(admin_session, enc_path, "bob")

    event = _last_event(factory, AuditAction.FILE_REVOKE)
    assert event.status == AuditStatus.FAIL


# Corrida: gravação simultânea durante a verificação ------------------------ #


def test_decrypt_retries_when_concurrent_commit_lands(env, fake_silo, monkeypatch):
    """Divergência detectada com o commit de outra pessoa chegando na janela
    de settle: a leitura é repetida sobre a versão nova e o deciframento
    conclui em vez de reportar adulteração."""
    factory, crypto, admin_session, _, tmp_path = env
    enc_path = crypto.encrypt_file(
        admin_session, _source_file(tmp_path, "doc.pdf", b"v1")
    )
    row = _file_row(factory)
    file_id, storage_key, wrapped = row.file_id, row.encrypted_path, (
        _wrapped_dek_of(factory, admin_session.user_id)
    )
    fake_silo.tamper_last_byte(storage_key)
    novo = b"v2 escrito por bob"

    def settle_commits_update(seconds):
        """Um `update` simultâneo conclui na janela do settle: versão e hash
        novos vão ao banco e um objeto válido cifrado pela mesma DEK (sem DEK
        trocada, como o `update` faz) substitui o adulterado."""
        assert seconds == fcs.CONCURRENT_SETTLE_SECONDS
        dek = decrypt_with_kek(wrapped, admin_session.kek)
        buffer = io.BytesIO()
        buffer.write(file_id.encode("ascii"))
        digest = encrypt_stream(io.BytesIO(novo), buffer, dek)
        fake_silo.put(storage_key, buffer.getvalue())
        with factory() as db:
            db.execute(
                update(File)
                .where(File.file_id == file_id)
                .values(version=File.version + 1, sha256_hash=digest)
            )
            db.commit()

    monkeypatch.setattr(fcs.time, "sleep", settle_commits_update)

    out = crypto.decrypt_file(
        admin_session, enc_path, output_path=str(tmp_path / "out")
    )

    assert _read(out) == b"v2 escrito por bob"
    event = _last_event(factory, AuditAction.FILE_DECRYPT)
    assert event.status == AuditStatus.SUCCESS
    with factory() as db:
        violacoes = [
            e
            for e in db.scalars(select(AuditLog)).all()
            if e.action_type == AuditAction.INTEGRITY_VIOLATION
        ]
    assert violacoes == []  # a divergência era corrida, não adulteração


def test_decrypt_conflict_gives_up_after_settle_window_keeps_changing(env, fake_silo, monkeypatch):
    """A versão muda em cada janela de settle (outro processo que não cessa):
    após `CONCURRENT_RETRIES` repetições o conflito é reportado e o texto
    claro não foi gravado."""
    factory, crypto, admin_session, _, tmp_path = env
    enc_path = crypto.encrypt_file(
        admin_session, _source_file(tmp_path, "doc.pdf", b"v1")
    )
    fake_silo.tamper_last_byte(_file_row(factory).encrypted_path)
    destino = tmp_path / "out"
    file_id = _file_row(factory).file_id

    def settle_bumps_version(seconds):
        """Outro processo conclui mais um commit em cada janela de settle."""
        with factory() as db:
            db.execute(
                update(File).where(File.file_id == file_id).values(
                    version=File.version + 1
                )
            )
            db.commit()

    monkeypatch.setattr(fcs.time, "sleep", settle_bumps_version)

    with pytest.raises(
        ConcurrentModificationError, match="alterado por outra operação"
    ):
        crypto.decrypt_file(admin_session, enc_path, output_path=str(destino))
    assert not destino.exists()


# Revogação: leitura e gravação no SILO ------------------------------------- #


@pytest.mark.parametrize(
    ("error", "message_re", "failure_reason"),
    [
        pytest.param(
            _s3_unavailable(),
            r"Erro ao ler objeto no SILO",
            "erro ao ler objeto do SILO",
            id="s3",
        ),
        pytest.param(
            _network_error(),
            r"Erro de rede ao ler objeto do SILO",
            "erro de rede ao ler objeto do SILO",
            id="rede",
        ),
    ],
)
def test_revoke_silo_read_fail_audits_and_keeps_object(
    env, fake_silo, error, message_re, failure_reason
):
    """Leitura do objeto para a rotação falhando: objeto fica como estava e o
    evento carrega o motivo específico (S3 ou rede)."""
    factory, crypto, admin_session, bob_session, tmp_path = env
    enc_path = crypto.encrypt_file(admin_session, _source_file(tmp_path, "doc.pdf"))
    crypto.share_file(admin_session, enc_path, "bob", Permission.READ)
    storage_key = _file_row(factory).encrypted_path
    objeto = fake_silo.get(storage_key)
    fake_silo.fail_on = {"get_object"}
    fake_silo.fail_next = error

    with pytest.raises(FilePermissionError, match=message_re):
        crypto.revoke_share(admin_session, enc_path, "bob")

    assert fake_silo.get(storage_key) == objeto
    event = _last_event(factory, AuditAction.FILE_REVOKE)
    assert event.status == AuditStatus.FAIL
    assert failure_reason in event.details


def test_revoke_network_fail_on_reencrypt_restores_grants(env, fake_silo):
    """Gravação do objeto re-cifrado falhando como rede: a revogação é desfeita
    (outorga do bob restaurada com a DEK antiga), versão volta e o objeto
    original segue no SILO."""
    factory, crypto, admin_session, bob_session, tmp_path = env
    enc_path = crypto.encrypt_file(
        admin_session, _source_file(tmp_path, "doc.pdf", b"segredo")
    )
    crypto.share_file(admin_session, enc_path, "bob", Permission.READ)
    row = _file_row(factory)
    storage_key, version_before = row.encrypted_path, row.version
    objeto = fake_silo.get(storage_key)
    dek_before = _wrapped_dek_of(factory, bob_session.user_id)
    fake_silo.fail_on = {"put_object"}
    fake_silo.fail_next = _network_error()

    with pytest.raises(FilePermissionError, match="revogação foi desfeita"):
        crypto.revoke_share(admin_session, enc_path, "bob")

    assert _wrapped_dek_of(factory, bob_session.user_id) == dek_before
    # A versão é monotônica: o commit da rotação incrementa, e a desfazida
    # (restauro das outorgas) incrementa de novo.
    assert _file_row(factory).version == version_before + 2
    assert fake_silo.get(storage_key) == objeto
    event = _last_event(factory, AuditAction.FILE_REVOKE)
    assert event.status == AuditStatus.FAIL
    assert "falha de rede ao gravar no SILO" in event.details


def test_revoke_reencrypt_fail_keeps_grants_decryptable(env, fake_silo):
    """Após a desfeita da revogação, o bob decifra o conteúdo original pela
    outorga de leitura reconstituída (nenhum efeito permanece da falha)."""
    factory, crypto, admin_session, bob_session, tmp_path = env
    enc_path = crypto.encrypt_file(
        admin_session, _source_file(tmp_path, "doc.pdf", b"segredo")
    )
    crypto.share_file(admin_session, enc_path, "bob", Permission.READ)
    storage_key = _file_row(factory).encrypted_path
    objeto = fake_silo.get(storage_key)
    fake_silo.fail_on = {"put_object"}
    fake_silo.fail_next = _network_error()
    with pytest.raises(FilePermissionError):
        crypto.revoke_share(admin_session, enc_path, "bob")

    fake_silo.put(storage_key, objeto)
    out = crypto.decrypt_file(
        bob_session, enc_path, output_path=str(tmp_path / "bob.out")
    )
    assert _read(out) == b"segredo"


# Descriptografia com falha de gravação ------------------------------------- #


def test_decrypt_output_in_unwritable_dir_fails_cleanly(env, fake_silo, monkeypatch):
    """Diretório de saída sem permissão de escrita: falha de permissão é
    reportada e nenhum texto claro sobra no local."""
    factory, crypto, admin_session, _, tmp_path = env
    enc_path = crypto.encrypt_file(
        admin_session, _source_file(tmp_path, "doc.pdf", b"segredo")
    )
    destino = tmp_path / "saida"
    destino.mkdir()
    destino.chmod(0o500)

    try:
        with pytest.raises(FilePermissionError, match="Sem permissão ao gravar"):
            crypto.decrypt_file(
                admin_session, enc_path, output_path=str(destino / "out.bin")
            )
    finally:
        destino.chmod(0o700)

    assert list(destino.iterdir()) == []  # nenhum temporário restante
    event = _last_event(factory, AuditAction.FILE_DECRYPT)
    assert event.status == AuditStatus.FAIL


# Recuperação de chave privada interrompida (genkeys --force) --------------- #


def _grant_rsa_sem_chave(family, factory, crypto, admin, bob_session, tmp_path):
    """Arquivo cifrado com DEK envolvida para o bob (RSA), com o par do bob
    regenerado por `--force` (a DEK registrada fica ilegível para ele)."""
    origem = _source_file(tmp_path, "doc.pdf", b"segredo do admin")
    crypto.encrypt_file(admin, origem, target_username="bob")
    crypto.generate_keys(bob_session, force=True)
    return origem


def test_private_key_recovery_without_registered_public_key_fails(env, fake_silo):
    """Sem chave pública registrada, nenhum temporário pode ser validado:
    `_recover_private_key` devolve False e o DEK inválido é reportado."""
    factory, crypto, admin_session, bob_session, tmp_path = env
    from sqlalchemy import update as sa_update

    from app.model.user_model import User

    origem = _grant_rsa_sem_chave(
        factory, factory, crypto, admin_session, bob_session, tmp_path
    )
    with factory() as db:
        db.execute(
            sa_update(User).where(User.username == "bob").values(public_key=None)
        )
        db.commit()

    with pytest.raises(InvalidKeyError, match="DEK registrada"):
        crypto.decrypt_file(
            bob_session, _file_row(factory).encrypted_path
        )

    event = _last_event(factory, AuditAction.FILE_DECRYPT)
    assert event.status == AuditStatus.FAIL


def test_private_key_recovery_ignores_invalid_temporaries(env, fake_silo, tmp_path):
    """Temporários de chave no workspace que não validam (bytes que não abrem
    com a KEK, ou chave pública divergente) são pulados, não instalados, e o
    alerta de DEK segue."""
    factory, crypto, admin_session, bob_session, tmp_path = env
    from Crypto.PublicKey import RSA

    from app.utils.cryptography_utils import public_key_of

    origem = _grant_rsa_sem_chave(
        factory, factory, crypto, admin_session, bob_session, tmp_path
    )
    workspace = tmp_path / "bob"

    temporarios = [
        ("lixo", b"noventa-e-um-bytes-de-baas-para-quebrar-a-decifragem-gcm!!" + b"x" * 30),
        ("outra-chave", encrypt_with_kek(
            RSA.generate(2048).export_key(format="PEM"), bob_session.kek
        )),
    ]
    tempos = []
    for nome, conteudo in temporarios:
        path = workspace / f"{fcs.TEMP_PREFIX}key-{nome}.tmp"
        path.write_bytes(conteudo)
        idade_antiga = time.time() - fcs.RECOVERY_MIN_AGE_SECONDS - 60
        os.utime(path, (idade_antiga, idade_antiga))
        tempos.append(path)

    with pytest.raises(InvalidKeyError):
        crypto.decrypt_file(bob_session, _file_row(factory).encrypted_path)

    # Os temporários inválidos permanecem (pulados, não apagados).
    for path in tempos:
        assert path.exists()
    event = _last_event(factory, AuditAction.FILE_DECRYPT)
    assert event.status == AuditStatus.FAIL


def test_decrypt_output_path_blocked_by_file_reports_write_failure(env, fake_silo):
    """`-o` com um componente de caminho ocupado por um arquivo (ex.: anotar
    um log sobre um arquivo existente): o NotADirectoryError vira falha de
    permissão com evento de auditoria, e nada é escrito."""
    factory, crypto, admin_session, _, tmp_path = env
    enc_path = crypto.encrypt_file(
        admin_session, _source_file(tmp_path, "doc.pdf", b"segredo")
    )
    trava = tmp_path / "relatorio"
    trava.write_bytes(b"nao sou diretorio")

    with pytest.raises(FilePermissionError, match="Sem permissão ao gravar"):
        crypto.decrypt_file(
            admin_session,
            enc_path,
            output_path=str(trava / "sub" / "out.bin"),
        )

    event = _last_event(factory, AuditAction.FILE_DECRYPT)
    assert event.status == AuditStatus.FAIL
