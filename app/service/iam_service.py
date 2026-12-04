"""Serviço de Autenticação e Gestão de Acessos (Requisitos 01.1, 01.2, 02.1, 02.2)."""

import logging
import math
import os
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DBSession

from app.core import security
from app.core.config import data_dir
from app.core.notifier import alert
from app.core.session import Session, SessionManager
from app.exceptions.iam_exceptions import (
    AccountLockedError,
    AuthenticationError,
    AuthorizationError,
    IAMError,
    UserAlreadyExistsError,
    UserNotFoundError,
)
from app.model.audit_log_model import AuditAction, AuditLog, AuditStatus
from app.model.file_model import FilePermission, WrapAlg
from app.model.user_model import Role, User
from app.service.audit_service import AuditService
from app.service.file_cryptography_service import PRIVATE_KEY_NAME, _write_temp_file
from app.utils.cryptography_utils import decrypt_with_kek, encrypt_with_kek

logger = logging.getLogger(__name__)

# Salt fixo usado apenas para gastar o mesmo tempo quando o usuário não existe,
# evitando que a resposta revele quais usernames estão cadastrados.
_DUMMY_SALT = bytes(security.SALT_SIZE)
_DUMMY_HASH = bytes(security.HASH_LEN)

# ------------------------------------------------------------------ #
# Detecção de força bruta (regra obrigatória do projeto)
# ------------------------------------------------------------------ #
# Mais de MAX_LOGIN_FAILURES falhas de login dentro de BRUTE_FORCE_WINDOW
# bloqueia a conta temporariamente. O contador vem da própria tabela
# `audit_log` (assinada com HMAC), então o contador persiste entre execuções
# da CLI e não pode ser adulterado pelo atacante.
BRUTE_FORCE_WINDOW = timedelta(seconds=60)
MAX_LOGIN_FAILURES = 3  # bloqueio a partir da 4ª falha na janela


def _utcnow() -> datetime:
    """Agora em UTC como datetime naive (padrão interno do serviço)."""
    return datetime.now(UTC).replace(tzinfo=None)


@dataclass(frozen=True)
class UserInfo:
    """Visão pública de um usuário (sem hash nem salt)."""

    user_id: str
    username: str
    role: Role
    created_at: datetime


def _to_info(user: User) -> UserInfo:
    return UserInfo(user.user_id, user.username, Role(user.role), user.created_at)


class IAMService:
    def __init__(
        self,
        session_factory: Callable[[], DBSession],
        session_manager: SessionManager | None = None,
        audit_service: AuditService | None = None,
    ):
        self._db = session_factory
        self.sessions = session_manager or SessionManager()
        self.audit = audit_service or AuditService(session_factory)

    # ------------------------------------------------------------------ #
    # Autenticação (01.2) + força bruta (05.1)
    # ------------------------------------------------------------------ #
    def authenticate(self, username: str, password: str) -> Session:
        """Valida as credenciais e abre uma sessão em memória."""
        username = username.strip()
        with self._db() as db:
            user = db.scalar(select(User).where(User.username == username))
            if user is not None:
                failures = self._consecutive_failures(db, user.username, _utcnow())

        if user is None:
            security.verify_password(password, _DUMMY_SALT, _DUMMY_HASH)
            logger.warning("LOGIN FAIL: usuário '%s' inexistente.", username)
            self.audit.record(
                AuditAction.LOGIN,
                username=username,
                status=AuditStatus.FAIL,
                details={"reason": "usuário inexistente"},
            )
            raise AuthenticationError("Usuário ou senha inválidos.")

        if len(failures) > MAX_LOGIN_FAILURES:
            # O bloqueio termina quando a falha mais antiga do grupo bloqueador
            # (a 4ª mais recente) sai da janela de 60s. A tentativa bloqueada
            # também é registrada como falha (abaixo), então tentativas
            # contínuas empurram o grupo bloqueador para frente e mantêm a conta
            # bloqueada enquanto o ataque persistir.
            unlock_in = max(
                1,
                math.ceil(
                    (
                        failures[MAX_LOGIN_FAILURES] + BRUTE_FORCE_WINDOW - _utcnow()
                    ).total_seconds()
                ),
            )
            logger.error(
                "LOGIN BLOCKED: '%s' bloqueada por força bruta (%d falhas em %ds).",
                user.username,
                len(failures),
                BRUTE_FORCE_WINDOW.total_seconds(),
                extra=alert("LOGIN_BLOCKED"),
            )
            self.audit.record(
                AuditAction.LOGIN,
                user_id=user.user_id,
                username=user.username,
                status=AuditStatus.FAIL,
                details={
                    "reason": "conta_bloqueada",
                    "failures": len(failures),
                    "window_seconds": int(BRUTE_FORCE_WINDOW.total_seconds()),
                },
            )
            raise AccountLockedError(
                "Conta temporariamente bloqueada por excesso de falhas de login. "
                f"Tente novamente em ~{unlock_in}s."
            )

        kek = security.verify_password(
            password, bytes.fromhex(user.salt), bytes.fromhex(user.password_hash)
        )
        if kek is None:
            logger.warning("LOGIN FAIL: senha incorreta para '%s'.", username)
            self.audit.record(
                AuditAction.LOGIN,
                user_id=user.user_id,
                username=user.username,
                status=AuditStatus.FAIL,
                details={"reason": "senha incorreta"},
            )
            self._check_brute_force(user)
            raise AuthenticationError("Usuário ou senha inválidos.")

        logger.info("LOGIN SUCCESS: '%s' (%s).", user.username, user.role)
        self.audit.record(
            AuditAction.LOGIN, user_id=user.user_id, username=user.username
        )
        return self.sessions.create(user.user_id, user.username, Role(user.role), kek)

    def _consecutive_failures(
        self, db: DBSession, username: str, now: datetime
    ) -> list[datetime]:
        """Timestamps (mais recente primeiro) das falhas de login consecutivas
        para o usuário dentro de `BRUTE_FORCE_WINDOW`.

        Um LOGIN SUCCESS dentro da janela zera o contador ("falhas
        consecutivas"), pois é buscado junto e interrompe a contagem.
        """
        events = db.scalars(
            select(AuditLog)
            .where(
                AuditLog.username == username,
                AuditLog.action_type == AuditAction.LOGIN.value,
                AuditLog.status.in_(
                    [AuditStatus.FAIL.value, AuditStatus.SUCCESS.value]
                ),
                AuditLog.timestamp > now - BRUTE_FORCE_WINDOW,
            )
            .order_by(AuditLog.timestamp.desc())
        ).all()
        failures: list[datetime] = []
        for event in events:
            if event.status == AuditStatus.SUCCESS.value:
                break
            ts = event.timestamp
            if ts.tzinfo is not None:
                # A coluna é DateTime(timezone=True), então o SQLite devolve o
                # offset gravado (+00:00); normaliza para UTC naive para poder
                # comparar com _utcnow() (mesmo tratamento de _canonical()).
                ts = ts.astimezone(UTC).replace(tzinfo=None)
            failures.append(ts)
        return failures

    def _check_brute_force(self, user: User) -> None:
        """Após uma falha de login, emite `SECURITY_ALERT` quando o limite é
        ultrapassado (mais de MAX_LOGIN_FAILURES falhas na janela)."""
        with self._db() as db:
            failures = self._consecutive_failures(db, user.username, _utcnow())
        if len(failures) <= MAX_LOGIN_FAILURES:
            return
        logger.error(
            "SECURITY ALERT: força bruta em '%s' (%d falhas em %ds).",
            user.username,
            len(failures),
            BRUTE_FORCE_WINDOW.total_seconds(),
            extra=alert("SECURITY_ALERT"),
        )
        self.audit.record(
            AuditAction.SECURITY_ALERT,
            user_id=user.user_id,
            username=user.username,
            resource_id=user.username,
            status=AuditStatus.FAIL,
            details={
                "reason": "forca_bruta",
                "failures": len(failures),
                "window_seconds": int(BRUTE_FORCE_WINDOW.total_seconds()),
            },
        )

    def logout(self, session: Session) -> None:
        self.sessions.revoke(session)
        logger.info("LOGOUT: '%s'.", session.username)
        self.audit.record(
            AuditAction.LOGOUT, user_id=session.user_id, username=session.username
        )

    # ------------------------------------------------------------------ #
    # Cadastro (01.1 + 02.1)
    # ------------------------------------------------------------------ #
    def require_admin(
        self,
        session: Session,
        *,
        action: AuditAction,
        resource_id: str | None = None,
    ) -> Session:
        """Exige papel ADMIN e audita a tentativa negada como `action (FAIL)`.

        Usado antes de operações restritas a ADMIN (02.1, 02.2) — inclusive
        para checagens antecipadas da CLI, para que a tentativa negada
        chegue ao log de auditoria por qualquer caminho de chamada.
        """
        try:
            return self.sessions.require_role(session, Role.ADMIN)
        except AuthorizationError:
            logger.warning(
                "%s FAIL: '%s' tentou executar a operação sem permissão.",
                action.value,
                session.username,
            )
            self.audit.record(
                action,
                user_id=session.user_id,
                username=session.username,
                resource_id=resource_id,
                status=AuditStatus.FAIL,
                details={"reason": "acesso negado: papel insuficiente"},
            )
            raise

    def has_users(self) -> bool:
        with self._db() as db:
            return bool(db.scalar(select(func.count()).select_from(User)))

    def bootstrap_admin(self, username: str, password: str) -> UserInfo:
        """Cria o primeiro ADMIN. Só é permitido quando não há usuários."""
        if self.has_users():
            raise IAMError(
                "O sistema já possui usuários. Novos cadastros exigem um ADMIN."
            )
        info = self._create_user(username, password, Role.ADMIN)
        logger.info("BOOTSTRAP: ADMIN inicial '%s' criado.", info.username)
        self.audit.record(
            AuditAction.USER_CREATE,
            user_id=info.user_id,
            username=info.username,
            resource_id=info.username,
            details={"role": Role.ADMIN.value, "by": "bootstrap"},
        )
        return info

    def register_user(
        self, session: Session, username: str, password: str, role: Role = Role.USER
    ) -> UserInfo:
        """Cadastra um novo usuário. Apenas ADMIN (Requisito 02.1).

        A tentativa de usuário sem papel ADMIN também é auditada, como
        `USER_CREATE (FAIL)` com o motivo do bloqueio.
        """
        admin = self.require_admin(
            session, action=AuditAction.USER_CREATE, resource_id=username
        )
        info = self._create_user(username, password, Role(role))
        logger.info(
            "USER_CREATE: '%s' (%s) criado por '%s'.",
            info.username,
            info.role,
            admin.username,
        )
        self.audit.record(
            AuditAction.USER_CREATE,
            user_id=info.user_id,
            username=info.username,
            resource_id=info.username,
            details={"role": info.role.value, "by": admin.username},
        )
        return info

    def _create_user(self, username: str, password: str, role: Role) -> UserInfo:
        username = security.validate_username(username)
        security.validate_password(password, username)

        salt = security.generate_salt()
        password_hash, _kek = security.derive_credentials(password, salt)

        user = User(
            username=username,
            password_hash=password_hash.hex(),
            salt=salt.hex(),
            role=role.value,
        )
        with self._db() as db:
            # Comparação sem distinção de maiúsculas: "Bob" e "bob" dividiriam
            # o mesmo workspace em sistemas de arquivos case-insensitive.
            if db.scalar(
                select(User.user_id).where(
                    func.lower(User.username) == username.lower()
                )
            ):
                raise UserAlreadyExistsError(f"O usuário '{username}' já existe.")
            db.add(user)
            try:
                db.commit()
            except IntegrityError as err:
                db.rollback()
                raise UserAlreadyExistsError(
                    f"O usuário '{username}' já existe."
                ) from err
            db.refresh(user)
            return _to_info(user)

    # ------------------------------------------------------------------ #
    # Gestão de acesso (02.2)
    # ------------------------------------------------------------------ #
    def set_role(self, session: Session, username: str, role: Role) -> UserInfo:
        """Altera o papel de um usuário. Apenas ADMIN (Requisito 02.2).

        A tentativa de usuário sem papel ADMIN também é auditada, como
        `USER_ROLE_CHANGE (FAIL)` com o motivo do bloqueio.
        """
        admin = self.require_admin(
            session, action=AuditAction.USER_ROLE_CHANGE, resource_id=username
        )
        role = Role(role)

        with self._db() as db:
            user = db.scalar(select(User).where(User.username == username.strip()))
            if user is None:
                raise UserNotFoundError(f"Usuário '{username}' não encontrado.")

            if user.role == Role.ADMIN and role != Role.ADMIN:
                admins = db.scalar(
                    select(func.count())
                    .select_from(User)
                    .where(User.role == Role.ADMIN.value)
                )
                if admins <= 1:
                    raise IAMError("Não é possível rebaixar o último ADMIN do sistema.")

            old_role = user.role
            user.role = role.value
            db.commit()
            db.refresh(user)
            info = _to_info(user)

        logger.info(
            "ROLE_CHANGE: '%s' %s -> %s por '%s'.",
            info.username,
            old_role,
            info.role,
            admin.username,
        )
        self.audit.record(
            AuditAction.USER_ROLE_CHANGE,
            user_id=session.user_id,
            username=admin.username,
            resource_id=info.username,
            details={
                "old_role": old_role,
                "new_role": info.role.value,
            },
        )
        return info

    def list_users(self, session: Session) -> list[UserInfo]:
        """Lista os usuários cadastrados. Apenas ADMIN.

        O acesso é auditado nos dois sentidos: tentativa de usuário sem
        papel ADMIN grava `USER_LIST (FAIL)` com o motivo do bloqueio, e
        uma listagem bem-sucedida grava `USER_LIST (SUCCESS)`.
        """
        self.require_admin(session, action=AuditAction.USER_LIST)
        with self._db() as db:
            users = db.scalars(select(User).order_by(User.created_at)).all()
            infos = [_to_info(u) for u in users]
        self.audit.record(
            AuditAction.USER_LIST,
            user_id=session.user_id,
            username=session.username,
            details={"users": len(infos)},
        )
        return infos

    def get_user(self, session: Session, username: str) -> UserInfo:
        """Consulta um usuário pelo username (ex.: destinatário de compartilhamento)."""
        self.sessions.validate(session)
        with self._db() as db:
            user = db.scalar(select(User).where(User.username == username.strip()))
            if user is None:
                raise UserNotFoundError(f"Usuário '{username}' não encontrado.")
            return _to_info(user)

    # ------------------------------------------------------------------ #
    # Relatório de logs (05.3)
    # ------------------------------------------------------------------ #
    def audit_report(
        self,
        session: Session,
        *,
        username: str | None = None,
        action_type: str | None = None,
    ) -> list[AuditLog]:
        """Retorna o relatório de usuários e alterações. Apenas ADMIN (05.3).

        O acesso ao relatório também é auditado: um acesso bem-sucedido grava
        `AUDIT_REPORT (SUCCESS)` e uma tentativa de usuário sem papel ADMIN
        grava `AUDIT_REPORT (FAIL)` com o motivo do bloqueio.
        """
        active = self.require_admin(session, action=AuditAction.AUDIT_REPORT)
        events = self.audit.list_events(username=username, action_type=action_type)
        self.audit.record(
            AuditAction.AUDIT_REPORT,
            user_id=active.user_id,
            username=active.username,
            details={
                "events": len(events),
                "filter_user": username,
                "filter_action": action_type,
            },
        )
        return events

    def change_password(
        self,
        username: str,
        current_password: str,
        new_password: str,
    ) -> None:
        """
        Altera a senha do usuário, gera um novo salt/hash e re-encripta sua
        chave privada local e todas as DEKs envolvidas com KEK no banco.
        """
        username = username.strip()
        if current_password == new_password:
            raise IAMError("A nova senha deve ser diferente da senha atual.")

        with self._db() as db:
            user = db.scalar(select(User).where(User.username == username))
            if user is None:
                security.verify_password(current_password, _DUMMY_SALT, _DUMMY_HASH)
                self.audit.record(
                    AuditAction.PASSWORD_CHANGE,
                    username=username,
                    status=AuditStatus.FAIL,
                    details={"reason": "usuário inexistente"},
                )
                raise AuthenticationError("Usuário ou senha atual inválidos.")

            failures = self._consecutive_failures(db, user.username, _utcnow())
            if len(failures) > MAX_LOGIN_FAILURES:
                raise AccountLockedError(
                    "Conta temporariamente bloqueada por excesso de tentativas falhas."
                )

            old_kek = security.verify_password(
                current_password,
                bytes.fromhex(user.salt),
                bytes.fromhex(user.password_hash),
            )
            if old_kek is None:
                self.audit.record(
                    AuditAction.PASSWORD_CHANGE,
                    user_id=user.user_id,
                    username=user.username,
                    status=AuditStatus.FAIL,
                    details={"reason": "senha atual incorreta"},
                )
                self._check_brute_force(user)
                raise AuthenticationError("Usuário ou senha atual inválidos.")

            # Valida política de força da nova senha (levanta IAMError se inválida)
            security.validate_password(new_password, user.username)

            # Gera novo salt e deriva o novo hash de autenticação e a nova KEK
            new_salt = security.generate_salt()
            new_hash, new_kek = security.derive_credentials(new_password, new_salt)

            # 1. Re-encripta a chave privada local (private.pem), se existir
            workspace = data_dir() / "workspace" / user.username
            priv_path = workspace / PRIVATE_KEY_NAME
            tmp_key_path = None
            priv_original: bytes | None = None
            if priv_path.exists():
                try:
                    priv_original = priv_path.read_bytes()
                    raw_priv = decrypt_with_kek(priv_original, old_kek)
                    tmp_key_path = _write_temp_file(
                        str(workspace),
                        encrypt_with_kek(raw_priv, new_kek),
                        kind="key",
                    )
                except Exception as e:
                    self.audit.record(
                        AuditAction.PASSWORD_CHANGE,
                        user_id=user.user_id,
                        username=user.username,
                        status=AuditStatus.FAIL,
                        details={"reason": "falha ao re-encriptar chave privada"},
                    )
                    raise RuntimeError(
                        "Não foi possível re-encriptar a chave privada local."
                    ) from e

            chave_substituida = False
            try:
                # 2. Re-encripta todas as DEKs envolvidas com KEK no banco
                kek_grants = db.scalars(
                    select(FilePermission).where(
                        FilePermission.user_id == user.user_id,
                        FilePermission.wrap_alg == WrapAlg.KEK.value,
                    )
                ).all()

                for grant in kek_grants:
                    raw_dek = decrypt_with_kek(grant.wrapped_dek, old_kek)
                    grant.wrapped_dek = encrypt_with_kek(raw_dek, new_kek)

                # 3. Atualiza salt e hash da senha no banco
                user.salt = new_salt.hex()
                user.password_hash = new_hash.hex()

                # 4. Substitui atomicamente o private.pem ANTES do commit: se a
                # troca falhar, o rollback mantém o banco com a senha antiga,
                # coerente com a chave que permanece no disco. Se o commit
                # falhar depois da troca, a chave original é restaurada.
                if tmp_key_path is not None:
                    os.replace(tmp_key_path, str(priv_path))
                    chave_substituida = True
                    tmp_key_path = None

                db.commit()

            except Exception as e:
                db.rollback()
                if chave_substituida and priv_original is not None:
                    try:
                        tmp_rest = _write_temp_file(
                            str(workspace), priv_original, kind="key"
                        )
                        os.replace(tmp_rest, str(priv_path))
                    except OSError as restore_err:
                        logger.error(
                            "PASSWORD_CHANGE: não foi possível restaurar o "
                            "private.pem original após falha do commit: %s",
                            restore_err,
                        )
                        raise RuntimeError(
                            "A troca de senha foi abortada, mas o private.pem "
                            "não pôde ser restaurado; a chave local pode estar "
                            "dessincronizada para este usuário."
                        ) from e
                raise
            finally:
                if tmp_key_path is not None and os.path.exists(tmp_key_path):
                    os.remove(tmp_key_path)

            logger.info("PASSWORD_CHANGE: senha alterada para '%s'.", user.username)
            self.audit.record(
                AuditAction.PASSWORD_CHANGE,
                user_id=user.user_id,
                username=user.username,
                details={"rekeyed_files": len(kek_grants)},
            )
