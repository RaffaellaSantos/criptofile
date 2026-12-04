import getpass
import logging
from argparse import ArgumentTypeError, Namespace
from contextlib import contextmanager

import questionary
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich_argparse import RichHelpFormatter

from app.core.config import PROJECT_ROOT
from app.core.session import Session
from app.exceptions.iam_exceptions import IAMError
from app.model.audit_log_model import AuditAction
from app.model.user_model import Role
from app.service import IAMService
from app.utils.prompt_helper import questionary_validator
from app.utils.validator import validate_str

logger = logging.getLogger(__name__)
console = Console()


def _run_migrations() -> None:
    """Aplica as migrações pendentes do Alembic (fonte única de verdade do schema)."""
    from alembic import command
    from alembic.config import Config

    config = Config(str(PROJECT_ROOT / "alembic.ini"))
    # A CLI já configurou o logging (setup_logging). Se o env.py aplicasse o
    # [loggers] do alembic.ini, substituiria os handlers da aplicação: o
    # app.log (JSON) deixaria de receber eventos e a sanitização do console
    # (sequências ANSI) seria perdida.
    config.attributes["configure_logger"] = False
    logging.getLogger("alembic").setLevel(logging.WARNING)
    command.upgrade(config, "head")


def _service() -> IAMService:
    # Importação tardia: o banco só é acessado pelos comandos que precisam dele.
    from app.core.database import SessionLocal, get_engine

    # Cria o engine e o vincula ao SessionLocal (o bind é preguiçoso; sem
    # esta chamada a sessão é criada sem destino e falha no primeiro uso).
    # Vem antes das migrações para que uma DATABASE_URL ausente seja
    # reportada com mensagem clara, e não como erro interno do Alembic.
    get_engine()
    _run_migrations()
    return IAMService(SessionLocal)


def _ask_new_password() -> str:
    password = getpass.getpass("Nova senha: ")
    if password != getpass.getpass("Confirme a senha: "):
        raise IAMError("As senhas não coincidem.")
    return password


@contextmanager
def _logged_in(service: IAMService, username: str):
    """Autentica o usuário e garante o encerramento da sessão ao final do comando."""
    session: Session = service.authenticate(
        username, getpass.getpass(f"Senha de {username}: ")
    )
    try:
        yield session
    finally:
        service.logout(session)


def cmd_admin_init(args: Namespace) -> None:
    service = _service()
    if service.has_users():
        raise IAMError("O sistema já foi inicializado. Use 'user-add' com um ADMIN.")
    info = service.bootstrap_admin(args.username, _ask_new_password())
    console.print(f"[green]ADMIN inicial '{info.username}' criado com sucesso.[/green]")


def cmd_login(args: Namespace) -> None:
    service = _service()
    with _logged_in(service, args.username) as session:
        console.print(
            f"[green]Autenticado como '{session.username}' ({session.role.value}).[/green]"
        )


def cmd_user_add(args: Namespace) -> None:
    service = _service()
    with _logged_in(service, args.as_user) as session:
        # Verifica a permissão antes de pedir a senha do novo usuário.
        service.require_admin(
            session, action=AuditAction.USER_CREATE, resource_id=args.username
        )
        # Ainda não validado pela política de usernames: escapado para o Rich.
        console.print(f"Cadastrando '{escape(args.username)}' ({args.role.value}).")
        info = service.register_user(
            session, args.username, _ask_new_password(), args.role
        )
    console.print(
        f"[green]Usuário '{info.username}' ({info.role.value}) cadastrado.[/green]"
    )


def cmd_user_role(args: Namespace) -> None:
    service = _service()
    with _logged_in(service, args.as_user) as session:
        info = service.set_role(session, args.username, args.role)
    console.print(
        f"[green]Papel de '{info.username}' alterado para {info.role.value}.[/green]"
    )


def cmd_user_list(args: Namespace) -> None:
    service = _service()
    with _logged_in(service, args.as_user) as session:
        users = service.list_users(session)

    table = Table(title="Usuários cadastrados")
    table.add_column("Username")
    table.add_column("Papel")
    table.add_column("Criado em")
    table.add_column("ID", style="dim")
    for u in users:
        table.add_row(
            u.username, u.role.value, f"{u.created_at:%Y-%m-%d %H:%M}", u.user_id
        )
    console.print(table)


def cmd_change_password(args: Namespace) -> None:
    """Altera a senha do usuário e atualiza o envolvimento de suas chaves."""
    iam = _service()
    current_password = questionary.password("Senha atual:").ask()
    if not current_password:
        return

    new_password = questionary.password("Nova senha:").ask()
    if not new_password:
        return

    confirm_password = questionary.password("Confirme a nova senha:").ask()
    if new_password != confirm_password:
        console.print("[bold red]Erro:[/bold red] As senhas informadas não coincidem.")
        raise SystemExit(1)

    try:
        iam.change_password(args.username, current_password, new_password)
        console.print(
            Panel(
                f"[green]Senha de '{escape(args.username)}' alterada com sucesso![/green]\n"
                "[dim]Chave privada e permissões de arquivos atualizadas para a nova senha.[/dim]",
                title="[bold green]Alteração de Senha[/bold green]",
                expand=False,
            )
        )
    except (IAMError, RuntimeError) as e:
        console.print(f"[bold red]Erro:[/bold red] {escape(str(e))}")
        raise SystemExit(1) from e


def _role(value: str) -> Role:
    try:
        return Role(value.upper())
    except ValueError as err:
        raise ArgumentTypeError("papel deve ser ADMIN ou USER") from err


def register_iam_commands(subparsers) -> None:
    """Registra os subcomandos do módulo IAM no parser principal."""
    p = subparsers.add_parser(
        "admin-init", help="Cria o primeiro usuário ADMIN do sistema."
    )
    p.add_argument("-u", "--username", type=validate_str, required=True)
    p.set_defaults(func=cmd_admin_init)

    p = subparsers.add_parser("login", help="Valida as credenciais de um usuário.")
    p.add_argument("-u", "--username", type=validate_str, required=True)
    p.set_defaults(func=cmd_login)

    p = subparsers.add_parser(
        "user-add", help="Cadastra um novo usuário (apenas ADMIN)."
    )
    p.add_argument(
        "--as",
        dest="as_user",
        type=validate_str,
        required=True,
        metavar="ADMIN",
        help="Username do ADMIN que executa a operação.",
    )
    p.add_argument("-u", "--username", type=validate_str, required=True)
    p.add_argument(
        "-r", "--role", type=_role, default=Role.USER, metavar="{ADMIN,USER}"
    )
    p.set_defaults(func=cmd_user_add)

    p = subparsers.add_parser(
        "user-role", help="Altera o papel de um usuário (apenas ADMIN)."
    )
    p.add_argument(
        "--as",
        dest="as_user",
        type=validate_str,
        required=True,
        metavar="ADMIN",
        help="Username do ADMIN que executa a operação.",
    )
    p.add_argument("-u", "--username", type=validate_str, required=True)
    p.add_argument("-r", "--role", type=_role, required=True, metavar="{ADMIN,USER}")
    p.set_defaults(func=cmd_user_role)

    p = subparsers.add_parser(
        "user-list", help="Lista os usuários cadastrados (apenas ADMIN)."
    )
    p.add_argument(
        "--as",
        dest="as_user",
        type=validate_str,
        required=True,
        metavar="ADMIN",
        help="Username do ADMIN que executa a operação.",
    )
    p.set_defaults(func=cmd_user_list)

    parser_passwd = subparsers.add_parser(
        "change-password",
        help="Altera a senha de um usuário e re-encripta suas chaves",
        formatter_class=RichHelpFormatter,
    )
    parser_passwd.add_argument("-u", "--username", type=validate_str, required=True)
    parser_passwd.set_defaults(func=cmd_change_password)


def prompt_iam_commands() -> None:
    """Exibe o menu interativo de Gestão de usuários (IAM)"""

    str_val = questionary_validator(validate_str)

    action = questionary.select(
        "Gestão de Usuários (IAM) - Escolha uma ação:",
        choices=[
            questionary.Choice(
                "admin-init | Cria o primeiro usuário ADMIN", value="admin-init"
            ),
            questionary.Choice(
                "login | Valida as credenciais de um usuário", value="login"
            ),
            questionary.Choice(
                "user-add | Cadastra um novo usuário (APENAS ADMIN)", value="user-add"
            ),
            questionary.Choice(
                "user-role | Altera o cargo de um usuário (APENAS ADMIN)",
                value="user-role",
            ),
            questionary.Choice(
                "user-list | Lista todos os usuários cadastrados (APENAS ADMIN)",
                value="user-list",
            ),
            questionary.Choice(
                "change-password | Altera a senha de um usuário",
                value="change-password",
            ),
            questionary.Separator(),
            questionary.Choice("<-- Voltar", value=None),
        ],
    ).ask()

    if action is None:
        return

    match action:
        case "admin-init":
            username = questionary.text(
                "Username do primeiro ADMIN:", validate=str_val
            ).ask()
            if username is None:
                return
            cmd_admin_init(Namespace(username=validate_str(username)))

        case "login":
            username = questionary.text("Username:", validate=str_val).ask()
            if username is None:
                return
            cmd_login(Namespace(username=validate_str(username)))

        case "user-add":
            answers = questionary.form(
                as_user=questionary.text("Username do ADMIN: ", validate=str_val),
                username=questionary.text(
                    "Username do novo usuário: ", validate=str_val
                ),
                role=questionary.select(
                    "Cargo:",
                    choices=[
                        questionary.Choice("USER", value=Role.USER),
                        questionary.Choice("ADMIN", value=Role.ADMIN),
                    ],
                    default=Role.USER,
                ),
            ).ask()

            if not answers:
                return

            cmd_user_add(
                Namespace(
                    as_user=validate_str(answers["as_user"]),
                    username=validate_str(answers["username"]),
                    role=answers["role"],
                )
            )

        case "user-role":
            answers = questionary.form(
                as_user=questionary.text("Username do ADMIN:", validate=str_val),
                username=questionary.text(
                    "Username do usuário a ter o papel alterado:", validate=str_val
                ),
                role=questionary.select(
                    "Novo cargo:",
                    choices=[
                        questionary.Choice("ADMIN", value=Role.ADMIN),
                        questionary.Choice("USER", value=Role.USER),
                    ],
                ),
            ).ask()

            if not answers:
                return

            cmd_user_role(
                Namespace(
                    as_user=validate_str(answers["as_user"]),
                    username=validate_str(answers["username"]),
                    role=validate_str(answers["role"]),
                )
            )

        case "user-list":
            as_user = questionary.text("Username do ADMIN: ", validate=str_val).ask()
            if as_user is None:
                return
            cmd_user_list(Namespace(as_user=validate_str(as_user)))

        case "change-password":
            username = questionary.text("Username:", validate=str_val).ask()
            if not username:
                return
            cmd_change_password(Namespace(username=validate_str(username)))
