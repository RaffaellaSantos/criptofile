import argparse
import logging
from pathlib import Path

import questionary
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from app.cli.iam_commands import _logged_in, _service
from app.core import notifier
from app.core.config import settings
from app.model.audit_log_model import AuditAction, AuditLog, AuditStatus
from app.service.audit_service import AUDIT_TRUNCATED
from app.utils.prompt_helper import (
    questionary_optional_validator,
    questionary_validator,
)
from app.utils.validator import validate_str

logger = logging.getLogger(__name__)
console = Console()

DETAILS_MAX = 60


def _action(value: str) -> str:
    try:
        return AuditAction(value.upper()).value
    except ValueError as err:
        options = "|".join(a.value for a in AuditAction)
        raise argparse.ArgumentTypeError(f"ação deve ser uma de: {options}") from err


def cmd_audit_report(args: argparse.Namespace) -> None:
    if args.output and not args.export:
        console.print("[red]Erro:[/red] -o/--output requer --export {json,cef}.")
        raise SystemExit(2)

    service = _service()
    with _logged_in(service, args.as_user) as session:
        # A verificação antecede a exibição: registros adulterados são
        # sinalizados antes que o relatório seja apresentado.
        tampered = service.audit.verify_integrity()
        events = service.audit_report(
            session, username=args.user, action_type=args.action
        )

    if tampered:
        events_hit = [t for t in tampered if t != AUDIT_TRUNCATED]
        lines = []
        if events_hit:
            lines.append(
                f"[bold red]ATENÇÃO:[/bold red] {len(events_hit)} registro(s) do log foram "
                f"ADULTERADOS ou tiveram o evento anterior REMOVIDO.\n"
                f"Eventos comprometidos: {', '.join(t[:8] for t in events_hit)}"
            )
        if AUDIT_TRUNCATED in tampered:
            lines.append(
                "[bold red]ATENÇÃO:[/bold red] os eventos mais recentes do log foram "
                "REMOVIDOS (a ponta registrada da cadeia não existe mais no banco)."
            )
        console.print(
            Panel(
                "\n\n".join(lines),
                title="[bold red]Integridade do Log[/bold red]",
                expand=False,
            )
        )

    if args.export:
        content = _export_content(service, events, args.export)
        _write_export(content, args.output)
        return

    title = "Relatório de Logs de Auditoria"
    if args.user:
        title += f" — usuário: {escape(args.user)}"
    if args.action:
        title += f" — ação: {escape(args.action)}"

    table = Table(title=title)
    table.add_column("Data/Hora (UTC)")
    table.add_column("Usuário")
    table.add_column("Ação")
    table.add_column("Recurso")
    table.add_column("Status")
    table.add_column("Origem")
    table.add_column("Detalhes", style="dim", overflow="fold")
    # Campos do log vêm de entradas do usuário (nomes de arquivo, usernames
    # tentados no login): são escapados para que marcação do Rich embutida
    # neles não falsifique ou oculte linhas do relatório.
    for event in events:
        table.add_row(
            f"{event.timestamp:%Y-%m-%d %H:%M:%S}",
            escape(event.username or "-"),
            escape(event.action_type),
            escape(event.resource_id or "-"),
            _status(event),
            escape(f"{event.ip_address}@{event.hostname}") if event.hostname else "-",
            escape(event.details or "-"),
        )
    console.print(table)
    console.print(f"[green]{len(events)} evento(s) listado(s).[/green]")


def _export_content(service, events, fmt: str) -> str:
    """Serializa os eventos no formato de exportação pedido (JSON ou CEF)."""
    # export_json/export_cef vivem no AuditService (service.audit), não no IAMService.
    if fmt == "json":
        return service.audit.export_json(events)
    return service.audit.export_cef(events)


def _write_export(content: str, output: str | None) -> None:
    if output:
        path = Path(output)
        if path.exists() and path.is_dir():
            console.print(f"[red]Erro:[/red] '{escape(str(path))}' é um diretório.")
            raise SystemExit(2)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        console.print(f"[green]Relatório exportado para '{escape(str(path))}'.[/green]")
    else:
        # Saída crua: o console do Rich quebraria linhas longas e interpretaria
        # trechos entre colchetes como marcação, corrompendo JSON/CEF em pipes.
        print(content)


def _status(event: AuditLog) -> str:
    if event.status == "SUCCESS":
        return "[green]SUCCESS[/green]"
    return "[red]FAIL[/red]"


def cmd_alert_test(args: argparse.Namespace) -> None:
    """Envia um e-mail de teste ao técnico para validar a configuração SMTP."""
    service = _service()
    with _logged_in(service, args.as_user) as session:
        active = service.require_admin(session, action=AuditAction.ALERT_TEST)
        recipients = settings.ALERT_EMAIL_TO or "-"
        try:
            notifier.send_test_email(requested_by=active.username)
        except (RuntimeError, OSError) as err:
            # smtplib.SMTPException e falhas de rede são subclasses de OSError.
            service.audit.record(
                AuditAction.ALERT_TEST,
                user_id=active.user_id,
                username=active.username,
                status=AuditStatus.FAIL,
                details={"reason": f"{type(err).__name__}: {err}"},
            )
            console.print(
                f"[red]Falha ao enviar o e-mail de teste:[/red] {escape(str(err))}"
            )
            raise SystemExit(1) from err
        service.audit.record(
            AuditAction.ALERT_TEST,
            user_id=active.user_id,
            username=active.username,
            resource_id=recipients,
        )
    console.print(f"[green]E-mail de teste enviado para {escape(recipients)}.[/green]")


def prompt_audit_commands() -> None:
    """Exibe o menu interativo de Auditoria e Logs."""
    str_val = questionary_validator(validate_str)
    opt_str_val = questionary_optional_validator(validate_str)

    action = questionary.select(
        "Auditoria e Logs - Escolha uma ação:",
        choices=[
            questionary.Choice(
                "audit-report | Exibe ou exporta o relatório de logs (ADMIN)",
                value="audit-report",
            ),
            questionary.Choice(
                "alert-test   | Envia um e-mail de teste ao técnico (ADMIN)",
                value="alert-test",
            ),
            questionary.Separator(),
            questionary.Choice("<-- Voltar", value=None),
        ],
    ).ask()

    if action is None:
        return

    if action == "alert-test":
        as_user = questionary.text(
            "Username do ADMIN operador:", validate=str_val
        ).ask()
        if as_user is None:
            return
        cmd_alert_test(argparse.Namespace(as_user=validate_str(as_user)))
        return

    if action == "audit-report":
        action_choices = [
            questionary.Choice("Todas as ações (sem filtro)", value=None),
            *[questionary.Choice(a.value, value=a.value) for a in AuditAction],
        ]

        answers = questionary.form(
            as_user=questionary.text(
                "Username do ADMIN operador:",
                validate=str_val,
            ),
            user=questionary.text(
                "Filtrar por usuário (Opcional - Enter para todos):",
                validate=opt_str_val,
            ),
            action_filter=questionary.select(
                "Filtrar por tipo de ação:",
                choices=action_choices,
                default=None,
            ),
            export=questionary.select(
                "Formato de saída:",
                choices=[
                    questionary.Choice("Exibir tabela no terminal", value=None),
                    questionary.Choice("Exportar em JSON", value="json"),
                    questionary.Choice("Exportar em CEF", value="cef"),
                ],
                default=None,
            ),
        ).ask()

        if not answers or answers.get("as_user") is None or answers.get("user") is None:
            return

        output = None
        if answers["export"] is not None:
            raw_output = questionary.path(
                "Caminho do arquivo para salvar (Opcional - Enter para imprimir na"
                " tela):",
                validate=opt_str_val,
            ).ask()

            if raw_output is None:
                return

            output = validate_str(raw_output.strip()) if raw_output.strip() else None

        raw_user = answers["user"].strip()
        user_filter = validate_str(raw_user) if raw_user else None

        cmd_audit_report(
            argparse.Namespace(
                as_user=validate_str(answers["as_user"]),
                user=user_filter,
                action=answers["action_filter"],
                export=answers["export"],
                output=output,
            )
        )


def register_audit_commands(subparsers) -> None:
    """Registra os subcomandos do relatório de auditoria no parser principal."""
    p = subparsers.add_parser(
        "audit-report",
        help="Exibe o relatório completo de logs do sistema (apenas ADMIN).",
    )
    p.add_argument(
        "--as",
        dest="as_user",
        type=validate_str,
        required=True,
        metavar="ADMIN",
        help="Username do ADMIN que executa a operação.",
    )
    p.add_argument(
        "-u",
        "--user",
        type=validate_str,
        default=None,
        metavar="USER",
        help="Filtrar o relatório por usuário.",
    )
    p.add_argument(
        "-a",
        "--action",
        type=_action,
        default=None,
        metavar="{LOGIN,FILE_ENCRYPT,...}",
        help="Filtrar o relatório por tipo de ação.",
    )
    p.add_argument(
        "--export",
        choices=("json", "cef"),
        default=None,
        metavar="{json,cef}",
        help="Exportar o relatório no formato indicado em vez de exibir a tabela.",
    )
    p.add_argument(
        "-o",
        "--output",
        type=validate_str,
        default=None,
        metavar="FILE",
        help="Gravar a exportação no arquivo indicado (requer --export).",
    )
    p.set_defaults(func=cmd_audit_report)

    t = subparsers.add_parser(
        "alert-test",
        help="Envia um e-mail de teste ao técnico responsável (apenas ADMIN).",
    )
    t.add_argument(
        "--as",
        dest="as_user",
        type=validate_str,
        required=True,
        metavar="ADMIN",
        help="Username do ADMIN que executa a operação.",
    )
    t.set_defaults(func=cmd_alert_test)
