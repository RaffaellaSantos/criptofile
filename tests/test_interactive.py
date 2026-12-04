"""Testes dos menus interativos (questionary) da CLI e rotas afins.

Os prompts são scriptados: cada `questionary.<kind>()` consome a próxima
resposta de `qscript(...)`; `None` simula Ctrl-C/EOF (o `.ask()` devolve
None). O banco é o SQLite em memória da fixture `iam_env`.
"""

import argparse

import pytest
from conftest import ADMIN_PW

from app.cli import arguments, iam_commands
from app.cli.audit_commands import prompt_audit_commands
from app.cli.file_cryptography_commands import prompt_file_cryptography_commands
from app.cli.iam_commands import prompt_iam_commands
from app.model.user_model import Role


# Modo interativo: loop principal (app.cli.arguments) ----------------------- #
def test_interactive_mode_ends_when_menu_is_closed(qscript, capsys):
    qscript(None)  # menu principal fechado (Ctrl-C/EOF)

    arguments.run_interactive()

    out = capsys.readouterr().out
    assert "CriptoFile CLI" in out
    assert "Encerando" in out


@pytest.mark.parametrize(
    "module,prompt_answer",
    [("iam", None), ("crypto", None), ("audit", None)],
    ids=["iam", "crypto", "audit"],
)
def test_interactive_mode_dispatches_module_and_returns(qscript, capsys, module, prompt_answer):
    """Cada módulo abre seu submenu; fechar o submenu volta ao menu principal."""
    qscript(module, prompt_answer)  # escolhe módulo, depois fecha o submenu

    arguments.run_interactive()

    out = capsys.readouterr().out
    assert "Encerando" in out


def test_interactive_mode_shows_file_info(qscript, capsys, tmp_path):
    src = tmp_path / "doc.pdf"
    src.write_bytes(b"conteudo")
    qscript("info", str(src), None)  # "info" -> caminho -> fecha o submenu

    arguments.run_interactive()

    out = capsys.readouterr().out
    assert "Informações Iniciais do Arquivo" in out
    assert "Encerando" in out


# Detalhes de um arquivo (menu "info") -------------------------------------- #
def test_prompt_file_info_cancelled_returns_without_output(qscript, capsys):
    qscript(None)  # caminho cancelado

    arguments.prompt_file_info()

    assert "Informações Iniciais" not in capsys.readouterr().out


def test_prompt_file_info_shows_details(qscript, capsys, tmp_path):
    src = tmp_path / "relatorio.pdf"
    src.write_bytes(b"conteudo")
    qscript(str(src))

    arguments.prompt_file_info()

    assert "Informações Iniciais do Arquivo" in capsys.readouterr().out


# Comando change-password (prompts questionary, não getpass) ---------------- #
def test_change_password_success(iam_env, qscript, capsys):
    from app.model.user_model import Role

    qscript(ADMIN_PW, "NovaSenha123", "NovaSenha123")

    iam_commands.cmd_change_password(argparse.Namespace(username="admin"))

    assert "alterada com sucesso" in capsys.readouterr().out
    admin = iam_env.iam.authenticate("admin", "NovaSenha123")
    assert admin.role == Role.ADMIN


def test_change_password_cancelled_with_empty_current_password(iam_env, qscript, capsys):
    qscript(None)  # senha atual cancelada

    iam_commands.cmd_change_password(argparse.Namespace(username="admin"))

    capsys.readouterr()  # nada quebra; o comando apenas retorna
    iam_env.iam.authenticate("admin", ADMIN_PW)


def test_change_password_mismatch_refused(iam_env, qscript, capsys, caplog):

    qscript(ADMIN_PW, "NovaSenha123", "Diferente123")

    with pytest.raises(SystemExit) as exit_:
        iam_commands.cmd_change_password(argparse.Namespace(username="admin"))
    assert exit_.value.code == 1

    out = capsys.readouterr().out
    assert "não coincidem" in out
    # Nada foi trocado: a senha antiga segue válida.
    iam_env.iam.authenticate("admin", ADMIN_PW)


def test_change_password_with_wrong_current_password(iam_env, qscript, capsys):
    qscript("Errada12345", "NovaSenha123", "NovaSenha123")

    with pytest.raises(SystemExit) as exit_:
        iam_commands.cmd_change_password(argparse.Namespace(username="admin"))
    assert exit_.value.code == 1
    assert "Usuário ou senha atual inválidos" in capsys.readouterr().out


# Menu de Gestão de Usuários (IAM) ------------------------------------------ #
def test_iam_menu_closed_returns(qscript):
    qscript(None)  # submenu fechado
    prompt_iam_commands()
    qscript("user-list", None)  # submenu fechado após escolha cancelada
    prompt_iam_commands()  # cancelamento do username não roda nada extra


def test_iam_menu_login_flow(iam_env, qscript, capsys):
    qscript("login", "admin")
    iam_env.passwords.append(ADMIN_PW)

    prompt_iam_commands()

    assert "Autenticado como 'admin' (ADMIN)" in capsys.readouterr().out


def test_iam_menu_cancelled_login_returns_to_menu(iam_env, qscript, capsys):
    """Cancelamento (Ctrl-C) na tela de username volta ao menu sem autenticar.
    (Antes da correção o comando rodava com username None, mesmo cancelado.)"""
    qscript("login", None)

    prompt_iam_commands()

    assert "Autenticado" not in capsys.readouterr().out


def test_iam_menu_user_add_flow(iam_env, qscript, capsys):
    qscript("user-add", {"as_user": "admin", "username": "carol", "role": Role.USER})
    iam_env.passwords.extend([ADMIN_PW, "Carol12345", "Carol12345"])

    prompt_iam_commands()

    assert "cadastrado" in capsys.readouterr().out
    iam_env.iam.authenticate("carol", "Carol12345")


def test_iam_menu_user_add_cancelled(iam_env, qscript, capsys):
    qscript("user-add", None)

    prompt_iam_commands()

    # Nenhum cadastro foi feito (a autenticação no fim do teste confirma).
    with pytest.raises(Exception, match="Usuário ou senha inválidos"):
        iam_env.iam.authenticate("carol", "Carol12345")


def test_iam_menu_user_list_flow(iam_env, qscript, capsys):
    qscript("user-list", "admin")
    iam_env.passwords.append(ADMIN_PW)

    prompt_iam_commands()

    assert "Usuários cadastrados" in capsys.readouterr().out


def test_iam_menu_change_password_cancelled_username(iam_env, qscript):
    qscript("change-password", None)

    prompt_iam_commands()  # apenas volta ao menu


# Menu de Criptografia e Arquivos ------------------------------------------- #
def test_crypto_menu_closed_returns(qscript):
    qscript(None)
    prompt_file_cryptography_commands()


def test_crypto_menu_genkeys_flow(iam_env, qscript, capsys):
    qscript("genkeys", {"username": "admin", "force": False})
    iam_env.passwords.append(ADMIN_PW)

    prompt_file_cryptography_commands()

    assert "Chaves geradas com sucesso" in capsys.readouterr().out


def test_crypto_menu_genkeys_cancelled(iam_env, qscript):
    qscript("genkeys", None)
    prompt_file_cryptography_commands()


def test_crypto_menu_encrypt_cancelled(iam_env, qscript):
    qscript("encrypt", None)
    prompt_file_cryptography_commands()


def test_crypto_menu_file_list_flow(iam_env, qscript, capsys):
    qscript("file-list", "admin")
    iam_env.passwords.append(ADMIN_PW)

    prompt_file_cryptography_commands()

    assert "Nenhum arquivo acessível" in capsys.readouterr().out


def test_crypto_menu_file_list_cancelled(iam_env, qscript):
    qscript("file-list", None)
    prompt_file_cryptography_commands()


def test_crypto_menu_verify_of_unknown_file_fails(iam_env, qscript, capsys):
    verify_path = "users/ninguem/nao-existe.enc"
    qscript("verify", {"path": verify_path, "username": "admin"})
    iam_env.passwords.append(ADMIN_PW)

    # A falha de resolução vira saída com código 1, como no modo não interativo.
    with pytest.raises(SystemExit) as exit_:
        prompt_file_cryptography_commands()
    assert exit_.value.code == 1
    assert "Erro" in capsys.readouterr().out


def test_crypto_menu_decrypt_and_share_cancelled(iam_env, qscript):
    qscript("decrypt", None)
    prompt_file_cryptography_commands()
    qscript("share", None)
    prompt_file_cryptography_commands()
    qscript("update", None)
    prompt_file_cryptography_commands()
    qscript("revoke", None)
    prompt_file_cryptography_commands()


# Menu de Auditoria e Logs -------------------------------------------------- #
def test_audit_menu_closed_returns(qscript):
    qscript(None)
    prompt_audit_commands()


def test_audit_menu_alert_test_flow(iam_env, qscript, capsys, monkeypatch):
    from app.core import notifier

    sent = []
    monkeypatch.setattr(notifier, "send_test_email", lambda **kw: sent.append(kw))
    qscript("alert-test", "admin")
    iam_env.passwords.append(ADMIN_PW)

    prompt_audit_commands()

    assert sent == [{"requested_by": "admin"}]
    assert "E-mail de teste enviado" in capsys.readouterr().out


def test_audit_menu_alert_test_cancelled(iam_env, qscript):
    qscript("alert-test", None)
    prompt_audit_commands()


def test_audit_menu_report_flow(iam_env, qscript, capsys):
    iam_env.passwords.append(ADMIN_PW)
    qscript(
        "audit-report",
        {"as_user": "admin", "user": "", "action_filter": None, "export": None},
    )

    prompt_audit_commands()

    out = capsys.readouterr().out
    assert "Relatório de Logs de Auditoria" in out


def test_audit_menu_report_with_json_export(iam_env, qscript, capsys, tmp_path):
    iam_env.passwords.append(ADMIN_PW)
    report = tmp_path / "saida" / "rel.json"
    qscript(
        "audit-report",
        {"as_user": "admin", "user": "admin", "action_filter": "LOGIN", "export": "json"},
        str(report),
    )

    prompt_audit_commands()

    assert report.exists()
    assert "Relatório exportado" in capsys.readouterr().out


