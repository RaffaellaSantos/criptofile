"""Testes dos conversores de validador argparse -> questionary (prompt_helper)."""


import pytest

from app.utils.prompt_helper import (
    questionary_optional_validator,
    questionary_validator,
)
from app.utils.validator import validate_path, validate_str


def _asks(fn, text: str):
    value = fn(text)
    assert value is True or isinstance(value, str)
    return value


# Obrigatório: vazio não é aceito ------------------------------------------- #
def test_validator_refuses_empty_text():
    validator = questionary_validator(validate_str)
    result = validator("")
    assert isinstance(result, str) and "vazio" in result.lower()


def test_validator_accepts_valid_text():
    validator = questionary_validator(validate_str)
    assert validator("alice") is True


def test_validator_returns_error_message_from_argparse_validation(tmp_path):
    validator = questionary_validator(validate_path)
    message = validator(str(tmp_path / "inexistente.pdf"))
    assert "não foi encontrado" in message


def test_validator_accepts_existing_path(tmp_path):
    path = tmp_path / "doc.pdf"
    path.write_bytes(b"conteudo")
    validator = questionary_validator(validate_path)
    assert validator(str(path)) is True


# Opcional: vazio é aceito, mas texto inválido continua recusado ------------ #
@pytest.mark.parametrize("text", ["", "   ", "\t"])
def test_optional_validator_accepts_empty(text):
    validator = questionary_optional_validator(validate_str)
    assert validator(text) is True


def test_optional_validator_rejects_invalid_path(tmp_path):
    validator = questionary_optional_validator(validate_path)
    message = validator(str(tmp_path / "nada.enc"))
    assert isinstance(message, str)


def test_optional_validator_accepts_valid_text():
    validator = questionary_optional_validator(validate_str)
    assert validator("bob") is True
