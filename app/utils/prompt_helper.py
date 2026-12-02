import argparse
from collections.abc import Callable


def questionary_validator(argparse_fn: Callable):
    """Converte um validador do argparse em um validador questionary"""

    def _validate(text: str):
        if not text or not text.strip():
            return 'Esse campo não pode ficar vazio.'
        try:
            argparse_fn(text)
            return True
        except (argparse.ArgumentTypeError, ValueError) as err:
            return str(err)

    return _validate

def questionary_optional_validator(argparse_fn: Callable):
  """Permite campo vazio, mas valida se o usuário digitar algo."""

  def _validate(text: str):
    if not text or not text.strip():
      return True
    try:
      argparse_fn(text)
      return True
    except (argparse.ArgumentTypeError, ValueError) as err:
      return str(err)

  return _validate