from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

# Raiz do projeto (onde ficam alembic.ini e pyproject.toml).
PROJECT_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    """Configurações do Sistema"""

    POSTGRES_USER: str | None = "ps_user"
    POSTGRES_PASSWORD: str | None = "strong!password"
    POSTGRES_DB: str | None = "ps_db"
    POSTGRES_PORT: int | None = 5432
    # Sem padrão obrigatório: a ausência é reportada com mensagem clara por
    # `get_engine()` em vez de quebrar a importação da aplicação.
    DATABASE_URL: str | None = None
    # Chave (hex, 32 bytes) do HMAC que assina o log de auditoria.
    # Se ausente, uma chave é gerada uma única vez e guardada em .audit_key.
    AUDIT_HMAC_KEY: str | None = None
    # Diretório de dados locais (workspace/, .audit_key, app.log). Fixo para
    # que o resultado não dependa da pasta de onde o comando é executado;
    # padrão: a raiz do projeto. No Docker aponta para um volume persistente.
    CRIPTOFILE_HOME: str | None = None
    # Notificação por e-mail ao técnico responsável (eventos de segurança e
    # erros inesperados). Desativada enquanto SMTP_HOST ou ALERT_EMAIL_TO
    # estiverem vazios. ALERT_EMAIL_TO aceita vários endereços separados por vírgula.
    ALERT_EMAIL_TO: str | None = None
    ALERT_EMAIL_FROM: str | None = None
    SMTP_HOST: str | None = None
    SMTP_PORT: int = 587
    SMTP_USER: str | None = None
    SMTP_PASSWORD: str | None = None
    # STARTTLS na porta 587; SMTP_SSL=true para TLS direto (porta 465).
    SMTP_STARTTLS: bool = True
    SMTP_SSL: bool = False
    # Janela (s) em que o mesmo tipo de alerta não é reenviado; 0 desativa.
    ALERT_COOLDOWN_SECONDS: int = 300
    # Configurações do PGSTY SILO
    SILO_ENDPOINT: str = "localhost:9000"
    SILO_BUCKET: str = "vault-files"
    SILO_SECURE: bool = False
    SILO_APP_ACCESS_KEY: str = "criptofile_app_service"
    SILO_APP_SECRET_KEY: str = "SenhaSeguraAppStorage2026!"
    # .env da raiz do projeto, independentemente da pasta atual.
    model_config = SettingsConfigDict(env_file=PROJECT_ROOT / ".env", extra='ignore')


settings = Settings()


def data_dir() -> Path:
    """Diretório de dados locais (ver `CRIPTOFILE_HOME`), criado se preciso."""
    path = Path(settings.CRIPTOFILE_HOME) if settings.CRIPTOFILE_HOME else PROJECT_ROOT
    path.mkdir(parents=True, exist_ok=True)
    return path.resolve()
