from minio import Minio

from app.core.config import settings

_bucket_verified = False


def get_silo_client() -> Minio:
    """
    Retorna o cliente SILO autenticado com a conta de serviço da aplicação
    e garante que o bucket privado exista.
    """
    global _bucket_verified
    client = Minio(
        endpoint=settings.SILO_ENDPOINT,
        access_key=settings.SILO_APP_ACCESS_KEY,
        secret_key=settings.SILO_APP_SECRET_KEY,
        secure=settings.SILO_SECURE,
    )
    if not _bucket_verified:
        if not client.bucket_exists(settings.SILO_BUCKET):
            client.make_bucket(settings.SILO_BUCKET, object_lock=True)
        _bucket_verified = True
    return client