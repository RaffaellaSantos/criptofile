"""Testes do cliente do SILO (app.core.storage_config) com Minio substituído."""

import pytest

from app.core import storage_config
from app.core.config import settings


class FakeMinio:
    def __init__(self, endpoint, access_key, secret_key, secure):
        self.endpoint = endpoint
        self.access_key = access_key
        self.secret_key = secret_key
        self.secure = secure
        self.made_buckets = []

    def bucket_exists(self, bucket):
        return self._exists

    def make_bucket(self, bucket, **kwargs):
        self.made_buckets.append((bucket, kwargs))


@pytest.fixture
def client(monkeypatch):
    storage_config._bucket_verified = False
    fake = FakeMinio("localhost:9000", "app", "segredo", True)
    fake._exists = False
    fake.last_kwargs = {}
    # `get_silo_client` instancia `Minio(...)` no momento da chamada: o
    # substituto é o retorno de uma fábrica que guarda os parâmetros.
    monkeypatch.setattr(
        storage_config,
        "Minio",
        lambda **kwargs: (fake.last_kwargs.update(kwargs) is None and fake) or fake,
    )
    monkeypatch.setattr(settings, "SILO_ENDPOINT", "silo.exemplo.test:9000")
    monkeypatch.setattr(settings, "SILO_APP_ACCESS_KEY", "app")
    monkeypatch.setattr(settings, "SILO_APP_SECRET_KEY", "segredo")
    monkeypatch.setattr(settings, "SILO_SECURE", True)
    monkeypatch.setattr(settings, "SILO_BUCKET", "vault-files")
    return fake


def test_client_is_built_with_service_credentials(client):
    storage_config.get_silo_client()

    assert client.last_kwargs == {
        "endpoint": "silo.exemplo.test:9000",
        "access_key": "app",
        "secret_key": "segredo",
        "secure": True,
    }


def test_missing_bucket_is_created_with_object_lock_once(client):
    get_silo_client = storage_config.get_silo_client

    get_silo_client()
    get_silo_client()

    # `bucket_exists == False` uma única vez: cria com Object Lock e revalida.
    assert client.made_buckets == [("vault-files", {"object_lock": True})]


def test_existing_bucket_is_not_recreated(client):
    client._exists = True
    get_silo_client = storage_config.get_silo_client

    get_silo_client()
    get_silo_client()
    get_silo_client()

    assert client.made_buckets == []
