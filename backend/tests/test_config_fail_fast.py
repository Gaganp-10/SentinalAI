import pytest
from pydantic import ValidationError
from sqlalchemy import create_engine, make_url
from backend.utils.config import Settings

def test_config_allows_defaults_in_development():
    """In development mode, default development credentials and keys are permitted."""
    cfg = Settings(
        ENV="development",
        SECRET_KEY="dev-secret-key-change-later",
        POSTGRES_PASSWORD="postgres",
    )
    assert cfg.ENV == "development"
    assert cfg.POSTGRES_PASSWORD == "postgres"

def test_config_fails_in_production_if_secret_key_is_default():
    """In production mode, default placeholder SECRET_KEY values must fail validation."""
    with pytest.raises(ValidationError) as excinfo:
        Settings(
            ENV="production",
            SECRET_KEY="SUPER_SECRET_KEY_CHANGE_ME_IN_PRODUCTION_1234567890",
            POSTGRES_PASSWORD="strong_custom_password_123!",
        )
    assert "SECRET_KEY" in str(excinfo.value)

def test_config_fails_in_production_if_secret_key_too_short():
    """In production mode, SECRET_KEY shorter than 32 characters must fail validation."""
    with pytest.raises(ValidationError) as excinfo:
        Settings(
            ENV="production",
            SECRET_KEY="short-secret-key-too-small",
            POSTGRES_PASSWORD="strong_custom_password_123!",
        )
    assert "at least 32 characters" in str(excinfo.value)

def test_config_fails_in_production_if_postgres_password_is_default():
    """In production mode, default 'postgres' database password must fail validation."""
    with pytest.raises(ValidationError) as excinfo:
        Settings(
            ENV="production",
            SECRET_KEY="valid_production_secret_key_at_least_32_characters_long",
            POSTGRES_PASSWORD="postgres",
        )
    assert "POSTGRES_PASSWORD" in str(excinfo.value)

def test_config_fails_in_production_if_postgres_password_is_empty():
    """In production mode, empty database password must fail validation."""
    with pytest.raises(ValidationError) as excinfo:
        Settings(
            ENV="production",
            SECRET_KEY="valid_production_secret_key_at_least_32_characters_long",
            POSTGRES_PASSWORD="",
        )
    assert "POSTGRES_PASSWORD" in str(excinfo.value)

def test_config_fails_in_production_if_database_url_has_postgres_default():
    """In production mode, DATABASE_URL containing default 'postgres' password must fail."""
    with pytest.raises(ValidationError) as excinfo:
        Settings(
            ENV="production",
            SECRET_KEY="valid_production_secret_key_at_least_32_characters_long",
            POSTGRES_PASSWORD="custom_password_123",
            DATABASE_URL="postgresql://postgres:postgres@db:5432/secdetector",
        )
    assert "DATABASE_URL" in str(excinfo.value)

def test_config_succeeds_in_production_with_valid_secure_values():
    """In production mode, strong SECRET_KEY and non-default password succeed."""
    cfg = Settings(
        ENV="production",
        SECRET_KEY="a_strong_and_cryptographically_secure_random_key_production_32chars",
        POSTGRES_PASSWORD="super_secure_pg_password_987#",
        DATABASE_URL="postgresql://postgres:super_secure_pg_password_987#@db:5432/secdetector",
    )
    assert cfg.ENV == "production"
    assert cfg.POSTGRES_PASSWORD == "super_secure_pg_password_987#"


@pytest.mark.parametrize(
    ("raw_url", "expected_url"),
    [
        (
            "postgres://user:pass@db:5432/secdetector",
            "postgresql+psycopg2://user:pass@db:5432/secdetector",
        ),
        (
            "postgresql://user:pass%231@db:5432/secdetector?sslmode=require&connect_timeout=5",
            "postgresql+psycopg2://user:pass%231@db:5432/secdetector?sslmode=require&connect_timeout=5",
        ),
        (
            "POSTGRES://user:pass@db:5432/secdetector",
            "postgresql+psycopg2://user:pass@db:5432/secdetector",
        ),
        (
            "PostgreSQL://user:pass@db:5432/secdetector",
            "postgresql+psycopg2://user:pass@db:5432/secdetector",
        ),
        (
            "postgresql+psycopg2://user:pass@db:5432/secdetector?sslmode=verify-full",
            "postgresql+psycopg2://user:pass@db:5432/secdetector?sslmode=verify-full",
        ),
        (
            "postgresql+asyncpg://user:pass@db:5432/secdetector",
            "postgresql+asyncpg://user:pass@db:5432/secdetector",
        ),
        (
            "postgresql+psycopg://user:pass@db:5432/secdetector",
            "postgresql+psycopg://user:pass@db:5432/secdetector",
        ),
        ("sqlite://", "sqlite://"),
        ("sqlite:///./test.db", "sqlite:///./test.db"),
    ],
)
def test_sqlalchemy_database_uri_normalizes_schemes(raw_url: str, expected_url: str):
    """Verify PostgreSQL URLs normalize to psycopg2 while preserving explicit drivers and SQLite."""
    cfg = Settings(_env_file=None, ENV="development", DATABASE_URL=raw_url)
    assert cfg.sqlalchemy_database_uri == expected_url


def test_sqlalchemy_database_uri_component_fallback_uses_psycopg2():
    """Verify component-based PostgreSQL URI construction emits postgresql+psycopg2://."""
    cfg = Settings(
        _env_file=None,
        ENV="development",
        DATABASE_URL=None,
        POSTGRES_USER="custom_user",
        POSTGRES_PASSWORD="custom_password",
        POSTGRES_SERVER="pg-host:5433",
        POSTGRES_DB="custom_db",
    )
    assert cfg.sqlalchemy_database_uri == "postgresql+psycopg2://custom_user:custom_password@pg-host:5433/custom_db"


def test_sqlalchemy_database_uri_engine_and_libpq_dsn_conversion():
    """Verify normalized URLs instantiate psycopg2 engines and round-trip to libpq DSNs."""
    cfg = Settings(
        _env_file=None,
        ENV="development",
        DATABASE_URL="postgresql://user:pass%23word@db.example:5433/secdetector?sslmode=require&connect_timeout=5",
    )
    sa_url = make_url(cfg.sqlalchemy_database_uri)
    assert sa_url.drivername == "postgresql+psycopg2"

    test_engine = create_engine(sa_url)
    try:
        assert test_engine.dialect.driver == "psycopg2"
    finally:
        test_engine.dispose()

    libpq_dsn = sa_url.set(drivername="postgresql").render_as_string(hide_password=False)
    assert libpq_dsn.startswith("postgresql://user:pass%23word@db.example:5433/secdetector?")
    libpq_url = make_url(libpq_dsn)
    assert libpq_url.username == "user"
    assert libpq_url.password == "pass#word"
    assert libpq_url.host == "db.example"
    assert libpq_url.port == 5433
    assert libpq_url.database == "secdetector"
    assert libpq_url.query == {"sslmode": "require", "connect_timeout": "5"}
