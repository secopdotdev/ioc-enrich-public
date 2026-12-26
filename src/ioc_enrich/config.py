"""Settings — loaded from environment variables and optional .env file.

All key fields use SecretStr — never serialized, logged, or in repr().
Missing key → source auto-disabled (not an error; that source reports no_api_key).

Note on env prefixes: API key env vars have no prefix (VT_API_KEY etc.);
behaviour/tuning vars use IOCENRICH_ prefix. pydantic-settings does not
support per-field prefix overrides in a single model; we work around this
by using env_prefix="" for the whole model and using explicit validation_alias
for each behaviour field.
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings.

    API keys: VT_API_KEY, ABUSEIPDB_API_KEY, OTX_API_KEY, ABUSECH_AUTH_KEY,
              GREYNOISE_API_KEY (no prefix)
    Behaviour: IOCENRICH_COMMERCIAL_SAFE, IOCENRICH_ENABLED_SOURCES, etc.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    # --- API keys (no prefix; key name = field name uppercased) ---
    vt_api_key: SecretStr | None = Field(default=None, validation_alias="VT_API_KEY")
    abuseipdb_api_key: SecretStr | None = Field(
        default=None, validation_alias="ABUSEIPDB_API_KEY"
    )
    otx_api_key: SecretStr | None = Field(default=None, validation_alias="OTX_API_KEY")
    abusech_auth_key: SecretStr | None = Field(default=None, validation_alias="ABUSECH_AUTH_KEY")
    greynoise_api_key: SecretStr | None = Field(
        default=None, validation_alias="GREYNOISE_API_KEY"
    )

    # --- Behaviour flags (IOCENRICH_ prefix) ---
    commercial_safe: Annotated[bool, Field(validation_alias="IOCENRICH_COMMERCIAL_SAFE")] = False
    enabled_sources: Annotated[
        list[str] | None, Field(validation_alias="IOCENRICH_ENABLED_SOURCES")
    ] = None
    cache_enabled: Annotated[bool, Field(validation_alias="IOCENRICH_CACHE_ENABLED")] = True
    output_format: Annotated[
        Literal["table", "json"], Field(validation_alias="IOCENRICH_FORMAT")
    ] = "table"

    # --- HTTP tuning (IOCENRICH_ prefix) ---
    http_timeout_connect: Annotated[
        float, Field(validation_alias="IOCENRICH_HTTP_TIMEOUT_CONNECT")
    ] = 5.0
    http_timeout_read: Annotated[
        float, Field(validation_alias="IOCENRICH_HTTP_TIMEOUT_READ")
    ] = 15.0

    @field_validator("enabled_sources", mode="before")
    @classmethod
    def _coerce_enabled_sources(cls, v: object) -> list[str] | None:
        """Treat empty string as None; comma-split non-empty string values.

        pydantic-settings passes env var values as raw strings.  An empty
        IOCENRICH_ENABLED_SOURCES="" should mean "not set" (None = all sources),
        not "empty list" (which would disable every source).
        """
        if v is None:
            return None
        if isinstance(v, str):
            stripped = v.strip()
            if not stripped:
                return None
            return [s.strip() for s in stripped.split(",") if s.strip()]
        # Already a list (passed directly in tests)
        return list(v)  # type: ignore[arg-type]


_settings_instance: Settings | None = None


def get_settings() -> Settings:
    """Return the singleton Settings instance."""
    global _settings_instance  # noqa: PLW0603
    if _settings_instance is None:
        _settings_instance = Settings()
    return _settings_instance


def reset_settings() -> None:
    """Reset the settings singleton (for testing)."""
    global _settings_instance  # noqa: PLW0603
    _settings_instance = None
