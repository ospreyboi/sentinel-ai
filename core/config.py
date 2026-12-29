"""Central configuration. Every service reads settings from environment variables (or .env)."""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_env: str = "development"  # development | production

    # --- Database ---------------------------------------------------------
    database_url: str = "postgresql+psycopg://sentinel:sentinel@localhost:5432/sentinel"
    # Migrations (DDL) may run as the schema owner while the app uses a data-only account.
    # Unset = migrate with database_url (fine for local development).
    migration_database_url: str | None = None
    # When set, `scripts.migrate` creates/updates the least-privilege role `app_db_user`
    # (no DDL, no superuser, append-only audit log) for the API and MCP server.
    app_db_user: str = "sentinel_app"
    app_db_password: str | None = None
    tenant_id: str = "acme"

    # --- MCP server -------------------------------------------------------
    # container networking (the DNS-rebinding guard needs it); the port is not published in prod
    mcp_host: str = "0.0.0.0"  # noqa: S104  # nosec B104
    mcp_port: int = 8001
    mcp_url: str = "http://localhost:8001/mcp"
    # Service tokens. Each token maps to exactly one role on the MCP server.
    mcp_agent_token: str = "dev-agent-token-change-me"  # noqa: S105 - dev default, override in .env
    mcp_analyst_token: str = "dev-analyst-token-change-me"  # noqa: S105

    # --- Backend / frontend -----------------------------------------------
    backend_url: str = "http://localhost:8000"

    # --- Sign-in (Milestone 1) ---------------------------------------------
    # Browser origins allowed to call the API with a session cookie (CORS + CSRF Origin check).
    frontend_origin: str = "http://localhost:8501,http://localhost:5173"
    session_cookie_name: str = "sentinel_session"
    csrf_cookie_name: str = "sentinel_csrf"
    session_ttl_hours: int = 8  # absolute lifetime
    session_idle_minutes: int = 30  # signed out after this long without activity
    cookie_secure: bool = False  # MUST be true behind HTTPS (production)
    cookie_samesite: str = "lax"
    login_max_failures: int = 5  # per email or per IP ...
    login_window_minutes: int = 15  # ... within this window, then HTTP 429

    # --- User management (Milestone 2) -------------------------------------
    # Public address of the console, used in setup links. Unset = first FRONTEND_ORIGIN.
    console_url: str | None = None
    setup_link_ttl_hours: int = 72

    # Demo accounts (admin/analyst/viewer @demo.sentinel) created by `make seed`.
    # Keep demo_mode false for any deployment that watches a real website.
    demo_mode: bool = True
    demo_password: str = "SentinelDemo!2026"  # noqa: S105 - public demo credential by design

    # --- Website sensor (POST /api/ingest/web) -----------------------------
    # Shared secret the website middleware sends in X-Ingest-Token.
    ingest_token: str = "dev-ingest-token-change-me"  # noqa: S105 - dev default, override in .env
    web_burst_threshold: int = 60  # requests from one IP within 5 minutes = burst
    web_alert_bucket_min: int = 10  # at most one alert per IP per 10-minute window
    web_settle_s: int = 20  # wait this long after the first probe so the whole burst is investigated
    ingest_rate_per_min: int = 1200  # protects the endpoint itself from floods

    # --- LLM --------------------------------------------------------------
    # "<provider>:<model>", e.g. "groq:llama-3.3-70b-versatile",
    # "google_genai:gemini-2.5-flash", "anthropic:claude-haiku-4-5".
    # Empty = no LLM; the agent falls back to deterministic templates.
    llm_model: str = ""
    llm_timeout_s: int = 45

    # --- RAG --------------------------------------------------------------
    embedding_backend: str = "fastembed"  # "fastembed" (real) or "hash" (tests/CI, no download)
    embedding_model: str = "BAAI/bge-small-en-v1.5"
    embedding_dim: int = 384

    @property
    def checkpoint_url(self) -> str:
        """psycopg-style URL for the LangGraph Postgres checkpointer."""
        return self.database_url.replace("postgresql+psycopg://", "postgresql://")


@lru_cache
def get_settings() -> Settings:
    return Settings()
