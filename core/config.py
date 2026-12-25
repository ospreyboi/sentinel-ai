"""Central configuration. Every service reads settings from environment variables (or .env)."""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # --- Database ---------------------------------------------------------
    database_url: str = "postgresql+psycopg://sentinel:sentinel@localhost:5432/sentinel"
    tenant_id: str = "acme"

    # --- MCP server -------------------------------------------------------
    mcp_host: str = "0.0.0.0"  # noqa: S104 - container networking; not published in prod
    mcp_port: int = 8001
    mcp_url: str = "http://localhost:8001/mcp"
    # Service tokens. Each token maps to exactly one role on the MCP server.
    mcp_agent_token: str = "dev-agent-token-change-me"  # noqa: S105 - dev default, override in .env
    mcp_analyst_token: str = "dev-analyst-token-change-me"  # noqa: S105

    # --- Backend / frontend -----------------------------------------------
    backend_url: str = "http://localhost:8000"
    cors_origins: str = "http://localhost:8501"

    # Demo analyst API keys (seeded into the users table as SHA-256 hashes).
    demo_key_l1: str = "l1-demo-key"
    demo_key_l2: str = "l2-demo-key"
    demo_key_manager: str = "mgr-demo-key"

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
