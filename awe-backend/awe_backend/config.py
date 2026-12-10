from functools import lru_cache
from pathlib import Path

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="AWE_", extra="ignore")

    app_name: str = "AWE Backend"
    environment: str = "development"
    api_prefix: str = "/api/v1"
    workspace_dir: Path = Field(default=Path.home() / "AWE" / "AtomProjects")
    docker_workspace_dir: Path = Path("/home/user/AWE/.awe-projects")
    legacy_src_dir: Path = Field(
        default=Path(__file__).resolve().parents[2] / "src"
    )
    mongo_uri: str = "mongodb://localhost:27017"
    auth_enabled: bool = True
    secret_key: str = "development-only-change-me"
    admin_password_hash: str = ""
    e2e_username: str = ""
    e2e_password_hash: str = ""
    auth_file: Path = Field(default=Path.home() / ".config" / "awe" / "auth.json")
    session_ttl_seconds: int = 43200
    secure_cookies: bool = False
    desktop_port: int = Field(default=33153, ge=1024, le=65535)
    mcp_enabled: bool = True
    mcp_store_path: Path | None = None
    mcp_allowed_hosts: list[str] = ["localhost", "localhost:*", "127.0.0.1", "127.0.0.1:*", "[::1]", "[::1]:*"]
    mcp_allowed_origins: list[str] = ["http://localhost", "http://localhost:*", "http://127.0.0.1", "http://127.0.0.1:*"]
    mcp_max_request_bytes: int = Field(default=16 * 1024 * 1024, ge=1024, le=128 * 1024 * 1024)
    mcp_inline_result_bytes: int = Field(default=128 * 1024, ge=1024, le=1024 * 1024)
    mcp_max_result_bytes: int = Field(default=64 * 1024 * 1024, ge=1024, le=1024 ** 3)
    mcp_max_concurrent_calls: int = Field(default=8, ge=1, le=128)
    mcp_call_timeout_seconds: int = Field(default=120, ge=1, le=3600)
    mcp_audit_retention_days: int = Field(default=90,ge=1,le=3650)
    browser_proxy_enabled: bool = True
    crawler_browser_executable: str = ""
    crawler_max_workers: int = Field(default=2, ge=1, le=16)
    crawler_worker_cpu_cores: int = Field(default=1, ge=0, le=256)
    crawler_worker_nice: int = Field(default=10, ge=0, le=19)
    crawler_worker_shutdown_seconds: int = Field(default=10, ge=2, le=60)
    tor_gateway_image: str = "awe/tor-gateway:1"
    tor_docker_network: str = ""
    tor_memory_limit: str = "256m"
    tor_bootstrap_timeout: int = Field(default=120, ge=5, le=600)
    browser_proxy_host: str = "127.0.0.1"
    browser_proxy_port: int = 8080
    proxy_control_host: str = "127.0.0.1"
    proxy_control_port: int = 0
    proxy_advertise_host: str = "localhost"
    proxy_public_port: int = 8080
    proxy_username: str = ""
    proxy_password: str = ""
    session_max_per_project: int = 4
    session_idle_seconds: int = 3600
    docker_terminal_max_sessions: int = Field(default=16, ge=1, le=128)
    docker_terminal_shell_image: str = "busybox:1.37.0-musl"
    callback_bind_host: str = "127.0.0.1"
    callback_advertise_host: str = "127.0.0.1"
    callback_port_start: int = 45000
    callback_port_end: int = 45009
    pty_runner_path: Path = Path("/usr/local/lib/awe/pty-runner")
    run_log_max_bytes: int = 100 * 1024 * 1024
    run_artifact_max_bytes: int = 1024 ** 3
    backup_max_upload_bytes: int = 1024 ** 3
    backup_max_unpacked_bytes: int = 4 * 1024 ** 3
    proxy_certificate_path: Path = Path("/data/proxy/AWE/proxycert/CA/rootCACert.pem")

    @model_validator(mode="after")
    def validate_production_security(self):
        if self.mcp_store_path is None:
            self.mcp_store_path = self.workspace_dir / '.awe-mcp' / 'access.sqlite3'
        if bool(self.e2e_username) != bool(self.e2e_password_hash):
            raise ValueError("AWE_E2E_USERNAME and AWE_E2E_PASSWORD_HASH must be set together")
        if self.e2e_username == "admin" and self.admin_password_hash:
            raise ValueError("AWE_E2E_USERNAME must differ from the admin username")
        if self.environment == "production":
            if self.secret_key == "development-only-change-me" or len(self.secret_key) < 32:
                raise ValueError("AWE_SECRET_KEY must be at least 32 characters in production")
            if not self.secure_cookies:
                raise ValueError("AWE_SECURE_COOKIES must be true in production")
        return self
    allowed_origins: list[str] = ["http://localhost:5173"]


@lru_cache
def get_settings() -> Settings:
    return Settings()
