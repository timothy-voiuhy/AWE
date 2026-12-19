"""Compose feature routers and retain public dependency imports."""

from fastapi import APIRouter

from .routes import graph
from .routes import service_networks
from .routes import system
from .routes.dependencies import (
    get_ai_service,
    get_auth_service,
    get_browser_manager,
    get_docker_operation_manager,
    get_docker_service,
    get_intruder_job_manager,
    get_intruder_service,
    get_project_store,
    get_proxy_control,
    get_replay_service,
    get_repository_factory,
    get_terminal_manager,
    get_vault_service,
    get_websocket_client,
)  # noqa: F401
from .routes import authentication
from .routes import projects
from .routes import methodology
from .routes import results
from .routes import reports
from .routes import imports
from .routes import evidence
from .routes import traffic
from .routes import testing
from .routes import docker
from .routes import vault
from .routes import browser
from .routes import ai
from .routes import terminal
from .routes import run_outputs
from .routes import sessions
from .routes import pocs
from .routes import catalog_organization
from .routes import coverage

router = APIRouter()

router.include_router(graph.router)
router.include_router(service_networks.router)
router.include_router(system.router)
router.include_router(authentication.router)
router.include_router(projects.router)
router.include_router(methodology.router)
router.include_router(results.router)
router.include_router(reports.router)
router.include_router(imports.router)
router.include_router(evidence.router)
router.include_router(traffic.router)
router.include_router(testing.router)
router.include_router(docker.router)
router.include_router(vault.router)
router.include_router(browser.router)
router.include_router(ai.router)
router.include_router(terminal.router)
router.include_router(run_outputs.router)
router.include_router(sessions.router)
router.include_router(pocs.router)
router.include_router(catalog_organization.router)
router.include_router(coverage.router)

from .routes import backups
router.include_router(backups.router)

from .routes import notebook
router.include_router(notebook.router)

from .routes import proxy
router.include_router(proxy.router)

from .routes import models
router.include_router(models.router)
from .routes import docker_terminals
router.include_router(docker_terminals.router)
from .routes import routing
router.include_router(routing.router)
from .routes import websocket_live
router.include_router(websocket_live.router)
from .routes import crawler
router.include_router(crawler.router)
from .routes import static_analysis
router.include_router(static_analysis.router)

from .routes import mcp_control
router.include_router(mcp_control.router)

from .routes import agent_utilities
router.include_router(agent_utilities.router)

from .routes import browser_agent
router.include_router(browser_agent.router)
from .routes import sse
router.include_router(sse.router)
from .routes import collaborator
router.include_router(collaborator.router)
