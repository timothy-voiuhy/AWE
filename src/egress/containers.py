"""The single network policy used by every project tool container launcher."""
import hashlib
import base64
import re
from pathlib import Path

import docker

from . import policy


def image_scope(image: str) -> str:
    image = image.strip()
    parts = re.sub(r'^(?:index\.)?docker\.io/', '', image).split('/')
    if '@' not in image and ':' not in parts[-1]: parts[-1] += ':latest'
    if len(parts) == 1: parts.insert(0,'library')
    if not any(character in parts[0] for character in '.:') and parts[0] != 'localhost': parts.insert(0,'docker.io')
    image = '/'.join(parts)
    return 'docker:' + base64.urlsafe_b64encode(image.encode()).decode().rstrip('=')


def project_for_output(output: Path) -> Path | None:
    for directory in (output.resolve(), *output.resolve().parents):
        if (directory / ".awe-project.json").is_file():
            return directory
    return None


def options(directory: Path | None, client) -> dict:
    if directory is None:
        return {}
    value = policy.read(directory)
    policy.proxy_url(directory)
    if policy.effective_mode(directory) != "tor":
        return {}
    try:
        container = client.containers.get(value["container_id"])
        if container.status != "running" or container.attrs.get("State", {}).get("Health", {}).get("Status") != "healthy":
            raise policy.RoutingUnavailable("Tor is unavailable. Retry Tor setup in project settings.")
        owner = hashlib.sha256(str(directory.parent.resolve()).encode()).hexdigest()[:16]
        if container.labels.get("awe.tor.project") != directory.name or container.labels.get("awe.tor.owner") != owner:
            raise policy.RoutingUnavailable("The Tor gateway does not belong to this project.")
    except (docker.errors.NotFound, KeyError) as error:
        raise policy.RoutingUnavailable("The Tor gateway was removed. Retry Tor setup in project settings.") from error
    # UID 65532 is reserved for Tor's sockets. Root without CAP_SETUID cannot
    # assume that UID; no-new-privileges also disables setuid/file-cap binaries.
    return {"network_mode": f"container:{container.id}", "cap_drop": ["ALL"],
            "cap_add": ["CHOWN", "DAC_OVERRIDE", "FOWNER"],
            "security_opt": ["no-new-privileges:true"], "user": "0:0"}


def validate_tool(directory: Path | None, key: str, params: dict) -> None:
    if directory is None or policy.effective_mode(directory) != "tor":
        return
    if key in {"shuffledns", "dnsx", "naabu"}:
        raise policy.RoutingUnavailable(f"{key} uses DNS records or scan packets unsupported by AWE's Tor mode. Turn Tor off to use this tool.")
    if key == "nmap":
        import shlex
        flags = shlex.split(str(params.get("flags", "-sV -T4")))
        if not {"-sT", "-Pn", "--unprivileged"}.issubset(flags) or any(flag.startswith(("-sS", "-sU", "-sA", "-sW", "-sM", "-sN", "-sF", "-sX", "-sY", "-sZ", "-sO", "-O", "-A", "--privileged")) for flag in flags):
            raise policy.RoutingUnavailable("Nmap in Tor mode requires -sT -Pn --unprivileged and supports TCP connect scans only.")
