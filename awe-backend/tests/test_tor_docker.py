"""Real Tor/namespace boundary. Opt in with AWE_TEST_TOR=1 (needs Docker)."""
import asyncio
import os
from pathlib import Path
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from awe_backend.config import Settings
from awe_backend.projects import ProjectStore
from awe_backend.routing import TrafficRouting
from awe_backend.schemas import ProjectCreate
from egress import policy
from egress.containers import options, image_scope


@pytest.mark.skipif(os.environ.get("AWE_TEST_TOR") != "1", reason="Set AWE_TEST_TOR=1 for real Tor/Docker verification")
def test_real_tor_http_dns_namespace_and_gateway_failure(tmp_path):
    import docker
    import httpx
    settings = Settings(workspace_dir=tmp_path, legacy_src_dir=Path(__file__).resolve().parents[2] / "src", tor_bootstrap_timeout=180)
    store = ProjectStore(tmp_path)
    row = store.create(ProjectCreate(name="Tor routing test"))
    directory = store.project_dir(row.id)
    service = TrafficRouting(settings)
    client = docker.from_env()
    tool = None
    direct_image = f'awe/tor-direct-fixture:{row.id}'
    requests = []
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append(self.path)
            self.send_response(200); self.end_headers(); self.wfile.write(b'direct-image')
        def log_message(self, *_): pass
    direct_server = HTTPServer(('0.0.0.0',0), Handler)
    server_thread = threading.Thread(target=direct_server.serve_forever, daemon=True); server_thread.start()
    tripwire = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    tripwire.bind(("0.0.0.0", 0)); tripwire.settimeout(2)
    try:
        gateway = service._gateway(row.id)
        service._save(directory, mode="direct", state="ready", gateway_state='ready', scopes={image_scope(settings.tor_gateway_image):{'mode':'tor','state':'ready'},image_scope(direct_image):{'mode':'direct','state':'ready'}}, **gateway)
        with httpx.Client(proxy=gateway["proxy_url"], trust_env=False, timeout=60) as requester:
            assert requester.get("https://check.torproject.org/api/ip").json()["IsTor"] is True
        with policy.scope(image_scope(settings.tor_gateway_image)):
            kwargs = options(directory, client)
        output = directory / 'output'; output.mkdir()
        tool = client.containers.run(settings.tor_gateway_image, entrypoint=["python", "-c"],
            command=["import time; time.sleep(300)"], detach=True,
            volumes={str(output): {'bind':'/output', 'mode':'rw'}}, **kwargs)
        write = tool.exec_run(["python", "-c", f"import os; open('/output/retained.txt','w').write('retained'); os.chown('/output/retained.txt',{output.stat().st_uid},{output.stat().st_gid})"])
        assert write.exit_code == 0, write.output.decode()
        assert (output / 'retained.txt').read_text() == 'retained'
        # The real PTY supervisor must also work with the restricted capabilities.
        async def terminal_check():
            from awe_backend.docker_terminals import DockerTerminals
            manager = DockerTerminals(settings)
            row = None
            try:
                row = await manager.create(image=settings.tor_gateway_image, label='Tor PTY fixture', project_id=row_project_id)
                assert row['status'] == 'active' and row['routing_mode'] == 'tor'
                manager.writers[row['id']] = 'fixture'
                await manager.control(row['id'], 'fixture', {'type':'input', 'data':'echo pty-ready\n'})
                await manager.control(row['id'], 'fixture', {'type':'resize', 'cols':100, 'rows':30})
            finally:
                if row: await manager.stop(row['id'])
                await manager.shutdown()
        row_project_id = row.id
        asyncio.run(terminal_check())
        code = "import urllib.request,json; print(json.load(urllib.request.urlopen('https://check.torproject.org/api/ip',timeout=60))['IsTor'])"
        result = tool.exec_run(["python", "-c", code])
        if result.exit_code:
            print(client.containers.get(gateway["container_id"]).exec_run(["iptables-save", "-c"]).output.decode())
            print(tool.exec_run(["cat", "/etc/resolv.conf"]).output.decode())
            print(client.containers.get(gateway["container_id"]).logs(tail=12).decode())
        assert result.exit_code == 0, result.output.decode()
        assert result.output.strip() == b"True"
        result = tool.exec_run(["python", "-c", "import os; os.setuid(65532)"])
        assert result.exit_code != 0 and b"Operation not permitted" in result.output
        gateway_container = client.containers.get(gateway["container_id"])
        bridge = next(iter(gateway_container.attrs["NetworkSettings"]["Networks"].values()))["Gateway"]
        client.images.get(settings.tor_gateway_image).tag('awe/tor-direct-fixture',tag=row.id)
        direct_code = f"import urllib.request; print(urllib.request.urlopen('http://{bridge}:{direct_server.server_port}/direct',timeout=4).read().decode())"
        with policy.scope(image_scope(direct_image)):
            direct_options = options(directory,client)
        assert direct_options == {}
        reply = client.containers.run(direct_image, entrypoint=['python','-c'],command=[direct_code],remove=True,**direct_options)
        assert reply.strip() == b'direct-image' and requests == ['/direct']
        # The sibling Tor image cannot reach the same private host endpoint.
        blocked = tool.exec_run(['python','-c',direct_code])
        assert blocked.exit_code != 0 and requests == ['/direct']
        udp = f"import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.sendto(b'leak',({bridge!r},{tripwire.getsockname()[1]}))"
        sent = tool.exec_run(["python", "-c", udp])
        assert sent.exit_code == 0 or b"Operation not permitted" in sent.output or b"Network is unreachable" in sent.output
        with pytest.raises(socket.timeout):
            tripwire.recvfrom(1024)
        gateway_container.stop(timeout=5)
        assert service.status(directory,image_scope(settings.tor_gateway_image))["state"] == "blocked"
        assert service.status(directory)['mode'] == 'direct'
        with policy.scope(image_scope(settings.tor_gateway_image)), pytest.raises(policy.RoutingUnavailable):
            options(directory, client)
        # The tool keeps the old namespace after Tor exits. Its UDP is still blocked.
        sent = tool.exec_run(["python", "-c", udp])
        assert sent.exit_code == 0 or b"Operation not permitted" in sent.output or b"Network is unreachable" in sent.output
        with pytest.raises(socket.timeout):
            tripwire.recvfrom(1024)
        result = tool.exec_run(["python", "-c", code.replace("timeout=60", "timeout=3")])
        assert result.exit_code != 0
    finally:
        direct_server.shutdown(); direct_server.server_close(); server_thread.join(timeout=2)
        tripwire.close()
        if tool:
            tool.remove(force=True)
        name = service._name(row.id)
        try:
            client.containers.get(name).remove(force=True)
        except docker.errors.NotFound:
            pass
        try:
            client.volumes.get(name).remove()
        except docker.errors.NotFound:
            pass
        try:
            client.images.remove(direct_image)
        except docker.errors.ImageNotFound:
            pass
        client.close()
