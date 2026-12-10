"""Propagate project routing to testing services and their async/thread workers."""
import re
from urllib.parse import parse_qs

from starlette.responses import JSONResponse
from egress import policy


class ProjectRoutingMiddleware:
    def __init__(self, app, workspace, api_prefix):
        self.app, self.workspace = app, workspace
        self.pattern = re.compile(re.escape(api_prefix) + r"/projects/([a-z0-9]{16})(?:/|$)")

    async def __call__(self, scope, receive, send):
        match = self.pattern.match(scope.get("path", ""))
        headers = dict(scope.get('headers', []))
        supplied = headers.get(b'x-awe-routing-scope', b'').decode('ascii', errors='replace')
        if scope.get('type') == 'websocket':
            supplied = parse_qs(scope.get('query_string',b'').decode()).get('routing_scope',[''])[0]
        inferred = ''
        if match:
            feature = scope.get('path','')[match.end():].split('/',1)[0]
            inferred = {'crawler':'crawler','repeater':'repeater','intruder':'intruder','websockets':'websockets','sse':'sse','jwt':'jwt','terminal':'ssh','docker':'docker'}.get(feature,'')
        try:
            selected = policy.validate_scope(supplied or inferred)
        except ValueError as error:
            if scope['type'] == 'websocket': await send({'type':'websocket.close','code':4400,'reason':str(error)})
            else: await JSONResponse({'detail':str(error)},422)(scope,receive,send)
            return
        with policy.project(self.workspace / match[1] if match else None), policy.scope(selected):
            try:
                await self.app(scope, receive, send)
            except policy.RoutingUnavailable as error:
                if scope["type"] == "http":
                    await JSONResponse({"detail": str(error)}, status_code=503)(scope, receive, send)
                elif scope["type"] == "websocket":
                    await send({"type": "websocket.close", "code": 1011, "reason": str(error)[:120]})
                else:
                    raise
