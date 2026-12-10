import json
import re
from types import SimpleNamespace

from bson import ObjectId
from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest

from awe_backend.config import Settings, get_settings
from awe_backend.projects import ProjectStore
from awe_backend.routes.dependencies import get_project_store, get_repository_factory
from awe_backend.routes.sse import router, manager
from awe_backend.schemas import ProjectCreate


def matches(row, query):
    for key,value in query.items():
        if key=='$or':
            if not any(matches(row,part) for part in value): return False
        elif isinstance(value,dict):
            if '$exists' in value and (key in row)!=value['$exists']: return False
            if '$regex' in value and not re.search(value['$regex'],row.get(key,''),re.I): return False
            if '$gt' in value and not row.get(key,0)>value['$gt']: return False
            if '$lt' in value and not row.get(key,0)<value['$lt']: return False
        elif row.get(key)!=value:return False
    return True


class Cursor(list):
    def sort(self,key,direction):return Cursor(sorted(self,key=lambda row:row[key],reverse=direction==-1))
    def limit(self,count):return Cursor(self[:count])


class Collection:
    def __init__(self,rows):self.rows=rows
    def find(self,query):return Cursor(row for row in self.rows if matches(row,query))
    def find_one(self,query):return next(iter(self.find(query)),None)


@pytest.fixture
def captures(tmp_path):
    store=ProjectStore(tmp_path)
    alpha,beta=[store.create(ProjectCreate(name=name,target='https://example.test')) for name in ['Alpha','Beta']]
    own,foreign,external=[str(ObjectId()) for _ in range(3)]
    rows=[dict(_id=ObjectId(identifier),project_id=owner,url='https://example.test/events',host='example.test',path='/events',opened_at=identifier,
               request_headers=[['Authorization','private']],response_headers=[],request_body_b64='',event_count=3)
          for identifier,owner in [(own,alpha.id),(foreign,beta.id),(external,None)]]
    events=[dict(_id=ObjectId(),connection_id=identifier,sequence=sequence,data=f'event-{sequence}') for identifier in [own,foreign,external] for sequence in [1,2,3]]
    db=SimpleNamespace(sse_connections=Collection(rows),sse_events=Collection(events))
    class Service:
        async def command(self,identifier,project_id,action,**payload):return {'active':True,'intercept_enabled':False,'pending':None} if action=='status' else {'ok':True}
    app=FastAPI();app.include_router(router,prefix='/api/v1')
    app.dependency_overrides[get_project_store]=lambda:store
    app.dependency_overrides[get_repository_factory]=lambda:SimpleNamespace(websocket_db=lambda:db)
    app.dependency_overrides[get_settings]=lambda:Settings(workspace_dir=tmp_path,auth_enabled=False)
    app.dependency_overrides[manager]=lambda:Service()
    with TestClient(app) as client:yield SimpleNamespace(client=client,alpha=alpha.id,beta=beta.id,own=own,foreign=foreign,external=external)


def test_sse_history_isolates_projects_with_identical_targets(captures):
    c=captures;base=f'/api/v1/projects/{c.alpha}/sse/connections'
    response=c.client.get(base)
    assert response.status_code==200
    assert {row['id'] for row in response.json()}=={c.own,c.external}
    assert all('request_headers' not in row for row in response.json())
    for suffix in ['', '/events', '/export', '/live']:
        assert c.client.get(f'{base}/{c.foreign}{suffix}').status_code==404
    for suffix,method,payload in [('/stop','post',None),('/intercept','put',{'enabled':True}),('/decisions','post',{'decision_id':'a'*24,'decision':'drop'})]:
        assert getattr(c.client,method)(f'{base}/{c.foreign}{suffix}',**({'json':payload} if payload else {})).status_code==404
    # Unmarked external captures may be read through scope; a project grant
    # cannot change a stream that has no explicit ownership in that project.
    assert c.client.get(f'{base}/{c.external}/events').status_code==200
    assert c.client.post(f'{base}/{c.external}/stop').status_code==404


def test_sse_event_pagination_and_export_are_complete_and_ordered(captures):
    c=captures;base=f'/api/v1/projects/{c.alpha}/sse/connections/{c.own}'
    first=c.client.get(base+'/events?limit=2').json()
    assert [row['sequence'] for row in first['items']]==[1,2] and first['next_after']==2
    assert [row['sequence'] for row in c.client.get(base+'/events?after=2').json()['items']]==[3]
    tail=c.client.get(base+'/events?tail=true&limit=2').json()
    assert [row['sequence'] for row in tail['items']]==[2,3] and tail['next_before']==2
    assert [row['sequence'] for row in c.client.get(base+'/events?before=2').json()['items']]==[1]
    exported=c.client.get(base+'/export')
    records=[json.loads(line) for line in exported.text.splitlines()]
    assert exported.headers['content-type'].startswith('application/x-ndjson')
    assert records[0]['type']=='connection' and [row['sequence'] for row in records[1:]]==[1,2,3]
    assert c.client.get(base+'/live').json()['active']
