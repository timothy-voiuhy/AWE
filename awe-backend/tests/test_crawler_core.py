from pathlib import Path
import json
import pytest
from awe_backend.crawler.models import CrawlOptions, Persona, public_options
from awe_backend.crawler.rules import CrawlScope, canonical
from awe_backend.crawler.store import CrawlStore
from awe_backend.crawler.discovery import html_document, javascript_links, api_operations, dom_signature, graphql_operations


def test_scope_normalization_and_discovery():
    options = CrawlOptions(seeds=['https://example.test/start'])
    scope = CrawlScope('https://example.test', {'entries':[{'value':'https://example.test/private','entry_type':'url','in_scope':False}]}, options)
    assert not scope.reason('https://example.test/path')
    assert scope.reason('https://example.test/private/data') == 'excluded_project_scope'
    assert scope.reason('https://example.test/private%2Fdata') == 'excluded_project_scope'
    assert scope.reason('https://example.test/a/%2e%2e/private') == 'unsupported_url'
    assert scope.reason('https://example.test.evil.test/path') == 'outside_scope'
    assert scope.reason('https://example.test/logout') == 'excluded_action'
    assert scope.reason('https://example.test/deleteAccount') == 'excluded_action'
    assert canonical('HTTPS://EXAMPLE.test:443/a%2fb?x=1&x=2&csrf=gone', volatile=['csrf']) == 'https://example.test/a%2Fb?x=1&x=2'
    parsed = html_document('<base href="/base/"><a href="child">Link</a><form action="/submit" method="post"><input name="csrf" value="fresh"><input name="q"></form>', 'https://example.test/')
    assert parsed['links'][1]['url'] == 'https://example.test/base/child'
    assert parsed['forms'][0]['fields'][0]['value'] == 'fresh'
    assert any(item['url'].endswith('/api/hidden') for item in javascript_links('fetch("/api/hidden")', 'https://example.test/app.js'))
    assert dom_signature('<form><input name="csrf" value="one"></form>') == dom_signature('<form><input name="csrf" value="two"></form>')


def test_api_definition_discovery():
    spec = {'openapi':'3.1.0', 'servers':[{'url':'https://example.test/api'}], 'paths':{'/users/{id}':{'get':{'parameters':[{'name':'id','in':'path','schema':{'type':'integer','example':7}}]},'post':{'requestBody':{'content':{'application/json':{'schema':{'type':'object','properties':{'name':{'type':'string','example':'Alice'}}}}}}}}}}
    operations = api_operations(spec, 'https://example.test/openapi.json')
    assert operations[0]['url'] == 'https://example.test/api/users/7'
    assert operations[1]['body'] == '{"name": "Alice"}'
    postman = {'variable':[{'key':'baseUrl','value':'https://example.test'}], 'item':[{'request':{'method':'GET','url':{'raw':'{{baseUrl}}/ping'}}}]}
    assert api_operations(postman, 'https://example.test/')[0]['url'] == 'https://example.test/ping'
    wsdl = '<definitions xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/" targetNamespace="urn:test"><operation name="List"/><service><soap:address location="https://example.test/soap"/></service></definitions>'
    assert api_operations(wsdl, 'https://example.test/service.wsdl')[0]['method'] == 'POST'
    typed_wsdl='''<definitions xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/" targetNamespace="urn:test"><types><xsd:schema><xsd:element name="Lookup"><xsd:complexType><xsd:sequence><xsd:element name="id" type="xsd:int"/></xsd:sequence></xsd:complexType></xsd:element></xsd:schema></types><operation name="Lookup"/><service><soap:address location="https://example.test/soap"/></service></definitions>'''
    assert '<Lookup><id>1</id></Lookup>' in api_operations(typed_wsdl,'https://example.test/service.wsdl')[0]['body']


def test_store_frontier_recovery_and_private_settings(tmp_path):
    store = CrawlStore(tmp_path, 'test-key')
    options = CrawlOptions(seeds=['https://example.test/'], personas=[Persona(name='user', password='sensitive-value')])
    run = store.create(options, {'entries':[]})
    assert run['options']['personas'][0]['password'] == 'sensitive-value'
    first = {'url':options.seeds[0], 'persona':0, 'kind':'page', 'depth':0}
    assert store.enqueue(run['id'], first, 100)
    assert not store.enqueue(run['id'], first, 100)
    task = store.claim(run['id'])
    assert task['attempts'] == 1
    store.update(run['id'], status='running')
    store.recover_all()
    assert store.get(run['id'])['status'] == 'interrupted'
    assert store.get(run['id'])['tasks']['queued'] == 1
    task = store.claim(run['id']); store.complete(task)
    second = {**first, 'url':'https://example.test/write', 'unsafe':True}
    assert store.enqueue(run['id'], second, 100)
    store.claim(run['id']); store.recover(run['id'])
    assert store.get(run['id'])['tasks']['uncertain'] == 1
    assert store.private(run['id'])[0].personas[0].password == 'sensitive-value'
    assert b'sensitive-value' not in store.path.read_bytes()
    store.delete(run['id'])
    assert store.list() == []


def test_persistent_trap_limits_and_volatile_request_identity(tmp_path):
    store=CrawlStore(tmp_path,'key');run=store.create(CrawlOptions(seeds=['https://example.test']),{})['id']
    assert store.variant(run,'calendar','https://example.test/calendar?page=1',2)
    assert store.variant(run,'calendar','https://example.test/calendar?page=2',2)
    restored=CrawlStore(tmp_path,'key')
    assert not restored.variant(run,'calendar','https://example.test/calendar?page=3',2)
    payload={'url':'https://example.test/?csrf=one','identity_url':'https://example.test/','method':'GET','persona':0,'depth':1,'kind':'page'}
    assert store.enqueue(run,payload,100)
    assert not restored.enqueue(run,{**payload,'url':'https://example.test/?csrf=two','depth':2,'kind':'link'},100)
    assert restored.enqueue(run,{**payload,'persona':1},100)


def test_graphql_queries_are_generated_with_arguments_and_object_selections():
    scalar={'kind':'SCALAR','name':'ID'}
    schema={'data':{'__schema':{'queryType':{'name':'Query','fields':[{'name':'user','args':[{'name':'id','type':scalar}], 'type':{'kind':'OBJECT','name':'User'}}]},
        'mutationType':{'fields':[{'name':'createUser','args':[],'type':{'kind':'SCALAR','name':'String'}}]},
        'types':[{'kind':'OBJECT','name':'User','fields':[{'name':'name','type':{'kind':'SCALAR','name':'String'}}]}]}}}
    operations=api_operations(schema,'https://example.test/graphql')
    assert 'user(id:"1"){name}' in json.loads(operations[0]['body'])['query']
    assert operations[0]['safety']=='graphql_query'
    assert operations[1]['kind']=='graphql_mutation'
