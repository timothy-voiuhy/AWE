import { describe,it,expect } from 'vitest'
import { dockerRoutingScope } from '../src/features/settings/routingScope'

describe('image routing identities',()=>{
  it('treats equivalent Docker Hub names as one image',()=>{
    expect(dockerRoutingScope('python')).toBe(dockerRoutingScope('docker.io/library/python:latest'))
    expect(dockerRoutingScope('index.docker.io/awe/tool:latest')).toBe(dockerRoutingScope('awe/tool'))
  })
  it('keeps registries and tags independent',()=>{
    expect(dockerRoutingScope('awe/tool:v1')).not.toBe(dockerRoutingScope('awe/tool:v2'))
    expect(dockerRoutingScope('localhost:5000/awe/tool')).not.toBe(dockerRoutingScope('awe/tool'))
  })
  it('uses the same canonical UTF-8/base64url contract as the backend',()=>{
    const value = dockerRoutingScope('awe/tool')
    const encoded = value.slice('docker:'.length).replaceAll('-','+').replaceAll('_','/')
    expect(atob(encoded)).toBe('docker.io/awe/tool:latest')
  })
})
