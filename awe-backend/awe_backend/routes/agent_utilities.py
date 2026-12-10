"""Server-side counterparts for AWE's browser-local testing utilities."""
import base64
import codecs
import difflib
import hashlib
import html
import json
import re
from typing import Literal
from urllib.parse import quote_from_bytes, unquote_to_bytes
import zlib

from fastapi import APIRouter, Depends, HTTPException
import jwt
from pydantic import BaseModel, Field

from ..schemas import RepeaterRequest
from .dependencies import get_project_store, get_replay_service
from .testing import send_repeater_request

router = APIRouter()
MAX_BYTES = 8*1024*1024
OPERATIONS = ['base64-decode','base64-encode','base64url-decode','base64url-encode','utf16le-decode','utf16be-decode','decimal-decode','data-uri-decode',
              'base32-decode','base32-encode','url-decode','url-encode','url-all-encode','form-decode','form-encode','hex-decode','hex-encode',
              'binary-decode','binary-encode','html-decode','html-encode','html-all-encode','unicode-decode','unicode-encode','json-unescape','json-escape',
              'json-pretty','json-minify','gzip-decompress','gzip-compress','deflate-decompress','deflate-compress','sha256','sha384','sha512','sha1',
              'rot13','xor','reverse-bytes','reverse-text','uppercase','lowercase','trim','remove-whitespace','normalize-lines','sort-lines','unique-lines','replace']


class DecoderStep(BaseModel):
    operation: str
    repeat: int = Field(default=1,ge=1,le=32)
    enabled: bool = True
    argument: str = Field(default='',max_length=10000)
    replacement: str = Field(default='',max_length=10000)


class DecoderInput(BaseModel):
    value: str = Field(max_length=MAX_BYTES*2)
    format: Literal['text','hex','base64'] = 'text'
    steps: list[DecoderStep] = Field(default_factory=list,max_length=32)


def bounded(raw):
    if len(raw)>MAX_BYTES: raise ValueError('Output exceeds the 8 MiB utility limit')
    return raw


def from_base64(text, url=False):
    clean = re.sub(r'\s','',text)
    if not re.fullmatch(r'[A-Za-z0-9_-]*={0,2}' if url else r'[A-Za-z0-9+/]*={0,2}',clean): raise ValueError('Invalid Base64 alphabet')
    normalized = clean.replace('-','+').replace('_','/')
    raw=base64.b64decode(normalized+'='*((-len(normalized))%4),validate=True)
    if base64.b64encode(raw).decode().rstrip('=') != normalized.rstrip('='): raise ValueError('Invalid Base64 padding bits')
    return raw


def operation(raw, step):
    name,argument = step.operation,step.argument
    if name not in OPERATIONS: raise ValueError('Unsupported decoder operation')
    if name.endswith('-compress') or name.endswith('-decompress'):
        wbits = 31 if name.startswith('gzip') else 15
        if name.endswith('-decompress'):
            decoder = zlib.decompressobj(wbits)
            output = decoder.decompress(raw,MAX_BYTES+1)
            if len(output)>MAX_BYTES or decoder.unconsumed_tail or not decoder.eof: raise ValueError('Compressed stream is invalid or exceeds 8 MiB')
            return output
        encoder = zlib.compressobj(wbits=wbits)
        return encoder.compress(raw)+encoder.flush()
    if name in {'sha256','sha384','sha512','sha1'}: return hashlib.new(name,raw).hexdigest().encode()
    if name=='reverse-bytes': return raw[::-1]
    if name=='xor':
        key=bytes.fromhex(argument)
        if not key: raise ValueError('XOR needs a hexadecimal key')
        return bytes(byte^key[index%len(key)] for index,byte in enumerate(raw))
    if name in {'base64-encode','base64url-encode'}:
        return base64.b64encode(raw) if name=='base64-encode' else base64.urlsafe_b64encode(raw).rstrip(b'=')
    if name=='base32-encode': return base64.b32encode(raw)
    if name=='hex-encode': return raw.hex().encode()
    if name=='binary-encode': return ' '.join(f'{b:08b}' for b in raw).encode()
    if name in {'url-encode','url-all-encode','form-encode'}:
        encoded = ''.join(f'%{b:02X}' for b in raw) if name=='url-all-encode' else quote_from_bytes(raw,safe="-_.!~*'()" if name=='url-encode' else '-_.*')
        return (encoded.replace('%20','+') if name=='form-encode' else encoded).encode()
    if name in {'utf16le-decode','utf16be-decode'}: return raw.decode('utf-16-le' if name=='utf16le-decode' else 'utf-16-be').encode()
    text=raw.decode('utf-8')
    if name in {'base64-decode','base64url-decode'}: return from_base64(text,name=='base64url-decode')
    if name=='base32-decode': return base64.b32decode(re.sub(r'\s','',text).upper())
    if name=='hex-decode': return bytes.fromhex(re.sub(r'^0x','',text.strip(),flags=re.I))
    if name=='decimal-decode': return bytes(int(v) for v in text.split())
    if name=='binary-decode':
        clean=re.sub(r'\s','',text)
        if not re.fullmatch(r'(?:[01]{8})*',clean): raise ValueError('Binary input needs complete 8-bit bytes')
        return bytes(int(clean[i:i+8],2) for i in range(0,len(clean),8))
    if name=='data-uri-decode':
        header,separator,value=text.partition(',')
        if not separator or not header.startswith('data:'): raise ValueError('Invalid data URI')
        return from_base64(value) if header.endswith(';base64') else unquote_to_bytes(value)
    if name in {'url-decode','form-decode'}:
        if re.search(r'%(?![0-9a-fA-F]{2})',text): raise ValueError('Invalid percent escape')
        return unquote_to_bytes(text.replace('+',' ') if name=='form-decode' else text)
    if name=='html-decode': text=html.unescape(text)
    elif name=='html-encode': text=html.escape(text,quote=True)
    elif name=='html-all-encode': text=''.join(f'&#{ord(c)};' for c in text)
    elif name=='unicode-encode': text=json.dumps(text,ensure_ascii=True)[1:-1]
    elif name=='unicode-decode':
        pattern=r'\\(?:u\{[0-9a-fA-F]{1,6}\}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|[bfnrtv0\\/"\x27])'
        def decode(match):
            token=match.group(0)
            if token.startswith('\\u{'): return chr(int(token[3:-1],16))
            return codecs.decode(token,'unicode_escape')
        text=re.sub(pattern,decode,text)
    elif name=='json-unescape': text=json.loads(text)
    elif name=='json-escape': text=json.dumps(text,ensure_ascii=False)
    elif name in {'json-pretty','json-minify'}: text=json.dumps(json.loads(text),ensure_ascii=False,indent=2 if name=='json-pretty' else None,separators=None if name=='json-pretty' else (',',':'))
    elif name=='rot13': text=codecs.encode(text,'rot_13')
    elif name=='reverse-text': text=text[::-1]
    elif name=='uppercase': text=text.upper()
    elif name=='lowercase': text=text.lower()
    elif name=='trim': text=text.strip()
    elif name=='remove-whitespace': text=re.sub(r'\s','',text)
    elif name=='normalize-lines': text=text.replace('\r\n','\n').replace('\r','\n')
    elif name=='sort-lines': text='\n'.join(sorted(text.split('\n')))
    elif name=='unique-lines': text='\n'.join(dict.fromkeys(text.split('\n')))
    elif name=='replace':
        if not argument: raise ValueError('Literal replacement needs a non-empty search value')
        text=text.replace(argument,step.replacement)
    if not isinstance(text,str): raise ValueError('Operation did not produce text')
    return text.encode()


@router.get('/utilities/decoder/operations',tags=['decoder'])
def decoder_operations():
    return {'operations':OPERATIONS,'max_bytes':MAX_BYTES,'max_steps':32,'max_total_repeats':128}


@router.post('/utilities/decoder',tags=['decoder'])
def decode_recipe(payload: DecoderInput):
    try:
        raw=bounded(payload.value.encode() if payload.format=='text' else bytes.fromhex(payload.value) if payload.format=='hex' else from_base64(payload.value))
        trace=[]
        if sum(step.repeat for step in payload.steps if step.enabled)>128: raise ValueError('Recipe is limited to 128 total operations')
        for step in payload.steps:
            if not step.enabled: continue
            before=len(raw)
            for _ in range(step.repeat): raw=bounded(operation(raw,step))
            trace.append({'operation':step.operation,'before':before,'after':len(raw)})
        try: text=raw.decode('utf-8')
        except UnicodeDecodeError: text=None
        return {'content_base64':base64.b64encode(raw).decode(),'text':text,'size':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'trace':trace}
    except (ValueError,TypeError,UnicodeError,zlib.error) as error: raise HTTPException(422,str(error)) from error


class CompareInput(BaseModel):
    left: str = Field(max_length=262144)
    right: str = Field(max_length=262144)
    mode: Literal['text','json','http','bytes'] = 'text'
    ignore_case: bool = False
    normalize_eol: bool = False
    whitespace: Literal['exact','trim','all'] = 'exact'
    context: int = Field(default=3,ge=0,le=20)


@router.post('/utilities/comparer',tags=['comparer'])
def compare(payload: CompareInput):
    try:
        left,right=payload.left,payload.right
        if payload.mode=='bytes':
            a,b=from_base64(left),from_base64(right)
            return {'raw_equal':a==b,'equivalent':a==b,'left_bytes':len(a),'right_bytes':len(b),'first_difference':next((i for i,(x,y) in enumerate(zip(a,b)) if x!=y),min(len(a),len(b)) if len(a)!=len(b) else None)}
        if payload.mode=='json':
            left=json.dumps(json.loads(left),sort_keys=True,ensure_ascii=False,indent=2)
            right=json.dumps(json.loads(right),sort_keys=True,ensure_ascii=False,indent=2)
        def normalize(text):
            if payload.normalize_eol: text=text.replace('\r\n','\n').replace('\r','\n')
            if payload.whitespace=='trim': text=text.strip()
            if payload.whitespace=='all': text=re.sub(r'\s','',text)
            return text.lower() if payload.ignore_case else text
        left,right=normalize(left),normalize(right)
        if max(len(left.splitlines()),len(right.splitlines()))>2000: raise ValueError('Diff is limited to 2000 lines; narrow the compared excerpt')
        patch=''.join(difflib.unified_diff(left.splitlines(keepends=True),right.splitlines(keepends=True),fromfile='left',tofile='right',n=payload.context))
        return {'raw_equal':payload.left==payload.right,'equivalent':left==right,'mode':payload.mode,'patch':patch,'left_bytes':len(payload.left.encode()),'right_bytes':len(payload.right.encode())}
    except (ValueError,TypeError) as error: raise HTTPException(422,str(error)) from error


class JWTInput(BaseModel):
    token: str = Field(min_length=1,max_length=100000)


class JWTSign(BaseModel):
    claims: dict
    headers: dict = Field(default_factory=dict)
    algorithm: Literal['HS256','HS384','HS512','RS256','RS384','RS512','PS256','PS384','PS512','ES256','ES384','ES512','EdDSA'] = 'HS256'
    key: str = Field(min_length=1,max_length=100000)


@router.post('/utilities/jwt/inspect',tags=['jwt'])
def inspect_token(payload: JWTInput):
    try: return {'header':jwt.get_unverified_header(payload.token),'claims':jwt.decode(payload.token,options={'verify_signature':False}),'signature_verified':False}
    except jwt.PyJWTError as error: raise HTTPException(422,'Invalid JWT structure') from error


@router.post('/utilities/jwt/sign',tags=['jwt'])
def sign_token(payload: JWTSign):
    if 'alg' in payload.headers and payload.headers['alg']!=payload.algorithm: raise HTTPException(422,'Header algorithm must match the selected signing algorithm')
    try: return {'token':jwt.encode(payload.claims,payload.key,algorithm=payload.algorithm,headers=payload.headers),'algorithm':payload.algorithm}
    except (jwt.PyJWTError,ValueError,TypeError) as error: raise HTTPException(422,'JWT signing failed; check algorithm and key format') from error


class GraphQLInput(BaseModel):
    url: str = Field(min_length=1,max_length=4096)
    query: str = Field(min_length=1,max_length=500000)
    variables: dict = Field(default_factory=dict)
    operation_name: str | None = None
    headers: dict[str,str] = Field(default_factory=dict)
    timeout_seconds: float = Field(default=20,ge=1,le=60)


@router.post('/projects/{project_id}/graphql/execute',tags=['graphql'])
async def execute_graphql(project_id: str, payload: GraphQLInput, store=Depends(get_project_store), replay=Depends(get_replay_service)):
    body={'query':payload.query,'variables':payload.variables}
    if payload.operation_name: body['operationName']=payload.operation_name
    headers={k:v for k,v in payload.headers.items() if k.lower()!='content-type'}
    request=RepeaterRequest(method='POST',url=payload.url,body=json.dumps(body),headers={**headers,'Content-Type':'application/json'},timeout_seconds=payload.timeout_seconds)
    return await send_repeater_request(project_id,request,store,replay)
