from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

VERSION = '3'


class AnalysisSettings(BaseModel):
    model_config = ConfigDict(extra='forbid')
    enabled: bool = True
    delay_ms: int = Field(default=1000, ge=250, le=60000)
    max_body_bytes: int = Field(default=524288, ge=16384, le=2097152)
    disabled_rules: list[str] = Field(default_factory=list, max_length=50)


class Review(BaseModel):
    model_config = ConfigDict(extra='forbid')
    status: Literal['new', 'reviewed', 'dismissed']
    notes: str = Field(default='', max_length=10000)


RULES = [
    dict(id='technology', name='Passive technology detection', category='technologies', description='Wappalyzer-style signatures over saved headers, cookies, HTML and script references. No requests or JavaScript execution.'),
    dict(id='service-discovery', name='Service relationships', category='discovery', description='Captured referrers, redirects and resource references for entry-point service graphs. References are distinguished from observed requests.'),
    dict(id='reflection', name='Request reflections', category='reflections', description='Captured input observed in a textual response; context and encoding are recorded. Does not establish executable injection.'),
    dict(id='url-input', name='URL-taking inputs', category='url-inputs', description='Request inputs that may select a server-side destination. Does not establish server-side fetching or SSRF.'),
    dict(id='javascript', name='JavaScript analysis', category='javascript', description='Offline syntax-tree extraction of URLs, parameters and direct source-to-sink leads. Bounded, local analysis; no code execution or cross-module proof.'),
    dict(id='discovery', name='HTML and API inventory', category='discovery', description='Links, forms, named inputs and API references already present in captured documents.'),
    dict(id='secrets', name='Credential candidates', category='disclosures', description='Credential-shaped values and private-key markers with their captured values. Validity is not checked.'),
    dict(id='disclosure', name='Debug and metadata disclosures', category='disclosures', description='Stack traces, source-map references, internal addresses and captured source-map metadata.'),
    dict(id='configuration', name='Response configuration', category='configuration', description='Cookie flags and selected response-header observations. Contextual review is required.'),
]
RULE_IDS = {rule['id'] for rule in RULES}
