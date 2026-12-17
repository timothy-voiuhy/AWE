"""One fair, throttled worker over durable per-project capture cursors."""
import asyncio
import fnmatch
from functools import lru_cache
import hashlib
import json
import logging
import re
import sys
import threading
import time

from bson import ObjectId

from ..config import Settings
from ..projects import ProjectStore, ProjectNotFoundError
from ..repositories import LegacyRepositoryFactory
from .engine import analyze
from .models import AnalysisSettings, RULES, VERSION
from .store import AnalysisStore, MAX_FINDINGS

log = logging.getLogger(__name__)


def capture_query(project_id, matcher):
    """Broad host prefilter using the same normalized rules as the final matcher."""
    patterns = []
    included = [(kind, rule) for yes, kind, rule in matcher.rules if yes]
    for kind, rule in included or [('domain', matcher.target)]:
        if not rule:
            continue
        if kind == 'regex':
            patterns.append(rule.pattern)
        elif kind == 'url':
            patterns.append('^' + re.escape(rule[1]) + '$')
        elif kind == 'wildcard':
            patterns.append(fnmatch.translate(rule))
            if rule.startswith('*.'):
                patterns.append('^' + re.escape(rule[2:]) + '$')
        else:
            patterns.append(('(?:^|\\.)' if matcher.subdomains else '^') + re.escape(rule) + '$')
    unassigned = {'project_id': {'$in': [None, '']}}
    if patterns:
        unassigned['host'] = {'$regex': '|'.join(f'(?:{p})' for p in patterns), '$options': 'i'}
    return {'$or': [{'project_id': project_id}, unassigned]}


class AnalysisManager:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.projects = ProjectStore(settings.workspace_dir)
        self.factory = LegacyRepositoryFactory(settings.legacy_src_dir, settings.mongo_uri)
        if str(settings.legacy_src_dir) not in sys.path:
            sys.path.insert(0, str(settings.legacy_src_dir))
        self.task = None
        self.stop = threading.Event()
        self.active_project = None
        self.phase = 'idle'
        self._phases = {}
        self._next_poll = {}

    def context(self, project_id):
        from proxy._scope import ProjectScope
        project = self.projects.get(project_id)
        scope = self.projects.get_scope(project_id)
        scope_hash = hashlib.sha256(json.dumps([project.target, scope.model_dump(mode='json'), VERSION], sort_keys=True).encode()).hexdigest()
        store = AnalysisStore(self.projects.project_dir(project_id))
        state = store.synchronize(scope_hash)
        return store, state, ProjectScope(project.target, scope.model_dump(mode='json')), project, scope

    def status(self, project_id):
        store, state, *_ = self.context(project_id)
        return dict(**state, phase='paused' if not state['settings']['enabled'] else self._phases.get(project_id, 'waiting'),
                    worker_running=bool(self.task and not self.task.done()), rules=RULES, engine_version=VERSION, max_findings=MAX_FINDINGS,
                    observation_count=store.count(),
                    limits=dict(observations_per_capture=200, evidence_samples_per_observation=20, body_bytes=state['settings']['max_body_bytes']),
                    passive_only=True, service_discovery=store.service_stats())

    def step(self, project_id):
        store, state, matcher, project, scope = self.context(project_id)
        if not state['settings']['enabled'] or self.stop.is_set():
            return False
        try:
            query = capture_query(project_id, matcher)
            if state['cursor']:
                query = {'$and': [query, {'_id': {'$gt': ObjectId(state['cursor'])}}]}
            rows = list(self.factory.traffic().find(query).sort('_id', 1).limit(1).max_time_ms(1500))
            if not rows:
                self._phases[project_id] = 'idle'
                if state['last_error']:
                    store.error(state['generation'], '')
                return False
        except Exception as error:
            store.error(state['generation'], f'Capture store unavailable ({type(error).__name__}); retrying automatically.')
            self._phases[project_id] = 'waiting'
            return False
        capture = rows[0]
        capture_id = str(capture['_id'])
        # Ownership and scope both apply, including explicitly project-tagged traffic.
        url = str((capture.get('request') or {}).get('url') or '')
        tagged = capture.get('project_id')
        skipped = (bool(tagged) and tagged != project_id) or not matcher.matches(url)
        self._phases[project_id] = 'analyzing'
        result, failed = None, False
        if not skipped:
            try:
                result = analyze(capture, AnalysisSettings.model_validate(state['settings']), self.settings.secret_key, matcher.matches)
            except Exception as error:
                log.warning('Static analysis capture failed (%s)', type(error).__name__)
                result, failed = dict(findings=[], warnings=['Capture could not be analyzed.'], coverage='partial'), True
        # Reject in-flight results after scope changes, pause, reset or settings changes.
        current_store, current_state, *_ = self.context(project_id)
        if current_state['generation'] != state['generation'] or self.stop.is_set():
            return False
        committed = current_store.checkpoint(state['generation'], capture_id, result, skipped, failed)
        self._phases[project_id] = 'scanning' if committed else 'waiting'
        return committed

    async def run(self):
        while not self.stop.is_set():
            try:
                projects = await asyncio.to_thread(self.projects.list)
                worked = False
                for project in projects:
                    if self.stop.is_set():
                        break
                    store, state, *_ = await asyncio.to_thread(self.context, project.id)
                    if not state['settings']['enabled']:
                        continue
                    delay = state['settings']['delay_ms'] / 1000
                    if time.monotonic() < self._next_poll.get(project.id, 0):
                        continue
                    self.active_project = project.id
                    progressed = await asyncio.to_thread(self.step, project.id)
                    self._next_poll[project.id] = time.monotonic() + (delay if progressed else max(delay, 2))
                    worked |= progressed
                    if progressed:
                        await asyncio.sleep(delay)
                self.active_project = None
                await asyncio.sleep(0.25 if worked else 1)
            except asyncio.CancelledError:
                raise
            except (ProjectNotFoundError, OSError, ValueError):
                self.active_project = None
                await asyncio.sleep(2)
            except Exception as error:
                log.warning('Static analysis worker retrying (%s)', type(error).__name__)
                self.active_project = None
                await asyncio.sleep(3)

    def start(self):
        if not self.task or self.task.done():
            self.stop.clear()
            self.task = asyncio.create_task(self.run(), name='awe-static-analysis')

    async def shutdown(self):
        self.stop.set()
        if self.task:
            try:
                await asyncio.wait_for(asyncio.shield(self.task), timeout=8)
            except (asyncio.TimeoutError, asyncio.CancelledError):
                self.task.cancel()
                await asyncio.gather(self.task, return_exceptions=True)
            self.task = None


@lru_cache(maxsize=4)
def _manager(settings_json: str):
    return AnalysisManager(Settings.model_validate_json(settings_json))


def analysis_manager(settings: Settings):
    return _manager(settings.model_dump_json())
