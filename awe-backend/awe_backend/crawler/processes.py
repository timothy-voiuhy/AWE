"""Resource policy and identity-checked cleanup for crawl process trees."""
from __future__ import annotations

import os
import psutil


def resource_policy(cores: int, nice: int) -> dict:
    process = psutil.Process()
    result = {'requested_cpu_cores': cores, 'priority_applied': False, 'cpu_affinity': None}
    try:
        if os.name == 'nt':
            if nice: process.nice(psutil.BELOW_NORMAL_PRIORITY_CLASS)
        else:
            process.nice(max(process.nice(), nice))
        result.update(priority_applied=True, priority=process.nice())
    except (psutil.Error, OSError):
        pass
    if cores and hasattr(process, 'cpu_affinity'):
        try:
            # All crawl workers use the same bounded CPU set. Children inherit
            # it, including Chromium processes that create their own sessions.
            allowed = sorted(process.cpu_affinity())
            process.cpu_affinity(allowed[-cores:])
            result['cpu_affinity'] = process.cpu_affinity()
        except (psutil.Error, OSError):
            pass
    return result


class ProcessTree:
    def __init__(self, pid: int):
        self.root = psutil.Process(pid)
        self.created = self.root.create_time()
        self.children: dict[int, psutil.Process] = {}

    def capture(self):
        try:
            if self.root.is_running():
                for process in self.root.children(recursive=True):
                    # Cache identity before the root exits/reparents children.
                    process.create_time()
                    self.children[process.pid] = process
        except psutil.Error:
            pass

    def terminate(self, include_root=False):
        self.capture()
        processes = list(reversed(list(self.children.values())))
        if include_root: processes.append(self.root)
        for process in processes:
            try: process.terminate()
            except psutil.Error: pass
        # asyncio owns/reaps the worker itself; only wait on descendants here.
        _, alive = psutil.wait_procs(list(self.children.values()), timeout=1)
        for process in alive:
            try: process.kill()
            except psutil.Error: pass
        if include_root:
            try: self.root.kill()
            except psutil.Error: pass
        psutil.wait_procs(alive, timeout=1)


def stop_orphan(runtime: dict, identifier: str):
    """Never signal a recycled PID or an unrelated process during recovery."""
    try:
        tree = ProcessTree(int(runtime['pid']))
        if tree.created != runtime.get('created'): return
        command = tree.root.cmdline()
        if 'awe_backend.crawler.worker' not in command or identifier not in command: return
        tree.terminate(include_root=True)
    except (KeyError, TypeError, ValueError, psutil.Error):
        pass
