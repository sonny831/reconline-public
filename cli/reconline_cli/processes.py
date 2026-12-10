"""Subprocess execution with timeouts and cancellation of tool process groups."""
from __future__ import annotations

import os
import signal
import subprocess as _subprocess
from concurrent.futures import CancelledError
from threading import Event, Lock

CompletedProcess = _subprocess.CompletedProcess
TimeoutExpired = _subprocess.TimeoutExpired
CalledProcessError = _subprocess.CalledProcessError
_cancelled = Event()
_lock = Lock()
_active = set()


def check_cancelled():
    if _cancelled.is_set():
        raise CancelledError('Scan interrupted')


def reset():
    _cancelled.clear()


def _kill(process):
    try:
        if os.name == 'posix':
            os.killpg(process.pid, signal.SIGKILL)
        else:
            process.kill()
    except ProcessLookupError:
        pass


def cancel():
    _cancelled.set()
    with _lock:
        for process in tuple(_active):
            _kill(process)


def run(args, *, capture_output=False, text=False, timeout=None, check=False, **kwargs):
    check_cancelled()
    if capture_output:
        kwargs['stdout'] = _subprocess.PIPE
        kwargs['stderr'] = _subprocess.PIPE
    with _lock:
        check_cancelled()
        process = _subprocess.Popen(args, text=text, start_new_session=os.name == 'posix', **kwargs)
        _active.add(process)
    try:
        try:
            stdout, stderr = process.communicate(timeout=timeout)
        except TimeoutExpired:
            _kill(process)
            stdout, stderr = process.communicate()
            raise TimeoutExpired(args, timeout, output=stdout, stderr=stderr) from None
        check_cancelled()
        result = CompletedProcess(args, process.returncode, stdout, stderr)
        if check:
            result.check_returncode()
        return result
    finally:
        with _lock:
            _active.discard(process)
