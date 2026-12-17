"""Bounded WPR file-mode pilot; no Frida import or claim of validated ETW coverage."""

import ctypes
from datetime import datetime, timezone
import hashlib
from importlib.resources import files
import json
from pathlib import Path
import platform
import subprocess
from uuid import uuid4


def windows_clock():
    """Bracket a Windows FILETIME sample with raw QPC ticks, preserving precision."""
    if platform.system() != 'Windows':
        raise RuntimeError('Windows clock required')
    api = ctypes.WinDLL('kernel32', use_last_error=True)
    api.QueryPerformanceCounter.argtypes = [ctypes.POINTER(ctypes.c_longlong)]
    api.QueryPerformanceFrequency.argtypes = [ctypes.POINTER(ctypes.c_longlong)]
    api.GetSystemTimePreciseAsFileTime.argtypes = [ctypes.POINTER(ctypes.c_ulonglong)]
    before, after, frequency, stamp = ctypes.c_longlong(), ctypes.c_longlong(), ctypes.c_longlong(), ctypes.c_ulonglong()
    if not api.QueryPerformanceFrequency(ctypes.byref(frequency)) or not api.QueryPerformanceCounter(ctypes.byref(before)):
        raise ctypes.WinError(ctypes.get_last_error())
    api.GetSystemTimePreciseAsFileTime(ctypes.byref(stamp))
    if not api.QueryPerformanceCounter(ctypes.byref(after)):
        raise ctypes.WinError(ctypes.get_last_error())
    return {'clock': 'windows_qpc', 'qpc_before': str(before.value), 'qpc_after': str(after.value),
            'frequency': str(frequency.value), 'filetime_100ns': str(stamp.value),
            'recorded_utc': datetime.now(timezone.utc).isoformat()}


class WprRecorder:
    """Own exactly one fresh WPR instance, its commands and original ETL."""

    def __init__(self, root: Path, *, timeout=60, runner=subprocess.run):
        if platform.system() != 'Windows':
            raise RuntimeError('ETW capture requires Windows')
        self.root = root.resolve()
        self.root.mkdir(parents=True, exist_ok=False)
        self.instance = 'AF_E06_' + uuid4().hex
        self.runner, self.timeout, self.running = runner, timeout, False
        self.commands = []
        self.health = {'source': 'etw', 'sensor_id': self.instance, 'state': 'prepared',
                       'coverage': 'unvalidated', 'events_lost': None, 'buffers_lost': None}
        self.profile = self.root / 'profile.wprp'
        self.profile.write_bytes(files('agentforensics.sensor').joinpath('profiles/e06-files-process.wprp').read_bytes())
        self.health['profile_sha256'] = hashlib.sha256(self.profile.read_bytes()).hexdigest()
        self.save()

    def save(self):
        """Update only this run's derived health; original command streams remain immutable."""
        (self.root / 'health.json').write_text(json.dumps(self.health, indent=2), encoding='utf-8')
        (self.root / 'commands.json').write_text(json.dumps(self.commands, indent=2), encoding='utf-8')

    def command(self, name, arguments, *, require=True):
        """Record exact argv, original bytes and exit/timeout without using a shell."""
        prefix = f'{len(self.commands) + 1:02d}-{name}'
        row = {'name': name, 'argv': arguments, 'stdout': prefix + '.stdout.log', 'stderr': prefix + '.stderr.log'}
        self.commands.append(row)
        try:
            with (self.root / row['stdout']).open('xb') as out, (self.root / row['stderr']).open('xb') as error:
                result = self.runner(arguments, cwd=self.root, stdout=out, stderr=error, timeout=self.timeout)
            row['exit_code'] = result.returncode
        except Exception as exc:
            row['error_type'] = type(exc).__name__
            self.save()
            raise
        self.save()
        if require and row['exit_code'] != 0:
            raise RuntimeError('ETW command failed: ' + name)
        return (self.root / row['stdout']).read_bytes()

    def start(self):
        """Validate the profile then start only the named, fresh file-mode session."""
        if self.running or self.health['state'] != 'prepared':
            raise RuntimeError('Fresh recorder required')
        try:
            self.command('profile-list', ['wpr.exe', '-profiles', str(self.profile)])
            self.health['start_clock'] = windows_clock()
            temporary = self.root / 'wpr-temp'; temporary.mkdir()
            self.command('start', ['wpr.exe', '-start', str(self.profile) + '!AgentForensicsE06', '-filemode',
                                   '-recordtempto', str(temporary), '-instancename', self.instance])
            self.running = True
            self.command('running-status', ['wpr.exe', '-status', '-instancename', self.instance])
            self.health['state'] = 'recording'
            self.save()
        except Exception as exc:
            self.health.update(state='failed', error_type=type(exc).__name__)
            self.save()
            # A fresh unique name was generated for this invocation; never
            # touch the default WPR instance or another application's session.
            if any(row['name'] == 'start' for row in self.commands):
                try:
                    self.cancel()
                except Exception as cleanup:
                    self.health['cleanup_error_type'] = type(cleanup).__name__
                    self.save()
            raise

    def stop(self):
        """Save the ETL from our own instance, never issue a global stop/cancel."""
        if not self.running:
            raise RuntimeError('Owned recording is not running')
        help_text = self.command('stop-help', ['wpr.exe', '-help', 'stop'])
        command = ['wpr.exe', '-stop', str(self.root / 'original.etl')]
        if b'skipPdbGen' in help_text:
            command.append('-skipPdbGen')
        command += ['-instancename', self.instance]
        self.command('final-status', ['wpr.exe', '-status', '-instancename', self.instance], require=False)
        self.command('stop', command)
        self.running = False
        self.health.update(state='captured_unvalidated', stop_clock=windows_clock(),
                           etl_sha256=hashlib.sha256((self.root / 'original.etl').read_bytes()).hexdigest())
        self.save()

    def decode(self):
        """Preserve strict tracerpt exports; do not combine -rts with -summary."""
        if self.health['state'] != 'captured_unvalidated':
            raise RuntimeError('Original ETL required')
        etl = str(self.root / 'original.etl')
        self.command('decode-raw', ['tracerpt.exe', etl, '-o', str(self.root / 'events.xml'), '-of', 'XML',
                                   '-rts', '-export', str(self.root / 'schema.xml')])
        self.command('decode-summary', ['tracerpt.exe', etl, '-o', str(self.root / 'events-summary-pass.xml'),
                                       '-of', 'XML', '-summary', str(self.root / 'summary.txt')])
        self.health['state'] = 'decoded_unvalidated'
        self.save()

    def cancel(self):
        """Best-effort cleanup scoped to our instance; retain all errors and partial files."""
        try:
            self.command('cancel-owned', ['wpr.exe', '-cancel', '-instancename', self.instance], require=False)
        finally:
            self.running = False
