"""Portable WPR lifecycle tests with labelled doubles, not native ETW evidence."""

from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from agentforensics.sensor.etw import WprRecorder


class WprTests(unittest.TestCase):
    def test_non_windows_rejected_without_tools(self):
        with patch('agentforensics.sensor.etw.platform.system', return_value='Darwin'):
            with self.assertRaises(RuntimeError):
                WprRecorder(Path('unused'))

    def test_owned_instance_file_mode_and_original_commands(self):
        with tempfile.TemporaryDirectory() as parent:
            commands=[]
            def runner(argv, **kwargs):
                commands.append(argv)
                if '-help' in argv:
                    kwargs['stdout'].write(b'-skipPdbGen')
                if '-stop' in argv:
                    Path(argv[2]).write_bytes(b'SYNTHETIC TEST DOUBLE, NOT AN ETL')
                return SimpleNamespace(returncode=0)
            with patch('agentforensics.sensor.etw.platform.system', return_value='Windows'), patch('agentforensics.sensor.etw.windows_clock', return_value={'synthetic':True}):
                recorder=WprRecorder(Path(parent)/'run',runner=runner)
                recorder.start();recorder.stop();recorder.decode()
            for argv in commands:
                if any(option in argv for option in ('-start','-stop','-status','-cancel')):
                    self.assertEqual(argv[-2:],['-instancename',recorder.instance])
            self.assertIn('-filemode',next(a for a in commands if '-start' in a))
            self.assertFalse(any('-summary' in a and '-rts' in a for a in commands))
            self.assertEqual(recorder.health['coverage'],'unvalidated')
            self.assertIsNone(recorder.health['events_lost'])

    def test_start_failure_cleans_only_own_instance(self):
        with tempfile.TemporaryDirectory() as parent:
            commands=[]
            def runner(argv,**kwargs):
                commands.append(argv)
                return SimpleNamespace(returncode=1 if '-start' in argv else 0)
            with patch('agentforensics.sensor.etw.platform.system', return_value='Windows'), patch('agentforensics.sensor.etw.windows_clock',return_value={'synthetic':True}):
                recorder=WprRecorder(Path(parent)/'run',runner=runner)
                with self.assertRaises(RuntimeError):recorder.start()
            self.assertEqual(recorder.health['state'],'failed')
            self.assertEqual(commands[-1],['wpr.exe','-cancel','-instancename',recorder.instance])
