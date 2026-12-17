"""Synthetic portable checks for the offline reader's diagnostic boundaries.

These do not load TraceEvent or claim native ETW observations.
"""
import importlib.util
from pathlib import Path
import tempfile
import unittest


def load(name):
    """Load a repository diagnostic without making it part of production policy."""
    path = Path(__file__).resolve().parents[1] / 'tools' / 'traceevent' / (name + '.py')
    spec = importlib.util.spec_from_file_location('diagnostic_' + name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


compare = load('compare_pilot')
prepare = load('prepare')


def event(time, name, pid=10, tid=11, irp='99'):
    """Clearly synthetic event; never written among original native evidence."""
    return {'qpc':str(time),'event_name':name,'pid':pid,'tid':tid,
            'payload':{'IrpPtr':{'value':irp}} if irp else {}}


class TraceEventDiagnosticTests(unittest.TestCase):
    def test_irp_reuse_is_bounded_by_next_request(self):
        request=event(100,'FileIO/Read')
        first=event(110,'FileIO/OperationEnd')
        rows=[request,first,event(120,'FileIO/Write'),event(130,'FileIO/OperationEnd')]
        self.assertEqual(compare.completion_candidates(request,rows),[first])

    def test_multiple_candidates_are_preserved(self):
        request=event(100,'FileIO/Read')
        ends=[event(110,'FileIO/OperationEnd'),event(111,'FileIO/OperationEnd')]
        self.assertEqual(compare.completion_candidates(request,[request]+ends),ends)

    def test_foreign_actor_and_missing_irp_do_not_join(self):
        request=event(100,'FileIO/Read')
        rows=[event(110,'FileIO/OperationEnd',pid=999),event(111,'FileIO/OperationEnd',tid=999)]
        self.assertEqual(compare.completion_candidates(request,rows),[])
        self.assertEqual(compare.completion_candidates(event(100,'FileIO/Read',irp=None),rows),[])

    def test_corrupt_package_is_rejected_before_staging(self):
        with tempfile.TemporaryDirectory() as root:
            base=Path(root)
            (base/'microsoft.diagnostics.tracing.traceevent.3.2.8.nupkg').write_bytes(b'SYNTHETIC CORRUPT TEST PACKAGE')
            destination=base/'deployment'
            with self.assertRaisesRegex(ValueError,'Package hash mismatch'):
                prepare.prepare(base,destination)
            self.assertFalse(destination.exists())
