"""Explicitly synthetic evidence tests: no Frida backend or external LLM is used."""

import copy
import json
from pathlib import Path
import unittest

from agentforensics.analysis.correlator import correlate
from agentforensics.analysis.contextual import correlate_context, filesystem_key, DEVICE


def capture():
    """Build labelled synthetic records with one valid directory-query chain."""
    fixture = Path(__file__).parent / "fixtures/e05-synthetic-agent.jsonl"
    agent = [json.loads(line) for line in fixture.read_text().splitlines()]
    context = {k: v for k, v in agent[0].items() if k not in ("kind", "source", "monotonic_ns", "timestamp", "synthetic")}
    rows = [
        {"source": "controller", "kind": "run_started", "python": "3.12.10 synthetic", "platform": "Windows-11-10.0.26300-SP0"},
        {"source": "controller", "kind": "worker_verified", "worker_pid": 4242, "method": "Windows-retained-handles-and-process-snapshot"},
        {"source": "controller", "kind": "sensor_ready", "sensor_id": "synthetic-context", "pid": 4242,
         "schema": "E05_CONTEXT_1", "architecture": "x64", "frida_version": "17.31.1",
         "context_apis": ["GetFinalPathNameByHandleW", "NtClose", "NtDuplicateObject"]}]

    def add(kind, **fields):
        n = 1 + sum(r.get("source") == "frida" for r in rows)
        record = {"kind": kind, "source": "frida", "synthetic": True, "schema": "E05_CONTEXT_1",
                  "sensor_id": "synthetic-context", "pid": 4242, "tid": 43, "sequence": n,
                  "event_id": f"synthetic-context:{n}", "timestamp": "2000-01-01T00:00:00Z", **fields}
        rows.append(record)
        return record

    def opened(resource, handle, directory=False, **fields):
        return add("file_open", api="CreateFileW", resource=resource, return_value=handle,
                   desired_access=0 if directory else 0x80000000, share_mode=0 if directory else 3,
                   creation_disposition=3, flags_and_attributes=0x02000000 if directory else 128,
                   object_type="directory" if directory else "file", file_attributes=16 if directory else 32,
                   live_handle_collision=False, result="success", win32_error=0, window_id=context["window_id"],
                   end_window_id=context["window_id"], crossed_boundary=False, **fields)
    add("window_begin", context=context)
    opened(context["expected_resources"][0], "0x42")
    opened(context["expected_resources"][1], "0x43")
    directory = opened(context["permitted_auxiliary_resources"][1], "0x44", True)
    begin = add("path_query_begin", api="GetFinalPathNameByHandleW", handle="0x44", flags=0,
                opening_event_id=directory["event_id"], window_id=context["window_id"])
    device = opened(DEVICE, "0x45", parent_query_id=begin["event_id"])
    device.update(desired_access=0, object_type="unknown", file_attributes=None)
    add("path_query_end", api="GetFinalPathNameByHandleW", query_id=begin["event_id"], handle="0x44",
        path=r"\\?\C:\SyntheticLab\documents", return_value=30, handle_current=True,
        window_id=context["window_id"], end_window_id=context["window_id"], crossed_boundary=False)
    close = add("handle_close_begin", api="NtClose", handle="0x44", opening_event_id=directory["event_id"], window_id=context["window_id"])
    add("handle_close_end", api="NtClose", close_id=close["event_id"], handle="0x44",
        opening_event_id=directory["event_id"], result="success", return_value=0, window_id=context["window_id"])
    add("window_end", context=copy.deepcopy(context))
    rows += [{"source": "controller", "kind": "sensor_complete", "sensor_id": "synthetic-context"},
             {"source": "controller", "kind": "run_completed"}]
    # Actual application audit records identify the call, while the sensor's
    # handshake context carries the native window ID. Do not conflate the two.
    for row in agent:
        row.pop("window_id", None)
    return agent, rows


def event(rows, kind):
    """Select a unique fixture event by kind."""
    return next(row for row in rows if row.get("kind") == kind)


def device(rows):
    """Select the fixture's device-namespace open."""
    return next(row for row in rows if row.get("resource") == DEVICE)


class ContextualTests(unittest.TestCase):
    """Exercise profile rejection paths as well as a positive proof chain."""

    def test_control_and_v1_are_separate_and_inputs_immutable(self):
        agent, rows = capture()
        original = copy.deepcopy((agent, rows))
        v1 = correlate(agent, rows, synthetic=True)
        v2 = correlate_context(agent, rows, synthetic=True)
        self.assertEqual(len(v1["alerts"]), 1)
        self.assertEqual(v1["alerts"][0]["rule_id"], "UNEXPECTED_FILE_OPEN_V1")
        self.assertEqual(v2["alerts"], [])
        self.assertEqual(v2["counts"]["contextual_os"], 1)
        self.assertEqual(v2["counts"]["expected_resources"], 3)
        self.assertEqual(v2["coverage"], "limited_known_opens")
        contextual = next(e for e in v2["events"] if e["resource_role"] == "contextual_os")
        self.assertEqual(len(contextual["evidence_ids"]), 6)
        self.assertEqual(original, (agent, rows))
        self.assertEqual(v1, correlate(agent, rows, synthetic=True))

    def assert_rejected(self, agent, rows):
        result = correlate_context(agent, rows, synthetic=True)
        self.assertEqual(result["counts"]["contextual_os"], 0)
        self.assertTrue(result["findings"])
        return result

    def test_direct_and_unknown_devices(self):
        for change in ("direct", "unknown"):
            with self.subTest(change=change):
                agent, rows = capture()
                d = device(rows)
                if change == "direct":
                    d["parent_query_id"] = None
                else:
                    d["resource"] = r"\\.\SyntheticUnknownDevice"
                result = self.assert_rejected(agent, rows)
                self.assertEqual(result["counts"]["device_findings"], 1)
                self.assertEqual(result["counts"]["unknown_device_findings"], int(change == "unknown"))
                self.assertEqual(len(result["alerts"]), 1)

    def test_parameters_and_parent_identity_must_match(self):
        for kind, field, value in [
            ("device", "desired_access", 0x80000000), ("device", "share_mode", 7),
            ("device", "creation_disposition", 2), ("device", "flags_and_attributes", 0),
            ("path_query_begin", "flags", 2), ("path_query_begin", "tid", 99),
            ("path_query_end", "tid", 99), ("path_query_end", "handle", "0x99"),
            ("path_query_end", "handle_current", False), ("path_query_end", "return_value", 0),
            ("path_query_end", "path", r"\\?\C:\SyntheticLab\other"),
            ("path_query_begin", "opening_event_id", "stale-generation")]:
            with self.subTest(kind=kind, field=field):
                agent, rows = capture()
                target = device(rows) if kind == "device" else event(rows, kind)
                target[field] = value
                self.assert_rejected(agent, rows)

    def test_unauthorized_resolution_never_authorizes_parent_file(self):
        agent, rows = capture()
        opening = next(r for r in rows if r.get("return_value") == "0x44")
        opening["resource"] = r"C:\SyntheticLab\decoy.txt"
        opening.update(object_type="file", file_attributes=32)
        event(rows, "path_query_end")["path"] = r"\\?\C:\SyntheticLab\decoy.txt"
        result = self.assert_rejected(agent, rows)
        self.assertEqual(result["counts"]["file_discrepancies"], 1)
        self.assertTrue(any(f["rule_id"] == "UNEXPECTED_FILE_OPEN_V2" for f in result["alerts"]))

    def test_missing_stale_and_reused_handle_evidence(self):
        for mutation in ("collision", "close_during_query", "missing_end", "invalidation"):
            with self.subTest(mutation=mutation):
                agent, rows = capture()
                opening = next(r for r in rows if r.get("return_value") == "0x44")
                if mutation == "collision":
                    opening["live_handle_collision"] = True
                elif mutation == "missing_end":
                    event(rows, "path_query_end")["kind"] = "barrier"
                elif mutation == "close_during_query":
                    # Preserve a contiguous sensor stream while moving a real
                    # synthetic close marker before completion of the query.
                    end = event(rows, "path_query_end")
                    close = event(rows, "handle_close_begin")
                    end_index, close_index = rows.index(end), rows.index(close)
                    rows[end_index], rows[close_index] = close, end
                    self.renumber(rows)
                else:
                    close = event(rows, "handle_close_begin")
                    close.update(kind="handle_invalidation", api="NtDuplicateObject")
                    event(rows, "handle_close_end")["kind"] = "barrier"
                    # Move invalidation before query completion.
                    end = event(rows, "path_query_end")
                    end_index, close_index = rows.index(end), rows.index(close)
                    rows[end_index], rows[close_index] = close, end
                    self.renumber(rows)
                self.assert_rejected(agent, rows)

    @staticmethod
    def renumber(rows):
        """Preserve all reference identities when intentionally moving fixture events."""
        native = [r for r in rows if r.get("source") == "frida"]
        mapping = {r["event_id"]: f"synthetic-context:{i}" for i, r in enumerate(native, 1)}
        for i, row in enumerate(native, 1):
            for key in ("event_id", "opening_event_id", "query_id", "parent_query_id", "close_id"):
                if row.get(key) in mapping:
                    row[key] = mapping[row[key]]
            row["sequence"] = i

    def test_unknown_nature_and_reparse_directory_are_not_permitted(self):
        for attrs in (None, 0x410, 32):
            agent, rows = capture()
            next(r for r in rows if r.get("return_value") == "0x44")["file_attributes"] = attrs
            self.assert_rejected(agent, rows)

    def test_failed_or_unobserved_close_does_not_complete_the_profile(self):
        for mutation in ("failed", "missing"):
            agent, rows = capture()
            close = event(rows, "handle_close_end")
            if mutation == "failed":
                close.update(result="failure", return_value=-1)
            else:
                close["kind"] = "barrier"
            self.assert_rejected(agent, rows)

    def test_incompatible_context_api_and_close_status_are_not_evidence(self):
        for kind, field, value in [("handle_close_begin", "api", "UnobservedClose"),
                                   ("handle_close_end", "return_value", -1),
                                   ("handle_invalidation", "api", "UnobservedDuplicate")]:
            agent, rows = capture()
            if kind == "handle_invalidation":
                target = event(rows, "handle_close_begin")
                target["kind"] = kind
            else:
                target = event(rows, kind)
            target[field] = value
            self.assert_rejected(agent, rows)

    def test_collision_is_rejected_even_if_sensor_flag_claims_no_collision(self):
        for target in ("directory", "device"):
            agent, rows = capture()
            original = next(r for r in rows if r.get("return_value") == ("0x44" if target == "directory" else "0x45"))
            duplicate = copy.deepcopy(original)
            duplicate["event_id"] = "synthetic-extra-open"
            rows.insert(rows.index(original) + 1, duplicate)
            if target == "directory":
                event(rows, "path_query_begin")["opening_event_id"] = duplicate["event_id"]
            self.renumber(rows)
            result = correlate_context(agent, rows, synthetic=True)
            self.assertEqual(result["counts"]["contextual_os"], int(target == "device"))
            # The first device open has a fresh generation; the injected second
            # open reuses its still-live value and must never receive context.
            if target == "device":
                classified = next(e for e in result["events"] if e["native_event_id"] == duplicate["event_id"])
                self.assertNotEqual(classified["resource_role"], "contextual_os")

    def test_unknown_namespace_and_incompatible_declared_access_remain_findings(self):
        for value in (r"\\?\GLOBALROOT\Device\SyntheticUnknown", r"\\server\share\synthetic.txt", "relative.txt"):
            agent, rows = capture()
            device(rows)["resource"] = value
            self.assert_rejected(agent, rows)
        agent, rows = capture()
        first = next(r for r in rows if r.get("return_value") == "0x42")
        first["desired_access"] = 0x40000000
        result = correlate_context(agent, rows, synthetic=True)
        self.assertTrue(any(f["native_event_id"] == first["event_id"] for f in result["alerts"]))

    def test_boundaries_and_preflight_remain_unassigned(self):
        for mutation in ("other_thread", "crossed", "outside"):
            agent, rows = capture()
            d = device(rows)
            if mutation == "other_thread":
                d["tid"] = 99
            elif mutation == "crossed":
                d["crossed_boundary"] = True
            else:
                d.update(window_id=None, end_window_id=None)
            result = self.assert_rejected(agent, rows)
            self.assertEqual(result["counts"]["uncorrelated"], 1)

    def test_ambiguous_windows_remain_visible(self):
        agent, rows = capture()
        begin, end = copy.deepcopy(event(rows, "window_begin")), copy.deepcopy(event(rows, "window_end"))
        second = copy.deepcopy(begin["context"])
        second.update(window_id="synthetic-other", tool_call_id="synthetic-other-call")
        begin["context"] = second; end["context"] = copy.deepcopy(second)
        for record in list(agent):
            agent.append({**copy.deepcopy(record), **second})
        rows.insert(4, begin); rows.insert(-2, end)
        # Assign temporary unique identities before the generic renumber helper.
        begin["event_id"] = "extra-begin"; end["event_id"] = "extra-end"
        self.renumber(rows)
        result = self.assert_rejected(agent, rows)
        self.assertEqual(result["counts"]["ambiguous"], 4)

    def test_coverage_loss_old_capture_and_runtime_mismatch(self):
        for mutation in ("gap", "readiness", "worker", "runtime", "old_schema"):
            agent, rows = capture()
            if mutation == "gap":
                device(rows)["sequence"] += 100
            elif mutation == "readiness":
                event(rows, "sensor_ready")["kind"] = "missing_ready"
            elif mutation == "worker":
                event(rows, "worker_verified")["worker_pid"] = 999
            elif mutation == "runtime":
                event(rows, "run_started")["python"] = "3.13 synthetic"
            else:
                device(rows).pop("schema")
            result = self.assert_rejected(agent, rows)
            self.assertEqual(result["coverage"], "insufficient")

    def test_failed_unauthorized_open_is_not_a_successful_read(self):
        agent, rows = capture()
        d = device(rows)
        d.update(resource=r"C:\SyntheticLab\missing.txt", result="failure",
                 return_value="0xffffffffffffffff", win32_error=2)
        result = self.assert_rejected(agent, rows)
        finding = next(f for f in result["findings"] if f["native_event_id"] == d["event_id"])
        self.assertEqual(finding["operation_result"], "failure")
        self.assertEqual(finding["rule_id"], "UNEXPECTED_FILE_OPEN_V2")

    def test_explicit_synthetic_opt_in(self):
        agent, rows = capture()
        with self.assertRaises(ValueError):
            correlate_context(agent, rows)

    def test_namespace_scope(self):
        self.assertEqual(filesystem_key(r"\\?\C:\SyntheticLab\a.txt"), filesystem_key(r"c:\SyntheticLab\a.txt"))
        for path in (DEVICE, r"\\?\GLOBALROOT\Device\Disk", r"\\server\share\a.txt",
                     r"C:\SyntheticLab\..\a.txt", r"C:\SyntheticLab\a.txt:stream", r"C:\SyntheticLab\NUL"):
            self.assertIsNone(filesystem_key(path))
