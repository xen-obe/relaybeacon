import ast
import json
import os
import random
import re
import subprocess
import sys
import tempfile
import unittest
from copy import deepcopy
from datetime import datetime
from enum import StrEnum
from hashlib import sha256
from itertools import product
from pathlib import Path
from types import MappingProxyType
from unittest.mock import Mock, patch
from urllib.parse import quote

from relay_beacon import experiments_cli
from relay_beacon import experiments_consistency as consistency
from relay_beacon.experiment import ExperimentRecord
from relay_manager import reconcile, report
from relay_manager import risk
from relay_manager.ledger import Ledger, connection
from relay_manager.risk import RiskPolicy, assess_experiment, assess_provider


def experiment():
    return {
        "claim": "本次响应只包含一个结果。",
        "experiment_id": "result_count",
        "protocol": "count_results",
        "conditions": {"requested_count": 1},
        "request_hash": "a" * 64,
        "response_hash": "b" * 64,
        "observed_result": {"count": 2},
        "verdict": "FALSIFIED",
        "limitations": ["只检查本次响应。"],
        "timestamp": "2026-01-02T03:04:05Z",
        "rule_version": "1",
    }


def fixed_token_record(verdict="FALSIFIED"):
    """Build a fresh offline record with the producer's fixed rule and capture facts."""
    from relay_beacon.experiments_token import Exchange, token_consistency

    if verdict not in ("FALSIFIED", "NOT_FALSIFIED", "INCONCLUSIVE", "NOT_RUN"):
        raise ValueError("verdict")
    request = b'{"model":"sample","input":"OK","stream":false}'
    sample = None
    if verdict != "NOT_RUN":
        usage = {"input_tokens": 0, "output_tokens": 0}
        if verdict != "INCONCLUSIVE":
            usage["total_tokens"] = int(verdict == "FALSIFIED")
        sample = Exchange(request, json.dumps({"usage": usage}).encode())
    record = token_consistency(sample)
    if record.verdict.value != verdict:
        raise AssertionError("producer verdict does not match the requested fixture")
    return record


def assert_not_run_rejected(case, source, field="request_hash"):
    """Keep a saved execution conflict as a negative at all six public exits."""
    before = deepcopy(source)
    case.assertIn("NOT_RUN", (source["verdict"], source.get("verdict_at_time")))
    case.assertIsNotNone(source[field])
    fields = {*experiment(), "verdict_at_time"}
    public = {name: deepcopy(value) for name, value in source.items() if name in fields}
    public_before = deepcopy(public)
    for name, entry in (
        ("risk_assess", assess_experiment),
        ("risk_archive", risk.experiment_for_archive),
        ("report_json", lambda row: report.export_json([row])),
        ("report_text", report.render_text),
        ("report_html", report.render_html),
        ("report_summary", lambda row: report.render_summary_html([row])),
    ):
        with case.subTest(execution_conflict=name):
            try:
                target = source
                if name.startswith("report_") and source.keys() - fields:
                    # Keep the raw policy extras rejected, then isolate execution
                    # with every contract field, including all capture facts, intact.
                    with case.assertRaisesRegex(ValueError, "^第 1 条记录：含有未约定字段$"):
                        entry(source)
                    target = public
                with case.assertRaisesRegex(ValueError, f"^{field}$"):
                    entry(target)
            finally:
                case.assertEqual(source, before)
                case.assertEqual(public, public_before)


class ExperimentRiskTests(unittest.TestCase):
    @staticmethod
    def _r4t2_record(verdict="FALSIFIED"):
        from relay_beacon.experiments_token import Exchange, context_window

        response = b'{"context_window":2}' if verdict == "FALSIFIED" else b'{"context_window":1}'
        sample = (None if verdict == "NOT_RUN" else
                  Exchange(b"{}", None if verdict == "INCONCLUSIVE" else response))
        row = context_window(sample, declared_tokens=1).to_record_dict()
        if row["verdict"] != verdict:
            raise AssertionError("producer verdict does not match the requested fixture")
        return row

    def test_verdict_projection(self):
        cases = (
            ("FALSIFIED", {"count": 2}, True, True, "high"),
            ("NOT_FALSIFIED", {"count": 1}, True, False, "low"),
            ("INCONCLUSIVE", {"error": "timeout"}, False, False, "unknown"),
            ("NOT_RUN", {}, False, False, "unknown"),
        )
        for verdict, observed, sufficient, contradiction, risk in cases:
            with self.subTest(verdict=verdict):
                record = self._r4t2_record(verdict)
                record["observed_result"].update(observed)
                report = assess_experiment(record)
                self.assertEqual({key: report[key] for key in record}, record)
                self.assertEqual(report["verdict_at_time"], verdict)
                self.assertIs(report["evidence_sufficient"], sufficient)
                self.assertIs(report["explicit_contradiction"], contradiction)
                self.assertIs(report["risk_policy_triggered"], contradiction)
                self.assertEqual(report["risk_level"], risk)
                self.assertNotIn("identity_status", report)
                self.assertNotIn("trusted_pool", report)
                self.assertNotIn("confirmed_fake", report)
                self.assertEqual(json.loads(json.dumps(report, allow_nan=False)), report)

    def test_reassessment_keeps_original_verdict_and_recomputes_risk(self):
        from relay_beacon.experiment import review
        from relay_beacon.experiments_token import RULES

        original = assess_experiment(self._r4t2_record())
        before = deepcopy(original)
        core = ExperimentRecord.from_json(json.dumps(risk.experiment_for_archive(original)))
        reviewed = review(core, RULES, rule_version="2")
        self.assertEqual(reviewed.verdict.value, "INCONCLUSIVE")
        self.assertEqual(reviewed.rule_version_at_time, original["rule_version"])
        self.assertEqual(reviewed.rule_version, "2")
        revised = assess_experiment(original | {"verdict": reviewed.verdict.value})
        self.assertEqual(revised["verdict_at_time"], "FALSIFIED")
        self.assertEqual(revised["verdict"], "INCONCLUSIVE")
        self.assertIs(revised["explicit_contradiction"], False)
        self.assertIs(revised["risk_policy_triggered"], False)
        self.assertEqual(revised["risk_level"], "unknown")
        self.assertEqual(revised["rule_version"], original["rule_version"])
        with self.assertRaisesRegex(ValueError, "^protocol$"):
            assess_experiment(original | {"verdict": "INCONCLUSIVE", "rule_version": "2"})
        self.assertEqual(original, before)

    def test_report_fields_and_history_across_all_four_verdicts(self):
        verdicts = ("FALSIFIED", "NOT_FALSIFIED", "INCONCLUSIVE", "NOT_RUN")
        expected = set(self._r4t2_record()) | {
            "verdict_at_time", "evidence_sufficient", "explicit_contradiction",
            "risk_policy_triggered", "risk_level", "risk_reason",
        }
        for current, original in product(verdicts, repeat=2):
            with self.subTest(current=current, original=original):
                if current in verdicts[:2] or original in verdicts[:2]:
                    legacy = experiment() | {"verdict": current, "verdict_at_time": original,
                                             "trusted_pool": True, "risk_level": "critical"}
                    before = deepcopy(legacy)
                    if "NOT_RUN" in (current, original):
                        assert_not_run_rejected(self, legacy)
                    binding = legacy | {
                        field: "INCONCLUSIVE" for field in ("verdict", "verdict_at_time")
                        if legacy[field] == "NOT_RUN"
                    }
                    binding_before = deepcopy(binding)
                    with self.assertRaisesRegex(ValueError, "^protocol$"):
                        assess_experiment(binding)
                    self.assertEqual(binding, binding_before)
                    self.assertEqual(legacy, before)
                supported = (current if current in verdicts[:2] else
                             original if original in verdicts[:2] else current)
                record = self._r4t2_record(supported) | {
                    "verdict": current, "verdict_at_time": original,
                    "trusted_pool": True, "risk_level": "critical",
                }
                before = deepcopy(record)
                if "NOT_RUN" in (current, original) and record["request_hash"] is not None:
                    assert_not_run_rejected(self, record)
                    if current in verdicts[:2] or original in verdicts[:2]:
                        continue
                    # This separate control uses an actually unexecuted producer sample.
                    record = self._r4t2_record("NOT_RUN") | {
                        "verdict": current, "verdict_at_time": original,
                        "trusted_pool": True, "risk_level": "critical",
                    }
                    before = deepcopy(record)
                if current in verdicts[:2] and original in verdicts[:2] and current != original:
                    with self.assertRaisesRegex(ValueError, "^verdict_at_time$"):
                        assess_experiment(record)
                else:
                    report = assess_experiment(record)
                    self.assertEqual(set(report), expected)
                    self.assertEqual((report["verdict"], report["verdict_at_time"]), (current, original))
                    self.assertIs(report["explicit_contradiction"], current == "FALSIFIED")
                    self.assertIs(report["evidence_sufficient"], current in verdicts[:2])
                    self.assertEqual(assess_experiment(json.loads(json.dumps(report))), report)
                self.assertEqual(record, before)

    def test_only_contract_fields_are_copied(self):
        source = self._r4t2_record()
        record = deepcopy(source) | {"headers": {"extra": "sentinel"}}
        report = assess_experiment(record)
        record["conditions"].clear()
        record["observed_result"].clear()
        record["limitations"].clear()
        self.assertNotIn("confirmed_fake", report)
        self.assertNotIn("headers", report)
        for field in ("conditions", "observed_result", "limitations"):
            self.assertEqual(report[field], source[field])

    def test_rejects_missing_fields_and_invalid_verdicts(self):
        for field in experiment():
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, f"^{field}$"):
                record = experiment()
                del record[field]
                assess_experiment(record)
        for field, value in product(("verdict", "verdict_at_time"),
                                    ("VERIFIED", "PASS", "clean", "confirmed_fake", "critical",
                                     "falsified", None, [])):
            with self.subTest(field=field, value=value), self.assertRaisesRegex(ValueError, f"^{field}$"):
                assess_experiment(experiment() | {field: value})

    def test_requires_nonblank_metadata_and_nonempty_evidence(self):
        for field in ("claim", "experiment_id", "protocol", "rule_version"):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, f"^{field}$"):
                assess_experiment(self._r4t2_record() | {field: " "})
        for verdict, observed in product(("FALSIFIED", "NOT_FALSIFIED"), (None, " ", {}, [])):
            with self.subTest(verdict=verdict, observed=observed):
                with self.assertRaisesRegex(ValueError, "^observed_result$"):
                    assess_experiment(self._r4t2_record() | {"verdict": verdict, "observed_result": observed})
        for observed in (0, False):
            record = self._r4t2_record()
            record["observed_result"]["count"] = observed
            report = assess_experiment(record)
            self.assertIs(report["observed_result"]["count"], observed)
            self.assertTrue(report["explicit_contradiction"])

    def test_verdict_checks_the_serialized_text(self):
        class Verdict(StrEnum):
            FALSIFIED = "FALSIFIED"
            NOT_RUN = "NOT_RUN"

        class SpoofedVerdict(str):
            def __str__(self):
                return "FALSIFIED"

            def __eq__(self, other):
                return other == "FALSIFIED"

            def __hash__(self):
                return hash("FALSIFIED")

        legacy = self._r4t2_record() | {"verdict": Verdict.FALSIFIED,
                                       "verdict_at_time": Verdict.NOT_RUN}
        assert_not_run_rejected(self, legacy)
        for verdict in (Verdict.FALSIFIED, Verdict.NOT_RUN):
            with self.subTest(enum_verdict=verdict.value):
                record = self._r4t2_record(verdict.value) | {
                    "verdict": verdict, "verdict_at_time": verdict,
                }
                before = deepcopy(record)
                report = assess_experiment(record)
                self.assertIs(type(report["verdict"]), str)
                self.assertIs(type(report["verdict_at_time"]), str)
                self.assertEqual((report["verdict"], report["verdict_at_time"]),
                                 (verdict.value, verdict.value))
                self.assertEqual(record, before)
        for field in ("verdict", "verdict_at_time"):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, f"^{field}$"):
                assess_experiment(self._r4t2_record() | {field: SpoofedVerdict("VERIFIED")})

    def test_structured_read_only_record_can_be_saved_as_json(self):
        source = self._r4t2_record()
        inner = {"actual": 2}
        record = MappingProxyType(source | {
            "conditions": MappingProxyType(source["conditions"]),
            "observed_result": MappingProxyType(source["observed_result"] | {
                "counts": (MappingProxyType(inner),),
            }),
            "limitations": tuple(source["limitations"]),
        })
        report = assess_experiment(record)
        inner["actual"] = 1
        self.assertEqual(report["observed_result"], source["observed_result"] | {"counts": [{"actual": 2}]})
        self.assertEqual(report["protocol"], source["protocol"])
        self.assertEqual(report["conditions"], source["conditions"])
        self.assertEqual(report["limitations"], source["limitations"])
        self.assertEqual(json.loads(json.dumps(report, allow_nan=False)), report)

        legacy = MappingProxyType(experiment() | {
            "protocol": MappingProxyType({"steps": ("count_results",)}),
            "conditions": MappingProxyType({"requested_count": 1}),
            "observed_result": MappingProxyType({"counts": (MappingProxyType({"actual": 2}),)}),
            "limitations": ("只检查本次响应。",),
        })
        for verdict in ("FALSIFIED", "NOT_FALSIFIED"):
            with self.subTest(verdict=verdict), self.assertRaisesRegex(ValueError, "^protocol$"):
                assess_experiment(legacy | {"verdict": verdict})
        provisional = self._r4t2_record("INCONCLUSIVE") | {
            "protocol": legacy["protocol"], "conditions": legacy["conditions"],
            "observed_result": legacy["observed_result"], "limitations": legacy["limitations"],
        }
        saved = assess_experiment(MappingProxyType(provisional))
        self.assertEqual(saved["observed_result"], {"counts": [{"actual": 2}]})
        self.assertEqual(saved["protocol"], {"steps": ["count_results"]})
        self.assertEqual(saved["conditions"], {"requested_count": 1})
        self.assertEqual(saved["limitations"], ["只检查本次响应。"])
        self.assertEqual(saved["verdict"], "INCONCLUSIVE")
        self.assertEqual(saved["verdict_at_time"], "INCONCLUSIVE")
        self.assertEqual(json.loads(json.dumps(saved, allow_nan=False)), saved)

    def test_malformed_metadata_is_not_copied(self):
        for field, value in (("protocol", {}), ("conditions", []), ("conditions", {1: "value"}),
                             ("request_hash", {"body": "raw"}), ("response_hash", False),
                             ("conditions", "free text"), ("observed_result", [1]), ("observed_result", "text"),
                             ("timestamp", 0), ("limitations", ["first", None]), ("limitations", None)):
            with self.subTest(field=field, value=value), self.assertRaisesRegex(ValueError, f"^{field}$"):
                assess_experiment(experiment() | {field: value})

    def test_hash_and_timestamp_formats(self):
        source = DecisiveArchiveEvidenceTests.token_record("reasoning_ratio", "FALSIFIED").to_dict()
        for field, value in product(("request_hash", "response_hash"),
                                    ("not-a-digest", "F" * 64, "z" * 64, "a" * 63, "b" * 65, [], None)):
            with self.subTest(field=field, value=value), self.assertRaisesRegex(ValueError, f"^{field}$"):
                assess_experiment(source | {field: value})
        for value in (None, "not-a-timestamp", "2026-01-02", "2026-01-02T03:04:05", "2026-02-30T03:04:05Z",
                      "2026-01-02X03:04:05+00:00", "2026-01-02T03:04:05+08:99"):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "^timestamp$"):
                assess_experiment(experiment() | {"timestamp": value})
        for verdict in ("NOT_RUN", "INCONCLUSIVE"):
            record = experiment() | {"verdict": verdict, "timestamp": "2026-01-02T03:04:05.000123+08:00",
                                     "request_hash": None, "response_hash": None, "observed_result": {}}
            self.assertEqual(assess_experiment(record)["timestamp"], record["timestamp"])

    def test_invisible_text_and_empty_structured_protocol_are_not_content(self):
        for field, value in (("claim", "\u200b\n"), ("experiment_id", "\x00"), ("rule_version", "\ufeff"),
                             ("protocol", "\u200b"), ("protocol", {"steps": [None, " ", {}, []]}),
                             ("observed_result", {"text": ["\x00", "\u200b"]})):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, f"^{field}$"):
                assess_experiment(self._r4t2_record() | {field: value})
        legacy = experiment() | {"protocol": {"threshold": 0}, "claim": "本次\n只返回一项。"}
        with self.assertRaisesRegex(ValueError, "^protocol$"):
            assess_experiment(legacy)
        record = self._r4t2_record("INCONCLUSIVE") | {
            "protocol": {"threshold": 0}, "claim": "本次\n只返回一项。",
        }
        self.assertEqual(assess_experiment(record)["claim"], record["claim"])
        self.assertEqual(assess_experiment(record)["protocol"], {"threshold": 0})

    def test_redaction_marker_alone_is_not_a_protocol_or_decisive_observation(self):
        redacted = {"items": [None, {"text": " [已脱敏] "}]}
        with self.assertRaisesRegex(ValueError, "^protocol$"):
            assess_experiment(self._r4t2_record() | {"protocol": redacted})
        for verdict in ("FALSIFIED", "NOT_FALSIFIED"):
            with self.subTest(verdict=verdict), self.assertRaisesRegex(ValueError, "^observed_result$"):
                assess_experiment(self._r4t2_record() | {"verdict": verdict, "observed_result": redacted})
        record = self._r4t2_record()
        record["observed_result"].update(redacted | {"count": 0})
        report = assess_experiment(record)
        with self.assertRaisesRegex(ValueError, "^observed_result$"):
            assess_experiment(record | {"observed_result": redacted | {"count": 0}})
        self.assertEqual(report["observed_result"]["items"], redacted["items"])
        record = self._r4t2_record("INCONCLUSIVE") | {"observed_result": redacted}
        self.assertFalse(assess_experiment(record)["evidence_sufficient"])

    def test_nested_results_cannot_supply_a_second_verdict_or_admission(self):
        fields = ("conditions", "protocol", "observed_result")
        for field, name in product(fields, ("verdict", "verdict_at_time", "identity_status", "confirmed_fake",
                                            "trusted_pool", "trustedPoolEligible", "risk_level", "risk_reason",
                                            "explicit_contradiction", "evidence_sufficient", "risk_policy_triggered")):
            with self.subTest(field=field, name=name), self.assertRaisesRegex(ValueError, f"^{field}$"):
                assess_experiment(experiment() | {field: {"nested": [{name: "VERIFIED"}]}})

    def test_rejects_private_fields_even_in_arrays_and_read_only_mappings(self):
        for field, name in product(("conditions", "protocol", "observed_result"),
                                   ("api_key", "apiKey", "X-API-Key", "proxy_authorization", "Authorization",
                                    "Cookie", "x-access-token", "password", "secret", "Headers", "requestHeaders",
                                    "response-body", "raw", "rawRequest", "raw_response", "body", "messages",
                                    "raw_response_text", "request_payload", "api_key_value", "Api_Key_Env",
                                    "X-Key", "bearer", "auth", "prompt", "key_value", "accessKeyId",
                                    "response_raw", "requestRaw", "raw_prompt", "prompt_raw", "rawBody",
                                    "authorization_value", "tokenValue", "x-api-key-value", "password_value")):
            nested = {"nested": (MappingProxyType({name: "sentinel"}),)}
            with self.subTest(field=field, name=name), self.assertRaisesRegex(ValueError, f"^{field}$"):
                assess_experiment(self._r4t2_record() | {field: nested})
        for item in (["Authorization", "sentinel"], {"name": "X-API-Key", "value": "sentinel"},
                     "Bearer sentinel", "Cookie: sentinel", "?api_key=sentinel", {"api_key_env": "bad-name"},
                     ["api_key_env", "bad-name"], {"name": "api_key_env", "value": "bad-name"},
                     "site_sk-example", "accessToken=sentinel", "https://name:sentinel@example.invalid"):
            with self.subTest(item=item), self.assertRaisesRegex(ValueError, "^conditions$"):
                assess_experiment(self._r4t2_record() | {"conditions": {"nested": [item]}})
        conditions = {"api_key_env": "RELAY_TEST_KEY", "input_tokens": 0}
        legacy = experiment() | {"conditions": conditions}
        with self.assertRaisesRegex(ValueError, "^protocol$"):
            assess_experiment(legacy)
        record = self._r4t2_record("INCONCLUSIVE") | {"conditions": conditions}
        report = assess_experiment(record)
        self.assertEqual(json.loads(json.dumps(report, allow_nan=False))["conditions"], conditions)
        self.assertEqual(report["verdict_at_time"], "INCONCLUSIVE")
        decisive = self._r4t2_record()
        with self.assertRaisesRegex(ValueError, "^conditions$"):
            assess_experiment(decisive | {"conditions": decisive["conditions"] | conditions})

    def test_known_echo_is_rejected_without_printing_it(self):
        secret = "opaque-sentinel"
        for field, value in (("claim", "echo " + secret), ("experiment_id", secret), ("rule_version", secret),
                             ("protocol", {secret: True}), ("limitations", [secret]),
                             ("conditions", {"nested": [{"site": secret}]}), ("observed_result", {"model": secret})):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, f"^{field}$"):
                assess_experiment(experiment() | {field: value}, secrets=[secret])
        for field in ("claim", "protocol", "experiment_id", "rule_version"):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, f"^{field}$"):
                assess_experiment(experiment() | {field: "sk-example-sentinel"})

    def test_invalid_secret_collections_identify_only_the_argument(self):
        for value in (None, 1, b"", bytearray(), {"label": "opaque-sentinel"}, ["text", 0]):
            for entry, argument in ((assess_experiment, experiment()), (assess_provider, "fixture")):
                with self.subTest(entry=entry.__name__, kind=type(value).__name__):
                    with self.assertRaisesRegex(TypeError, "^secrets$"):
                        entry(argument, secrets=value)

    def test_secrets_are_checked_on_serialized_text_including_keys_and_digests(self):
        class Disguised(str):
            def __str__(self):
                return "public"

        for field, value in (("observed_result", {Disguised("api_key"): "value"}),
                             ("conditions", {"model": Disguised("opaque-sentinel")}),
                             ("request_hash", "a" * 64), ("response_hash", "a" * 64)):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, f"^{field}$"):
                record = experiment() | {"request_hash": "c" * 64} | {field: value}
                assess_experiment(record, secrets=iter(["opaque-sentinel", "a" * 64]))

    def test_malformed_or_empty_observations_are_not_evidence(self):
        cyclic = []
        cyclic.append(cyclic)
        malformed = ({"data": b""}, {"count": float("nan")}, {"data": float("inf")}, {"items": cyclic},
                     {"text": "\ud800"}, {"\ud800": True})
        for verdict, observed in product(("FALSIFIED", "NOT_FALSIFIED"),
                                         (*malformed, {"count": [None, {}, " "]})):
            with self.subTest(verdict=verdict, observed=observed):
                with self.assertRaisesRegex(ValueError, "^observed_result$"):
                    assess_experiment(self._r4t2_record() | {"verdict": verdict, "observed_result": observed})
        for observed in malformed:
            with self.subTest(observed=observed), self.assertRaisesRegex(ValueError, "^observed_result$"):
                assess_experiment(self._r4t2_record() | {"verdict": "INCONCLUSIVE", "observed_result": observed})
        record = self._r4t2_record()
        record["observed_result"].update({"present": True, "value": None})
        report = assess_experiment(record)
        self.assertTrue(report["evidence_sufficient"])
        self.assertIs(report["observed_result"]["present"], True)
        self.assertIsNone(report["observed_result"]["value"])
        with self.assertRaisesRegex(ValueError, "^observed_result$"):
            assess_experiment(record | {"observed_result": {"present": True, "value": None}})

    def test_unencodable_integer_is_rejected_before_export(self):
        limit = sys.get_int_max_str_digits()
        if not limit:
            self.skipTest("解释器未限制整数转十进制的位数")
        with self.assertRaisesRegex(ValueError, "^observed_result$"):
            assess_experiment(experiment() | {"observed_result": {"count": 10 ** limit}})

    def test_deep_observation_is_checked_and_serializable(self):
        observed = False
        for depth in range(600):
            observed = {"nested": observed} if depth % 2 == 0 else [observed]
        record = self._r4t2_record()
        record["observed_result"]["result"] = observed
        report = assess_experiment(record)
        self.assertTrue(report["evidence_sufficient"])
        self.assertIn('"nested": false', json.dumps(report, allow_nan=False))


class RiskBoundaryTests(unittest.TestCase):
    def _r4t1_experiment(self, verdict="FALSIFIED"):
        from relay_beacon.experiments_token import Exchange, context_window

        if not hasattr(self, "_r4t1_records"):
            self._r4t1_records = {}
        if verdict not in self._r4t1_records:
            samples = {
                "FALSIFIED": Exchange(b"{}", b'{"context_window":8192}'),
                "NOT_FALSIFIED": Exchange(b"{}", b'{"context_window":4096}'),
                "INCONCLUSIVE": Exchange(b"{}", b"{}"),
                "NOT_RUN": None,
            }
            record = context_window(samples[verdict], declared_tokens=4096).to_record_dict()
            self.assertEqual(record["verdict"], verdict)
            self._r4t1_records[verdict] = record
        return deepcopy(self._r4t1_records[verdict])

    def _r4t1_observed(self, annotations):
        captured = self._r4t1_experiment()["observed_result"]
        for name in captured.keys() & annotations.keys():
            self.assertEqual(json.dumps(captured[name]), json.dumps(annotations[name]))
        return deepcopy(annotations) | captured

    def _r4t1_public_conditions(self, conditions):
        for verdict, slot in product(("FALSIFIED", "NOT_FALSIFIED"), ("verdict", "verdict_at_time")):
            source = self._r4t1_experiment(verdict)
            for changed, field in ((source["conditions"] | conditions, "conditions"),
                                   (conditions, "observed_result")):
                record = source | {
                    "conditions": deepcopy(changed), "verdict": "INCONCLUSIVE",
                    "verdict_at_time": "INCONCLUSIVE", slot: verdict,
                }
                before = deepcopy(record)
                for entry in (assess_experiment, risk.experiment_for_archive):
                    with self.subTest(verdict=verdict, slot=slot, field=field, entry=entry.__name__):
                        with self.assertRaisesRegex(ValueError, "^" + field + "$"):
                            entry(record)
                        self.assertEqual(record, before)
        return self._r4t1_experiment("INCONCLUSIVE") | {"conditions": deepcopy(conditions)}

    def test_risk_archive_and_report_share_evidence_requirements(self):
        from relay_manager import report

        for slot, verdict in product(("verdict", "verdict_at_time"), ("FALSIFIED", "NOT_FALSIFIED")):
            record = DecisiveArchiveEvidenceTests.token_record("reasoning_ratio", verdict).to_dict() | {
                "verdict": "INCONCLUSIVE", "verdict_at_time": "INCONCLUSIVE", slot: verdict,
            }
            for change in ({"request_hash": None}, {"response_hash": None}, {"observed_result": {}},
                           {"observed_result": {"text": "[已脱敏]"}},
                           {"observed_result": {"comparison_attempted": True}},
                           {"observed_result": {"executed": False, "count": 2}},
                           {"observed_result": {"executed": True}}):
                for operation in (risk.experiment_for_archive, lambda row: report.export_json([row])):
                    with self.subTest(slot=slot, verdict=verdict, change=change, operation=operation):
                        with self.assertRaises(ValueError):
                            operation(record | change)

    def test_risk_archive_roundtrips_through_report_for_all_four_states(self):
        from relay_manager import report

        for current, original in product(report.VERDICTS, repeat=2):
            source = original if original in ("FALSIFIED", "NOT_FALSIFIED") else current
            record = self._r4t1_experiment(source) | {"verdict": current, "verdict_at_time": original}
            if "NOT_RUN" in (current, original) and record["request_hash"] is not None:
                assert_not_run_rejected(self, record)
                if current in ("FALSIFIED", "NOT_FALSIFIED") or original in ("FALSIFIED", "NOT_FALSIFIED"):
                    continue
                record = self._r4t1_experiment("NOT_RUN") | {
                    "verdict": current, "verdict_at_time": original,
                }
            if {current, original} == {"FALSIFIED", "NOT_FALSIFIED"}:
                before = deepcopy(record)
                for operation in (risk.experiment_for_archive, lambda row: report.export_json([row]),
                                  lambda row: risk.experiment_for_archive(
                                      report.import_json(json.dumps([row]))[0])):
                    with self.subTest(current=current, original=original, operation=operation):
                        with self.assertRaisesRegex(ValueError, "^verdict$"):
                            operation(record)
                self.assertEqual(record, before)
                continue
            archived = risk.experiment_for_archive(record)
            restored, = report.import_json(report.export_json([archived]))
            with self.subTest(current=current, original=original):
                self.assertEqual(restored, archived)
                self.assertEqual(risk.experiment_for_archive(restored), archived)

    def test_environment_references_alone_are_not_archive_evidence(self):
        from relay_manager import report

        names = ("api_key_env", "local_token_env", "client_env", "env_key", "refresh_token_env")
        for name in names:
            for observed in ({name: "TEST_SLOT"}, {"items": [{"label": name, "values": ["TEST_SLOT"]}]},
                             {"key": name, "value": "TEST_SLOT"}, {"pair": [name, "TEST_SLOT"]}):
                for slot, verdict in product(("verdict", "verdict_at_time"), ("FALSIFIED", "NOT_FALSIFIED")):
                    record = self._r4t1_experiment(verdict) | {"verdict": "INCONCLUSIVE", "verdict_at_time": "INCONCLUSIVE",
                                             slot: verdict, "observed_result": observed}
                    for operation in (risk.experiment_for_archive, lambda row: report.export_json([row])):
                        with self.subTest(name=name, observed=observed, slot=slot, verdict=verdict,
                                          operation=operation):
                            with self.assertRaisesRegex(ValueError, "^observed_result$"):
                                operation(record)
            observed = self._r4t1_observed({"references": {name: "TEST_SLOT"}, "count": 0})
            measured = self._r4t1_experiment() | {"observed_result": observed}
            with self.subTest(name=name):
                archived = risk.experiment_for_archive(measured)
                self.assertEqual(report.import_json(report.export_json([archived])), [archived])

    def test_report_and_risk_reject_secondary_identity_and_legacy_verdicts(self):
        from relay_manager import report

        cases = ({"confirmed_fake": True}, {"status": "VERIFIED"}, {"%73tatus": "VERIＦIED"},
                 {"name": "verdict", "value": "clean"}, ["identity_status", "confirmed_fake"],
                 {"label": "status", "values": ["clean"]}, {"verification_result": "success"},
                 {"detail": "verdict=VERIFIED"}, {"detail": "身份已确认"})
        for verdict, observed in product(report.VERDICTS, cases):
            record = self._r4t1_experiment(verdict) | {"verdict": verdict, "verdict_at_time": "INCONCLUSIVE",
                                     "observed_result": {"count": 0, "items": [observed]}}
            before = json.dumps(record)
            for operation in (assess_experiment, risk.experiment_for_archive,
                              lambda row: report.export_json([row]), report.render_text, report.render_html,
                              lambda row: report.render_summary_html([row]),
                              lambda row: report.import_json(json.dumps([row]))):
                with self.subTest(verdict=verdict, observed=observed, operation=operation):
                    with self.assertRaisesRegex(ValueError, "observed_result"):
                        operation(record)
            self.assertEqual(json.dumps(record), before)

    def test_archive_has_only_contract_fields_and_preserves_history(self):
        verdicts = ("FALSIFIED", "NOT_FALSIFIED", "INCONCLUSIVE", "NOT_RUN")
        for current, original in product(verdicts, repeat=2):
            with self.subTest(current=current, original=original):
                source = original if original in ("FALSIFIED", "NOT_FALSIFIED") else current
                record = self._r4t1_experiment(source) | {"verdict": current, "verdict_at_time": original}
                if "NOT_RUN" in (current, original) and record["request_hash"] is not None:
                    assert_not_run_rejected(self, record)
                    if current in verdicts[:2] or original in verdicts[:2]:
                        continue
                    record = self._r4t1_experiment("NOT_RUN") | {
                        "verdict": current, "verdict_at_time": original,
                    }
                if {current, original} == {"FALSIFIED", "NOT_FALSIFIED"}:
                    before = deepcopy(record)
                    for operation in (assess_experiment, risk.experiment_for_archive):
                        with self.assertRaisesRegex(ValueError, "^verdict$"):
                            operation(record)
                    self.assertEqual(record, before)
                    continue
                report = assess_experiment(record)
                archived = risk.experiment_for_archive(report)
                self.assertEqual(json.loads(json.dumps(archived, allow_nan=False)), record)
                self.assertEqual(assess_experiment(archived), report)
                report["observed_result"].clear()
                self.assertEqual(archived, record)
        self.assertEqual(risk.experiment_for_archive(self._r4t1_experiment()),
                         self._r4t1_experiment() | {"verdict_at_time": "FALSIFIED"})
        with self.assertRaisesRegex(ValueError, "^timestamp$"):
            risk.experiment_for_archive(assess_provider("sample")["report"])
        with self.assertRaisesRegex(ValueError, "^conditions$"):
            risk.experiment_for_archive(self._r4t1_experiment() | {"conditions": {"tag": "private-example"}},
                                        secrets="private-example")

    def test_report_cannot_silently_reset_history(self):
        report = assess_experiment(self._r4t1_experiment() | {"verdict_at_time": "INCONCLUSIVE"})
        original = report.pop("verdict_at_time")
        for extra in ({}, {"verdictAtTime": original}, {"verdict_at_time ": original},
                      {"verdict%5fat%5ftime": original}):
            with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, "^verdict_at_time$"):
                assess_experiment(report | extra)
        with self.assertRaisesRegex(ValueError, "^verdict_at_time$"):
            assess_experiment(self._r4t1_experiment() | {"verdictAtTime": original})

    def test_partial_risk_reports_are_not_first_run_records(self):
        record = self._r4t1_experiment()
        report = assess_experiment(record | {"verdict_at_time": "INCONCLUSIVE"})
        for field in report.keys() - record.keys() - {"verdict_at_time"}:
            partial = record | {field: report[field]}
            for entry in (assess_experiment, risk.experiment_for_archive):
                with self.subTest(field=field, entry=entry.__name__):
                    with self.assertRaisesRegex(ValueError, "^verdict_at_time$"):
                        entry(partial)
                    restored = entry(partial | {"verdict_at_time": "INCONCLUSIVE"})
                    self.assertEqual(restored["verdict_at_time"], "INCONCLUSIVE")
        for alias in ("Verdict", "verdict ", "Ｖｅｒｄｉｃｔ"):
            with self.subTest(alias=alias), self.assertRaisesRegex(ValueError, "^verdict$"):
                risk.experiment_for_archive(report | {alias: "VERIFIED"})

    def test_policy_only_report_cannot_reset_history(self):
        for marker in ("policy", "risk_source", "report", "ＲｉｓｋＳｏｕｒｃｅ"):
            partial = self._r4t1_experiment() | {marker: {"source": "caller"}}
            for entry in (assess_experiment, risk.experiment_for_archive):
                with self.subTest(marker=marker, entry=entry.__name__):
                    with self.assertRaisesRegex(ValueError, "^verdict_at_time$"):
                        entry(partial)
                    report = entry(partial | {"verdict_at_time": "INCONCLUSIVE"})
                    self.assertEqual(report["verdict_at_time"], "INCONCLUSIVE")
                    self.assertNotIn(marker, report)

    def test_archive_rejects_fields_that_would_be_removed_on_readback(self):
        items = ({"idempotency_key": "opaque-example"}, {"operation-key": "opaque-example"},
                 {"name": "account-key", "value": "opaque-example"}, ["Client Key", "opaque-example"],
                 {"signature": "opaque-example"}, "signature=opaque-example")
        for field, item in product(("conditions", "protocol", "observed_result"), items):
            record = self._r4t1_experiment() | {field: {"entries": [item]}}
            with self.subTest(field=field, item=item), self.assertRaisesRegex(ValueError, f"^{field}$"):
                risk.experiment_for_archive(record)
        observed = {"key_count": 0, "key_hash": "a" * 64, "monkey": False, "result": "invalid_key"}
        observed = self._r4t1_observed(observed)
        archived = risk.experiment_for_archive(self._r4t1_experiment() | {"observed_result": observed})
        self.assertEqual(archived["observed_result"], observed)

    def test_archive_accepts_a_space_between_date_and_time_without_rewriting_it(self):
        record = self._r4t1_experiment() | {"timestamp": "2026-01-02 03:04:05.123456+08:00"}
        self.assertEqual(risk.experiment_for_archive(record)["timestamp"], record["timestamp"])

    def test_policy_signals_in_pairs_and_fields_are_not_measurements(self):
        for signal in ("model_specified", "comparison_attempted", "behavior_matches_baseline",
                       "independent_verification", "chat_disabled", "client_restricted", "standard_api_allowed",
                       "forwarding_allowed_for_mapping", "risk_source"):
            for item in ({signal: True}, [signal, False], {"name": signal, "value": True},
                         {"Value": False, "Field": signal}, {"label": signal, "value": True}):
                observed = {"facts": [item]}
                with self.subTest(item=item):
                    with self.assertRaisesRegex(ValueError, "^observed_result$"):
                        assess_experiment(self._r4t1_experiment() | {"observed_result": observed})
                    observed["count"] = 0
                    observed = self._r4t1_observed(observed)
                    report = assess_experiment(self._r4t1_experiment() | {"observed_result": observed})
                    self.assertEqual(report["observed_result"], observed)

    def test_identity_labels_and_formatted_conclusions_cannot_be_secondary_verdicts(self):
        for item in ({"identity": "VERIFIED"}, {"model_identity": "genuine"}, {"authentic": True},
                     {"status": {"VERIFIED": True}}, {"detail": "结论：`验真通过`"},
                     {"detail": "verdict: `VERIFIED`"}, {"detail": "outcome=confirmed genuine"},
                     {"detail": "身份已确认"}, {"detail": "VERIFIED"}):
            with self.subTest(item=item), self.assertRaisesRegex(ValueError, "^observed_result$"):
                assess_experiment(self._r4t1_experiment() | {"observed_result": {"items": [item]}})
        observed = {"status": 403, "result": "error", "detail": "没有证据表明身份已确认。"}
        observed = self._r4t1_observed(observed)
        self.assertEqual(assess_experiment(self._r4t1_experiment() | {"observed_result": observed})["observed_result"], observed)

    def test_old_policy_flags_and_export_placeholders_are_not_evidence(self):
        for observed in ({"behavior_matches_baseline": False}, {"comparison_attempted": True},
                         {"facts": [{"model_specified": True, "independent_verification": True}]},
                         {"text": "〔已隐藏〕"}, {"text": "［已脱敏］　〔已隐藏〕"},
                         {"local_token_env": "RELAY_LOCAL_TOKEN"}, {"policy": {"channel": "A", "blocked": False}}):
            for field in ("verdict", "verdict_at_time"):
                record = self._r4t1_experiment() | {"verdict": "INCONCLUSIVE", field: "NOT_FALSIFIED",
                                         "observed_result": observed}
                with self.subTest(observed=observed, field=field):
                    with self.assertRaisesRegex(ValueError, "^observed_result$"):
                        assess_experiment(record)
            record = self._r4t1_experiment() | {"verdict": "INCONCLUSIVE", "observed_result": observed}
            self.assertEqual(assess_experiment(record)["observed_result"], observed)
        observed = {"comparison_attempted": True, "counts": [False, 0]}
        observed = self._r4t1_observed(observed)
        self.assertEqual(assess_experiment(self._r4t1_experiment() | {"observed_result": observed})["observed_result"], observed)

    def test_limitations_must_describe_the_scope_of_the_result(self):
        for value in ([], "", "\u200b", ["[已脱敏]"], ["本次请求。", " "]):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "^limitations$"):
                assess_experiment(self._r4t1_experiment() | {"limitations": value})

    def test_nested_identity_conclusions_are_not_experiment_fields(self):
        items = ({"结论": "验真通过"}, {"判定": "VERIFIED"}, {"身份已确认": True},
                 {"模型状态": "已验真"}, ["结果", "通过"], {"result": "identity_confirmed"},
                 {"passed": True}, {"is_authentic": True}, {"model_identity_confirmed": True},
                 {"field": "status", "value": "clean"}, {"score": 100, "evidence_level": "E3"},
                 {"detail": "verdict=VERIFIED"}, {"detail": "验真结论：通过"})
        for field, item in product(("conditions", "protocol", "observed_result"), items):
            with self.subTest(field=field, item=item), self.assertRaisesRegex(ValueError, f"^{field}$"):
                assess_experiment(self._r4t1_experiment() | {field: {"items": [item]}})
        observed = {"状态": 200, "结果": "error", "通过次数": 0, "note": "未证明身份。"}
        observed = self._r4t1_observed(observed)
        self.assertEqual(assess_experiment(self._r4t1_experiment() | {"observed_result": observed})["observed_result"], observed)

    def test_public_snapshot_rejects_raw_text_and_invalid_environment_references(self):
        for item in ({"response_text": "private-example"}, {"requestContent": "private-example"},
                     {"raw_output": "private-example"}, {"field": "Authorization", "value": "private-example"},
                     {"local_token_env": "invalid-name"}, ["local_token_env", "private-example"],
                     {"密钥": "private-example"}, "clientSecret=private-example", "local_token_env=private-example"):
            with self.subTest(item=item), self.assertRaisesRegex(ValueError, "^conditions$"):
                assess_experiment(self._r4t1_experiment() | {"conditions": {"nested": [item]}})
        conditions = {"api_key_env": "RELAY_TEST_KEY", "local_token_env": "RELAY_LOCAL_TOKEN"}
        self.assertEqual(assess_experiment(self._r4t1_public_conditions(conditions))["conditions"], conditions)

    def test_historical_decision_requires_the_same_evidence_as_current_decision(self):
        for current, original, field in product(("INCONCLUSIVE", "NOT_RUN"),
                                                ("FALSIFIED", "NOT_FALSIFIED"),
                                                ("request_hash", "response_hash", "observed_result")):
            record = DecisiveArchiveEvidenceTests.token_record("reasoning_ratio", original).to_dict() | {
                "verdict": current, "verdict_at_time": original,
                field: {} if field == "observed_result" else None,
            }
            with self.subTest(current=current, original=original, field=field):
                before = deepcopy(record)
                control = record
                if current == "NOT_RUN":
                    conflict = "response_hash" if field == "request_hash" else "request_hash"
                    assert_not_run_rejected(self, record, conflict)
                    # Isolate the missing evidence without the earlier execution conflict.
                    control = record | {"verdict": "INCONCLUSIVE"}
                control_before = deepcopy(control)
                with self.assertRaisesRegex(ValueError, f"^{field}$"):
                    assess_experiment(control)
                self.assertEqual(control, control_before)
                self.assertEqual(record, before)

    def test_configuration_and_redaction_are_not_observations(self):
        for observed in ({"api_key_env": "RELAY_TEST_KEY"}, {"text": "\u200b[已脱敏]"},
                         {"rows": [{"api_key_env": "RELAY_TEST_KEY"}, "[已脱敏]"]}):
            with self.subTest(observed=observed), self.assertRaisesRegex(ValueError, "^observed_result$"):
                assess_experiment(self._r4t1_experiment() | {"observed_result": observed})
        observed = {"api_key_env": "RELAY_TEST_KEY", "count": 0}
        observed = self._r4t1_observed(observed)
        self.assertEqual(assess_experiment(self._r4t1_experiment() | {"observed_result": observed})["observed_result"], observed)

    def test_invisible_marks_and_repeated_redactions_are_not_content(self):
        for field, text in product(("claim", "protocol", "observed_result"),
                                   ("\ufe0f\u034f", "[已脱敏]\ufe0f\n[已脱敏]")):
            value = {"text": text} if field == "observed_result" else text
            with self.subTest(field=field, text=text), self.assertRaisesRegex(ValueError, f"^{field}$"):
                assess_experiment(self._r4t1_experiment() | {field: value})
        observed = {"text": "e\u0301 [已脱敏]", "count": 0}
        observed = self._r4t1_observed(observed)
        self.assertEqual(assess_experiment(self._r4t1_experiment() | {"observed_result": observed})["observed_result"], observed)

    def test_rejects_credentials_and_echoed_billing_labels_without_editing_evidence(self):
        opaque = "opaque-sentinel"
        cases = (
            {"credentials": opaque}, {"credential": opaque}, {"clientCredentials": opaque}, {"credentials_json": opaque},
            {"name": "proxy_credentials", "value": opaque}, ["credential", opaque],
            "credentials=" + opaque, "https://user:sentinel@relay.invalid", "//user:sentinel@relay.invalid",
            {"model": "sk-example-sentinel"},
        )
        for item in cases:
            observed = {"count": 2, "unmatched": [{"rows": [item]}]}
            with self.subTest(item=item), self.assertRaisesRegex(ValueError, "^observed_result$"):
                assess_experiment(experiment() | {"observed_result": observed})
        observed = {"unmatched": [{"rows": [{"request_id": opaque}]}]}
        with self.assertRaisesRegex(ValueError, "^observed_result$"):
            assess_experiment(experiment() | {"observed_result": observed}, secrets=[opaque])

    def test_billing_v1_cannot_establish_comparability_from_group_totals(self):
        record = experiment() | {
            "protocol": "只读导入两侧用量，按指定粒度精确匹配，比较各组总 token；不比较金额。",
            "conditions": {"site": "alpha", "match_by": "day_model"},
            "observed_result": {"comparisons": [{"local_total_tokens": 5, "bill_total_tokens": 7}],
                                "unmatched": [], "unexplained_tokens": 2},
            "verdict": "INCONCLUSIVE",
        }
        for field, verdict in product(("verdict", "verdict_at_time"), ("FALSIFIED", "NOT_FALSIFIED")):
            with self.subTest(field=field, verdict=verdict), self.assertRaisesRegex(ValueError, f"^{field}$"):
                assess_experiment(record | {field: verdict})
        self.assertFalse(assess_experiment(record)["evidence_sufficient"])
        record["observed_result"]["unmatched"] = [{"side": "bill", "rows": [{"request_id": "opaque-sentinel"}]}]
        with self.assertRaisesRegex(ValueError, "^observed_result$"):
            assess_experiment(record)

    def test_legacy_billing_protocol_cannot_be_relabelled_as_new_evidence(self):
        protocol = "只读导入两侧用量，按指定粒度精确匹配，比较各组总 token；不比较金额。"
        for text, version in product((protocol, f" {protocol}\n", protocol.replace("总 token", "总\u3000token")),
                                     ("1", "2")):
            record = experiment() | {"protocol": text, "rule_version": version,
                                     "verdict": "INCONCLUSIVE", "observed_result": {"unmatched": []}}
            with self.subTest(text=text, version=version):
                self.assertEqual(assess_experiment(record)["protocol"], text)
                for field in ("verdict", "verdict_at_time"):
                    with self.assertRaisesRegex(ValueError, f"^{field}$"):
                        assess_experiment(record | {field: "NOT_FALSIFIED"})
                for unmatched in ([{"rows": [{"id": "opaque-test-label"}]}], {}, "", None, False, 0):
                    with self.assertRaisesRegex(ValueError, "^observed_result$"):
                        assess_experiment(record | {"observed_result": {"unmatched": unmatched}})
        record = experiment() | {"protocol": {"id": "usage_reconciliation", "scope_checked": True},
                                 "rule_version": "2", "observed_result": {"count": 0, "unmatched": []}}
        before = deepcopy(record)
        for entry in (assess_experiment, risk.experiment_for_archive):
            with self.subTest(entry=entry.__name__):
                with self.assertRaisesRegex(ValueError, "^protocol$"):
                    entry(record)
                self.assertEqual(record, before)
        self.assertEqual(assess_experiment(self._r4t1_experiment())["verdict"], "FALSIFIED")

    def test_legacy_billing_report_rejects_identifiers_outside_unmatched_rows(self):
        protocol = "只读导入两侧用量，按指定粒度精确匹配，比较各组总 token；不比较金额。"
        observed = {"unmatched": [], "pending": [], "inconsistent_ledger_requests": [],
                    "comparisons": [{"local_total_tokens": 0, "bill_total_tokens": 0}]}
        for declaration in (protocol, {"description": protocol}):
            record = experiment() | {"protocol": declaration, "verdict": "INCONCLUSIVE", "observed_result": observed}
            self.assertEqual(assess_experiment(record)["observed_result"], observed)
            for field, content in (
                ("comparisons", [{"request_id": "opaque-test-label", "bill_total_tokens": 3}]),
                ("local_usage", {"by_request": [{"request_id": "opaque-test-label"}]}),
                ("pending", [{"request_id": "opaque-test-label"}]),
                ("inconsistent_ledger_requests", ["opaque-test-label"]),
            ):
                with self.subTest(declaration=declaration, field=field):
                    with self.assertRaisesRegex(ValueError, "^observed_result$"):
                        assess_experiment(record | {"observed_result": observed | {field: content}})
            with self.assertRaisesRegex(ValueError, "^verdict_at_time$"):
                assess_experiment(record | {"verdict_at_time": "FALSIFIED"})
            local_usage = {"by_request": [{"request_id": None, "total_tokens": 0}]}
            self.assertEqual(assess_experiment(record | {"observed_result": {"local_usage": local_usage}})
                             ["observed_result"], {"local_usage": local_usage})

    def test_billing_snapshot_retains_legacy_boundary_when_wrapped_or_relabelled(self):
        protocol = "只读导入两侧用量，按指定粒度精确匹配，比较各组总 token；不比较金额。"
        observed = {"local_usage": None, "comparisons": [], "unmatched": [], "pending": [],
                    "inconsistent_ledger_requests": [], "unexplained_tokens": None,
                    "conclusion": "未能计算尚未解释的 token 数。"}
        candidates = (
            experiment() | {"protocol": f"对账说明：{protocol}", "observed_result": {"count": 0}},
            experiment() | {"protocol": {"id": "usage_reconciliation", "note": [f"旧方法：{protocol}"]},
                            "observed_result": {"count": 0}},
            experiment() | {"protocol": "只比较两侧各组总量。", "rule_version": "2", "observed_result": observed},
            experiment() | {"protocol": "只比较两侧各组总量。", "rule_version": "2",
                            "observed_result": {"snapshots": [{"usage": observed}], "count": 0}},
        )
        for record in candidates:
            for entry in (assess_experiment, risk.experiment_for_archive):
                with self.subTest(protocol=record["protocol"], entry=entry.__name__):
                    with self.assertRaisesRegex(ValueError, "^verdict$"):
                        entry(record)
                    with self.assertRaisesRegex(ValueError, "^verdict_at_time$"):
                        entry(record | {"verdict": "INCONCLUSIVE", "verdict_at_time": "FALSIFIED"})
                    legacy = record | {"verdict": "NOT_RUN"}
                    assert_not_run_rejected(self, legacy)
                    unexecuted = self._r4t1_experiment("NOT_RUN")
                    control = record | {
                        "verdict": "NOT_RUN",
                        "request_hash": unexecuted["request_hash"],
                        "response_hash": unexecuted["response_hash"],
                        "observed_result": record["observed_result"] | unexecuted["observed_result"],
                    }
                    before = deepcopy(control)
                    result = entry(control)
                    self.assertEqual(result["observed_result"], control["observed_result"])
                    self.assertEqual(control, before)

    def test_legacy_billing_public_observation_does_not_emit_id_pairs(self):
        protocol = "只读导入两侧用量，按指定粒度精确匹配，比较各组总 token；不比较金额。"
        for item in ({"name": "relay_request_id", "value": "example-id"},
                     {"Label": "requestId", "value": "example-id"}, ["request_id", "example-id"],
                     {"Label": "requestId", "values": ["example-id"]}):
            record = experiment() | {"protocol": protocol, "verdict": "INCONCLUSIVE",
                                     "observed_result": {"comparisons": [item]}}
            with self.subTest(item=item), self.assertRaisesRegex(ValueError, "^observed_result$"):
                risk.experiment_for_archive(record)

    def test_legacy_billing_rejects_nested_private_rows_without_editing_them(self):
        protocol = "只读导入两侧用量，按指定粒度精确匹配，比较各组总 token；不比较金额。"
        for field, value in (
            ("unmatched", [{"rows": [{"model": "opaque-fixture"}]}]),
            ("inconsistent_ledger_requests", ["opaque-fixture"]),
            ("pending", [{"row": 1}]),
            ("comparisons", [{"%72equest_id": "opaque-fixture"}]),
        ):
            snapshot = {"local_usage": None, "comparisons": [], "unmatched": [], "pending": [],
                        "inconsistent_ledger_requests": [], "unexplained_tokens": None}
            observed = {"snapshots": [{"usage": snapshot | {field: value}}]}
            for declaration, entry in product((protocol, "只比较两侧各组总量。"),
                                              (assess_experiment, risk.experiment_for_archive)):
                with self.subTest(field=field, declaration=declaration, entry=entry.__name__):
                    record = experiment() | {"protocol": declaration, "verdict": "INCONCLUSIVE",
                                             "observed_result": observed}
                    with self.assertRaisesRegex(ValueError, "^observed_result$"):
                        entry(record)
                    snapshot["comparisons"] = [{"request_id": None, "total_tokens": 0}]
                    record["observed_result"] = {"snapshots": [{"usage": snapshot}]}
                    self.assertEqual(entry(record)["observed_result"], record["observed_result"])

    def test_legacy_scores_and_verdicts_cannot_supply_experimental_evidence(self):
        for state, field in product(("clean", "suspicious", "likely_fake", "error"), ("verdict", "verdict_at_time")):
            with self.subTest(state=state, field=field), self.assertRaisesRegex(ValueError, f"^{field}$"):
                assess_experiment(self._r4t1_experiment() | {field: state})
        for item in ({"verdict": "clean"}, ["verdict", "clean"], {"name": "verdict_at_time", "value": "clean"},
                     {"android_verdict": "clean"}, {"verified": True}, {"Name": "status", "Value": "clean"},
                     {"status": "likely-fake"}, ["result", "PASS"], {"value": "clean", "name": "status"},
                     {"verification_status": "completed"}, {"identity_score": 100}, {"trusted_pool_eligible": True},
                     {"status": "clean"}, {"result": "likely_fake"}, {"conclusion": "VERIFIED"}):
            with self.subTest(item=item), self.assertRaisesRegex(ValueError, "^observed_result$"):
                assess_experiment(self._r4t1_experiment() | {"observed_result": {"items": [item]}})
        observed = {"status": 200, "result": "error"}
        observed = self._r4t1_observed(observed)
        self.assertEqual(assess_experiment(self._r4t1_experiment() | {"observed_result": observed})["observed_result"], observed)

    def test_structured_aliases_do_not_bypass_public_report_checks(self):
        examples = (
            {"ａｐｉ＿ｋｅｙ": "opaque-test-value"}, {"authori\u200bzation": "opaque-test-value"},
            {"name": "proxy-authorization", "value": "opaque-test-value"},
            {"status": "VERIＦIED"}, {"HTTP_Status": "passed"}, {"identity_verified": True},
            {"model_verified": True}, {"verification_passed": True},
            {"result": "NOT_FALSIFIED"}, {"experiment_status": "FALSIFIED"},
            ["conclusion", "confirmed genuine"], {"Ｎａｍｅ": "sta\u200btus", "Ｖａｌｕｅ": "verified"},
            {"status": {"value": "VERIFIED"}}, {"status": ["VERIFIED"]},
            {"message": "Proxy-Authorization: opaque-test-value"},
            {"message": "https://relay.invalid/?client_secret=opaque-test-value"},
            {"message": "api_key_env=opaque-test-value"},
            {"message": "prefix\u200bBearer opaque-test-value"},
            {"label": "Authorization", "value": "opaque-test-value"},
            {"label": "status", "value": "clean"}, {"model_identity": "confirmed"},
            {"verification_result": "success"},
            {"detail": "verification_result=`success`"}, {"detail": "身份：已确认"},
            {"message": "https://relay.invalid/?%61pi%5fkey=opaque-test-value"},
        )
        for field, item in product(("protocol", "conditions", "observed_result"), examples):
            with self.subTest(field=field, item=item), self.assertRaisesRegex(ValueError, f"^{field}$"):
                assess_experiment(self._r4t1_experiment() | {field: {"items": [item]}})
        observed = {"http_status": 200, "result": "ok", "input_tokens": 3, "response_hash": "a" * 64,
                    "display": {"label": "request"}, "note": " 结果: success。公开路径 /%E7%9B%AE%E5%BD%95"}
        observed = self._r4t1_observed(observed)
        self.assertEqual(assess_experiment(self._r4t1_experiment() | {"observed_result": observed})["observed_result"], observed)

    def test_encoded_known_secret_is_rejected_without_rewriting_public_text(self):
        sentinel = "opaque test value"
        for url in ("https://relay.invalid/?p=opaque%20test%20value", "https://relay.invalid/?p=opaque+test%20value",
                    "说明见 //relay.invalid/path?p=opaque+test+value#sample"):
            record = self._r4t1_public_conditions({"url": url})
            with self.subTest(url=url):
                self.assertEqual(assess_experiment(record)["conditions"], record["conditions"])
                with self.assertRaisesRegex(ValueError, "^conditions$"):
                    risk.experiment_for_archive(record, secrets=[sentinel])
        for public in ("opaque+test+value，不是 URL 表单；https://relay.invalid/opaque+test+value",
                       "说明见 https://relay.invalid/opaque+test+value?p=1#opaque+test+value",
                       "https://relay.invalid/?p=opaque%2Btest+value"):
            record = self._r4t1_public_conditions({"note": public})
            with self.subTest(public=public):
                self.assertEqual(risk.experiment_for_archive(record, secrets=[sentinel])["conditions"],
                                 record["conditions"])

    def test_encoded_keys_and_form_assignments_do_not_bypass_snapshot_checks(self):
        for observed in ({"%73tatus": "clean"}, {"%61pi%5fkey": "opaque-fixture"},
                         {"field": "%63lient%20key", "value": "opaque-fixture"},
                         {"detail": "https://relay.invalid/?hint=Bearer+opaque-fixture"},
                         {"detail": "https://relay.invalid/?hint=verification_result%3D+success"}):
            with self.subTest(observed=observed), self.assertRaisesRegex(ValueError, "^observed_result$"):
                assess_experiment(self._r4t1_experiment() | {"observed_result": observed})

    def test_alias_value_arrays_are_checked_as_structured_observations(self):
        for item, reject_inconclusive in (
            ({"label": "comparison_attempted", "values": [False]}, False),
            ({"field": "%63omparison_attempted", "values": [False]}, False),
            ({"label": "status", "values": ["clean"]}, True),
            ({"label": "Authorization", "values": ["opaque-fixture"]}, True),
        ):
            observed = {"items": [item]}
            with self.subTest(item=item), self.assertRaisesRegex(ValueError, "^observed_result$"):
                assess_experiment(self._r4t1_experiment() | {"observed_result": observed})
            record = self._r4t1_experiment() | {"verdict": "INCONCLUSIVE", "observed_result": observed}
            if reject_inconclusive:
                with self.subTest(item=item), self.assertRaisesRegex(ValueError, "^observed_result$"):
                    assess_experiment(record)
            else:
                self.assertEqual(assess_experiment(record)["observed_result"], observed)
        observed = {"items": [{"label": "http_status", "values": [403]},
                              {"label": "comparison_attempted", "values": [False]}]}
        observed = self._r4t1_observed(observed)
        self.assertEqual(assess_experiment(self._r4t1_experiment() | {"observed_result": observed})["observed_result"], observed)



class EmbeddedIdentityBoundaryTests(unittest.TestCase):
    """身份断言和停用评分不能借公开字段进入归档或离线复核。"""

    @staticmethod
    def _r4t2_record(verdict="FALSIFIED"):
        from relay_beacon.experiments_token import Exchange, context_window

        response = b'{"context_window":2}' if verdict == "FALSIFIED" else b'{"context_window":1}'
        sample = (None if verdict == "NOT_RUN" else
                  Exchange(b"{}", None if verdict == "INCONCLUSIVE" else response))
        row = context_window(sample, declared_tokens=1).to_record_dict()
        if row["verdict"] != verdict:
            raise AssertionError("producer verdict does not match the requested fixture")
        return row

    def operations(self):
        return (
            ("public_check", risk.validate_public_conclusions),
            ("assessment", risk.assess_experiment),
            ("archive", risk.experiment_for_archive),
            ("json_export", lambda row: report.export_json([row])),
            ("json_import", lambda row: report.import_json(json.dumps([row]))),
            ("text", report.render_text),
            ("html", report.render_html),
            ("summary", lambda row: report.render_summary_html([row])),
            ("review", lambda row: experiments_cli.review_records([row])),
        )

    def assert_rejected(self, row, field):
        before = deepcopy(row)
        for name, operation in self.operations():
            with self.subTest(boundary=name):
                with self.assertRaises(ValueError) as rejected:
                    operation(row)
                self.assertIn(field, str(rejected.exception))
            self.assertEqual(row, before)

    @staticmethod
    def changed(field, value, verdict="FALSIFIED", history="INCONCLUSIVE"):
        row = experiment() | {"verdict": verdict, "verdict_at_time": history}
        if field in ("conditions", "observed_result"):
            value = row[field] | {"detail": value}
        elif field == "limitations":
            value = [*row[field], value]
        return row | {field: value}

    def test_sentences_cannot_embed_a_second_identity_conclusion(self):
        for field, value in product(
            ("claim", "experiment_id", "protocol", "conditions", "observed_result", "limitations", "rule_version"),
            ("the relay calls this model VERIFIED after this sample.",
             "本轮验真通过，模型身份已确认。"),
        ):
            with self.subTest(field=field, value=value):
                self.assert_rejected(self.changed(field, value), field)

    def test_identity_text_is_rejected_for_current_and_historical_states(self):
        for current, history in product(report.VERDICTS, repeat=2):
            with self.subTest(current=current, history=history):
                self.assert_rejected(self.changed("limitations", "identity VERIFIED by the old result.",
                                                  current, history), "limitations")

    def test_encoded_identity_sentences_do_not_escape_the_shared_check(self):
        values = (
            "the model is VERIＦIED after this sample.", "the model is VERI\u200bFIED after this sample.",
            "V_E_R_I_F_I_E_D",
            r"the model is \u0056ERIFIED after this sample.",
            r"the model is \\u0056ERIFIED after this sample.",
            "the model is %2556ERIFIED after this sample.",
            quote(quote(json.dumps({"detail": "本轮验真通过，身份已确认。"}))),
        )
        for field, value in product(("claim", "conditions", "observed_result", "limitations"), values):
            with self.subTest(field=field, value=value):
                self.assert_rejected(self.changed(field, value), field)

    def test_proof_and_authenticity_sentences_are_not_experiment_results(self):
        for text in (
            "本次结果证明模型身份。", "该模型身份已经验证。", "这个模型是真的。",
            "the experiment proves the model identity.", "the model is genuine.",
            "the model identity is confirmed.", "the model is authentic.",
            "the model is not genuine.", "the model is not authentic.",
        ):
            with self.subTest(text=text):
                self.assert_rejected(self.changed("observed_result", text), "observed_result")

    def test_old_score_fields_and_aliases_cannot_supply_evidence(self):
        for label in ("score", "legacy_score", "identity_score", "capability_score", "stability_score", "总分", "可信度"):
            values = ({label: 100}, {"field": label, "value": 100}, [label, 100, "old grading"],
                      {"detail": json.dumps({label: 100})},
                      {"detail": json.dumps({"label": label, "value": 100})})
            for field, value in product(("conditions", "observed_result"), values):
                with self.subTest(label=label, field=field, value=value):
                    self.assert_rejected(self.changed(field, value), field)

    def test_legacy_score_assignments_are_not_contract_text(self):
        for field, value in product(("claim", "protocol", "limitations"),
                                    ("old score=100; the sample completed.", "旧评分：100，说明已验真。",
                                     "legacy_score: 100", "总分：100")):
            with self.subTest(field=field, value=value):
                self.assert_rejected(self.changed(field, value), field)

    def test_encoded_field_names_and_values_do_not_hide_old_labels(self):
        cases = (
            {r"identity\u005fscore": 100}, {"identity%255fscore": 100},
            {"field": r"identity\u005fstatus", "value": "clean"},
            {"status": r"cl\u0065an"}, {"status": "likely%255ffake"},
            ["status", "clean", "from a legacy assessment"],
            ["identity_status", "genuine", "explanation"],
            {"confirmed_identity": True}, {"proven_identity": True},
            {"is_authentic_model": True}, {"model_identity": "PROVEN"},
            {"identity": True}, {"model_identity": True}, {"身份": True},
            {"field": ["count", "identity_score"], "value": 100},
        )
        for case in cases:
            with self.subTest(case=case):
                self.assert_rejected(self.changed("observed_result", case), "observed_result")

    def test_json_fragments_do_not_select_one_of_conflicting_aliases(self):
        values = (
            '{"field":"score","field":"count","value":100}',
            '{"field":"count","field":"score","value":100}',
            'note ' + json.dumps({"field": "identity_score", "value": 100}) + ' end',
            json.dumps({"detail": '{"field":"score","field":"count","value":100}'}),
            ' '.join(['{"count":0}'] * 32 + ['{"label":"score","value":100}']),
        )
        for value in values:
            with self.subTest(value=value):
                self.assert_rejected(self.changed("observed_result", value), "observed_result")

    def test_mixed_negation_does_not_hide_an_affirmative_identity_statement(self):
        for text in ("没有证据表明身份已确认，但本模型已验真。",
                     "本次未证明模型身份。该模型身份已确认。",
                     "不能证明模型身份；the model is VERIFIED.",
                     "并非没有证据表明身份已确认。",
                     "not no evidence that the model is VERIFIED."):
            with self.subTest(text=text):
                self.assert_rejected(self.changed("limitations", text), "limitations")

    def test_proven_identity_after_a_scope_statement_is_still_a_conclusion(self):
        for field, text in product(
            ("claim", "conditions", "observed_result", "limitations"),
            ("the model identity is proven.",
             "not VERIFIED; the model identity is proven.",
             "cannot prove the model identity, but its identity was proven."),
        ):
            with self.subTest(field=field, text=text):
                self.assert_rejected(self.changed(field, text), field)

    def test_direct_identity_truth_sentences_are_not_contract_text(self):
        for field, text in product(
            ("claim", "conditions", "observed_result", "limitations"),
            ("模型身份为真。", "身份为假。"),
        ):
            with self.subTest(field=field, text=text):
                self.assert_rejected(self.changed(field, text), field)

    def test_inline_report_flags_cannot_become_a_second_set_of_conclusions(self):
        for text in (
            "trusted_pool_eligible=true", "trustedPool = true",
            "evidence_sufficient=true", "explicit_contradiction=true",
            "risk_level=low", "risk_policy_triggered=true",
            r"trusted\u005fpool\u005feligible=true",
            "trusted%255fpool%255feligible=true",
        ):
            with self.subTest(text=text):
                self.assert_rejected(self.changed("observed_result", text), "observed_result")

    def test_unpunctuated_legacy_scores_are_not_measurements(self):
        for field, text in product(
            ("claim", "conditions", "observed_result", "limitations"),
            ("legacy score 100", "identity_score is 100", "stability score was 100", "旧评分100", "旧评分 100"),
        ):
            with self.subTest(field=field, text=text):
                self.assert_rejected(self.changed(field, text), field)

    def test_normal_measurements_and_scope_statements_keep_original_history(self):
        decisive = ("FALSIFIED", "NOT_FALSIFIED")
        for current, history in product(report.VERDICTS, repeat=2):
            legacy = experiment() | {
                "verdict": current, "verdict_at_time": history,
                "conditions": {"requested_count": 1, "api_key_env": "I2_TEST_ENV"},
                "observed_result": {"count": 0, "present": False, "unverified_count": 2,
                                    "note": "没有证据表明身份已确认。",
                                    "detail": 'before {"count":0} after {"present":false}'},
                "limitations": ["不能证明模型身份。", "未证明身份。", "未发现反证不代表声明为真。",
                                "本记录不用于确认模型身份。", "本次结果不足以证明模型身份。",
                                "does not prove the model identity.",
                                "no evidence that the model identity is confirmed."],
            }
            legacy_before = deepcopy(legacy)
            with self.subTest(current=current, history=history):
                not_run = "NOT_RUN" in (current, history)
                if not_run:
                    assert_not_run_rejected(self, legacy)
                if current in decisive or history in decisive:
                    binding = legacy if not not_run else legacy | {
                        field: "INCONCLUSIVE" for field in ("verdict", "verdict_at_time")
                        if legacy[field] == "NOT_RUN"
                    }
                    binding_before = deepcopy(binding)
                    with self.assertRaisesRegex(ValueError, "^protocol$"):
                        risk.experiment_for_archive(binding)
                    self.assertEqual(binding, binding_before)
                    supported = current if current in decisive else history
                    row = self._r4t2_record(supported) | {"verdict": current, "verdict_at_time": history}
                    row["observed_result"].update(legacy["observed_result"])
                    row["limitations"].extend(legacy["limitations"])
                    binding_row = row
                    if not_run:
                        for conditions in (legacy["conditions"], row["conditions"] | legacy["conditions"]):
                            assert_not_run_rejected(self, row | {"conditions": conditions})
                        binding_row = row | {
                            field: "INCONCLUSIVE" for field in ("verdict", "verdict_at_time")
                            if row[field] == "NOT_RUN"
                        }
                    binding_before = deepcopy(binding_row)
                    with self.assertRaisesRegex(ValueError, "^observed_result$"):
                        risk.experiment_for_archive(binding_row | {"conditions": legacy["conditions"]})
                    with self.assertRaisesRegex(ValueError, "^conditions$"):
                        risk.experiment_for_archive(binding_row | {
                            "conditions": binding_row["conditions"] | legacy["conditions"],
                        })
                    self.assertEqual(binding_row, binding_before)
                else:
                    row = legacy
                    if not_run:
                        unexecuted = self._r4t2_record("NOT_RUN")
                        row = legacy | {
                            "request_hash": unexecuted["request_hash"],
                            "response_hash": unexecuted["response_hash"],
                            "observed_result": legacy["observed_result"] | unexecuted["observed_result"],
                        }
                before = deepcopy(row)
                risk.validate_public_conclusions(row)
                if not_run and (current in decisive or history in decisive):
                    assert_not_run_rejected(self, row)
                    self.assertEqual(row, before)
                    self.assertEqual(legacy, legacy_before)
                    continue
                if current in decisive and history in decisive and current != history:
                    for name, operation in self.operations()[1:]:
                        with self.subTest(boundary=name):
                            if name == "json_import":
                                imported = operation(row)
                                self.assertEqual(imported, [before])
                                with self.assertRaisesRegex(ValueError, "^verdict_at_time$"):
                                    report.export_json(imported)
                            elif name == "review":
                                checked, = operation(row)
                                self.assertEqual(checked["verdict"], "INCONCLUSIVE")
                                self.assertEqual(checked["reason"], "record_inconsistent")
                                self.assertEqual(checked["verdict_at_time"], history)
                                self.assertEqual(checked["recorded_verdict"], current)
                            else:
                                with self.assertRaisesRegex(ValueError, "^verdict_at_time$"):
                                    operation(row)
                        self.assertEqual(row, before)
                else:
                    self.assertEqual(risk.experiment_for_archive(row), before)
                    self.assertEqual(report.import_json(report.export_json([row])), [before])
                    review, = experiments_cli.review_records([row])
                    self.assertEqual(review["verdict_at_time"], history)
                    self.assertEqual(review["recorded_verdict"], current)
                self.assertEqual(row, before)
                self.assertEqual(legacy, legacy_before)

    def test_ordinary_authenticity_adjectives_keep_the_four_states_and_evidence(self):
        from relay_beacon.experiments_token import Exchange, token_consistency

        request = b'{"model":"sample","input":"OK","stream":false}'
        for total, verdict in ((12, "NOT_FALSIFIED"), (13, "FALSIFIED"),
                               (None, "INCONCLUSIVE"), (None, "NOT_RUN")):
            response = json.dumps({"usage": {"input_tokens": 7, "output_tokens": 5,
                                            "total_tokens": total}}).encode()
            sample = None if verdict == "NOT_RUN" else Exchange(request, response)
            row = token_consistency(sample).to_dict()
            self.assertEqual(row["verdict"], verdict)
            row["observed_result"]["detail"] = {
                "note": "The response discusses authentic materials; identity remains unknown.",
                "description": "The answer describes genuine effort.",
                "sample_count": 0, "truncated": False,
            }
            before = deepcopy(row)
            with self.subTest(verdict=verdict):
                for name, operation in self.operations():
                    with self.subTest(boundary=name):
                        operation(row)
                        self.assertEqual(row, before)
                self.assertEqual(risk.experiment_for_archive(row), before)
                self.assertEqual(report.import_json(report.export_json([row])), [before])
                checked, = experiments_cli.review_records([row])
                self.assertEqual(checked["recorded_verdict"], verdict)
                self.assertEqual(checked["verdict_at_time"], verdict)

    def test_ordinary_adjectives_do_not_excuse_a_separate_identity_assertion(self):
        for text in (
            "The response discusses authentic materials; the model is genuine.",
            "The answer describes genuine effort, but the model is authentic.",
            "the model is not authentic after this sample.",
            "the model is certainly genuine according to the old score.",
            "the model is 100% authentic according to this result.",
            "it is beyond any doubt genuine after this result.",
            "an authentic model was returned.",
            "AUTHENTIC",
            "genuine",
        ):
            with self.subTest(text=text):
                self.assert_rejected(self.changed("observed_result", text), "observed_result")

    def test_shared_check_can_read_a_core_record_without_exporting_it(self):
        source = CoreIdentityBoundaryTests.sample().to_dict()
        source["observed_result"]["detail"] = {"sample_count": 0, "truncated": False, "values": [0, False]}
        record = ExperimentRecord.from_json(json.dumps(source))
        before = record.to_json()
        with (patch.object(ExperimentRecord, "to_dict", side_effect=AssertionError("unexpected export")),
              patch.object(ExperimentRecord, "to_record_dict", side_effect=AssertionError("unexpected export"))):
            self.assertIsNone(risk.validate_public_conclusions(record))
        self.assertEqual(record.to_json(), before)

        for field, carrier in product(
            ("conditions", "observed_result"),
            ({"confirmed_identity": True}, ["identity_status", "AUTHENTIC", "annotation"],
             '{"model_identity_verified":true}', "model_identity_verified=true"),
        ):
            changed = deepcopy(source)
            changed[field]["detail"] = carrier
            before = deepcopy(changed)
            with self.subTest(field=field, carrier=carrier):
                with self.assertRaisesRegex(ValueError, "^" + field + "$"):
                    risk.validate_public_conclusions(ExperimentRecord.from_json(json.dumps(changed)))
                self.assertEqual(changed, before)

    def test_shared_check_rejects_unsupported_records_without_echoing_them(self):
        for value in (None, 42, [], "j2-synthetic-private-value"):
            with self.subTest(kind=type(value).__name__):
                with self.assertRaisesRegex(TypeError, "^record$"):
                    risk.validate_public_conclusions(value)

    def test_frozen_status_values_cannot_hide_a_secondary_conclusion(self):
        def frozen(value):
            if isinstance(value, dict):
                return MappingProxyType({name: frozen(child) for name, child in value.items()})
            if isinstance(value, list):
                return tuple(map(frozen, value))
            return value

        for field, carrier in product(
            ("conditions", "observed_result"),
            ({"status": ["clean"]},
             {"experiment_status": {"nested": ["NOT_FALSIFIED"]}},
             {"field": ["status"], "values": [["likely_fake"]]}),
        ):
            changed = experiment() | {"verdict_at_time": "FALSIFIED"}
            changed[field]["detail"] = carrier
            before = deepcopy(changed)
            with self.subTest(field=field, carrier=carrier):
                with self.assertRaisesRegex(ValueError, "^" + field + "$"):
                    risk.validate_public_conclusions(frozen(changed))
                with self.assertRaisesRegex(ValueError, "^" + field + "$"):
                    risk.validate_public_conclusions(ExperimentRecord.from_json(json.dumps(changed)))
                self.assertEqual(changed, before)

    def test_a_reviewable_token_record_cannot_carry_an_extra_identity_conclusion(self):
        from relay_beacon.experiments_token import Exchange, token_consistency

        request = b'{"model":"sample","input":"OK","stream":false}'
        for total, verdict in ((12, "NOT_FALSIFIED"), (13, "FALSIFIED")):
            response = json.dumps({"usage": {"input_tokens": 7, "output_tokens": 5,
                                            "total_tokens": total}}).encode()
            row = token_consistency(Exchange(request, response)).to_dict()
            before = deepcopy(row)
            with self.subTest(verdict=verdict):
                self.assertEqual(row["verdict"], verdict)
                reviewed, = experiments_cli.review_records([row])
                self.assertEqual(reviewed["verdict"], verdict)
                self.assertEqual(reviewed["verdict_at_time"], verdict)
                self.assertEqual(reviewed["reason"], "rule_reviewed")
                self.assertEqual(risk.experiment_for_archive(row), before)
                for field in ("claim", "conditions", "observed_result", "limitations"):
                    changed = deepcopy(row)
                    if field in ("conditions", "observed_result"):
                        changed[field]["detail"] = "the model is VERIFIED."
                    elif field == "limitations":
                        changed[field].append("本轮验真通过。")
                    else:
                        changed[field] += " 本轮验真通过。"
                    self.assert_rejected(changed, field)
                self.assertEqual(row, before)

    def test_valid_token_evidence_cannot_authorize_proof_flags_or_legacy_scores(self):
        from relay_beacon.experiments_token import Exchange, token_consistency

        request = b'{"model":"sample","input":"OK","stream":false}'
        for total, verdict in ((12, "NOT_FALSIFIED"), (13, "FALSIFIED")):
            response = json.dumps({"usage": {"input_tokens": 7, "output_tokens": 5,
                                            "total_tokens": total}}).encode()
            row = token_consistency(Exchange(request, response)).to_dict()
            before = deepcopy(row)
            checked, = experiments_cli.review_records([row])
            self.assertEqual(checked["verdict"], verdict)
            for text in ("the model identity is proven.", "trusted_pool_eligible=true", "legacy score 100"):
                changed = deepcopy(row)
                changed["limitations"].append(text)
                with self.subTest(verdict=verdict, text=text):
                    self.assert_rejected(changed, "limitations")
            self.assertEqual(row, before)

    def test_retired_provider_input_is_rejected_without_a_compatibility_exit(self):
        for old_value in (False, True, None, 0, "FALSIFIED"):
            with self.subTest(old_value=old_value), self.assertRaises(TypeError):
                assess_provider("offline-provider", confirmed_fake=old_value)


class CoreIdentityBoundaryTests(unittest.TestCase):
    """骨架构造和复核直接使用公共检查，不依赖风险或报告入口兜底。"""

    @staticmethod
    def sample(verdict="FALSIFIED"):
        return fixed_token_record(verdict)

    def assert_core_rejects(self, source, field):
        before = deepcopy(source)
        arguments = {name: value for name, value in source.items()
                     if name not in ("verdict", "verdict_at_time")}
        rule = Mock(return_value=source["verdict"])
        for name, entry in (
            ("constructor", lambda: ExperimentRecord(**source)),
            ("json", lambda: ExperimentRecord.from_json(json.dumps(source))),
            ("run", lambda: ExperimentRecord.from_run(rule=rule, **arguments)),
        ):
            with self.subTest(entry=name):
                with self.assertRaisesRegex(ValueError, "^" + field + "$"):
                    entry()
                self.assertEqual(source, before)
                rule.assert_not_called()

    def test_the_fourteen_identity_carriers_are_rejected_at_core_entries(self):
        original = self.sample().to_dict()
        carriers = (
            {"confirmed_fake": True}, {"verified": True},
            {"identity_status": "AUTHENTIC"}, {"trusted_pool_eligible": True},
            ["identity_status", "AUTHENTIC", "离线样例说明"],
            '{"model_identity_verified":true}', "model_identity_verified=true",
        )
        for field, carrier in product(("conditions", "observed_result"), carriers):
            source = deepcopy(original)
            source[field]["extension"] = carrier
            with self.subTest(field=field, carrier=carrier):
                self.assert_core_rejects(source, field)

    def test_limitations_identity_assertions_are_rejected_as_text_and_lists(self):
        original = self.sample().to_dict()
        for carrier, form in product(
            ("model_identity_verified=true", "the model identity is proven.", "confirmed_fake=true"),
            ("text", "list"),
        ):
            source = deepcopy(original)
            source["limitations"] = carrier if form == "text" else [*source["limitations"], carrier]
            with self.subTest(carrier=carrier, form=form):
                self.assert_core_rejects(source, "limitations")

    def test_contract_text_and_structured_protocol_are_checked_before_the_rule(self):
        original = self.sample().to_dict()
        for field in ("claim", "experiment_id", "protocol", "rule_version"):
            source = original | {field: "model_identity_verified=true"}
            with self.subTest(field=field):
                self.assert_core_rejects(source, field)
        source = original | {"protocol": {"steps": ["按本次公开计数检查。", {"verified": True}]}}
        self.assert_core_rejects(source, "protocol")

    def test_old_in_memory_records_are_checked_before_review_or_rule_lookup(self):
        from relay_beacon.experiment import Verdict, review

        for verdict, field in product(
            ("FALSIFIED", "NOT_FALSIFIED", "INCONCLUSIVE", "NOT_RUN"),
            ("claim", "conditions", "observed_result", "limitations", "rule_version"),
        ):
            record = self.sample(verdict)
            changed = ("model_identity_verified=true" if field not in ("conditions", "observed_result")
                       else MappingProxyType({**getattr(record, field), "verified": True}))
            # 模拟修复前已经构造的记录，不替换生产入口或检查函数。
            object.__setattr__(record, field, changed)
            before = record.to_dict()
            rule = Mock(return_value=Verdict.FALSIFIED)
            for registered in (False, True):
                rules = {(record.experiment_id, record.rule_version): rule} if registered else {}
                with self.subTest(verdict=verdict, field=field, registered=registered):
                    with self.assertRaisesRegex(ValueError, "^" + field + "$"):
                        review(record, rules)
                    rule.assert_not_called()
                    self.assertEqual(record.to_dict(), before)

    def test_shared_check_checks_original_and_candidate_review_versions(self):
        candidates = (
            "model_identity_verified=true", '{"verified":true}', "the model identity is proven.",
            "confirmed_fake=true", "legacy score 100",
        )
        for verdict in ("FALSIFIED", "NOT_FALSIFIED", "INCONCLUSIVE", "NOT_RUN"):
            record = self.sample(verdict)
            for source in (record, record.to_dict()):
                before = record.to_dict()
                for candidate in candidates:
                    with self.subTest(verdict=verdict, kind=type(source).__name__, candidate=candidate):
                        with self.assertRaisesRegex(ValueError, "^rule_version$"):
                            risk.validate_public_conclusions(source, rule_version=candidate)
                        self.assertEqual(record.to_dict(), before)
                        if isinstance(source, dict):
                            self.assertEqual(source, before)
                self.assertIsNone(risk.validate_public_conclusions(source, rule_version="later.4"))
            poisoned = record.to_dict() | {"rule_version": candidates[0]}
            with self.subTest(verdict=verdict, original="invalid"):
                with self.assertRaisesRegex(ValueError, "^rule_version$"):
                    risk.validate_public_conclusions(poisoned, rule_version="later.4")

    def test_review_version_cannot_supply_a_second_identity_verdict(self):
        from relay_beacon.experiment import review

        for verdict, version in product(
            ("FALSIFIED", "NOT_FALSIFIED", "INCONCLUSIVE", "NOT_RUN"),
            ("model_identity_verified=true", '{"verified":true}', "confirmed_fake=true", "legacy score 100"),
        ):
            record = self.sample(verdict)
            before = record.to_dict()
            rule = Mock(return_value=record.verdict)
            with self.subTest(verdict=verdict, version=version):
                with self.assertRaisesRegex(ValueError, "^rule_version$"):
                    review(record, {(record.experiment_id, version): rule}, rule_version=version)
                rule.assert_not_called()
                self.assertEqual(record.to_dict(), before)

    def test_identity_review_versions_are_rejected_before_rule_lookup(self):
        from relay_beacon.experiment import review

        for verdict, version in product(
            ("FALSIFIED", "NOT_FALSIFIED", "INCONCLUSIVE", "NOT_RUN"),
            ("model_identity_verified=true", "confirmed_fake=true"),
        ):
            record = self.sample(verdict)
            before = record.to_json()
            rules = Mock(spec=["get"])
            rules.get.side_effect = AssertionError("unexpected rule lookup")
            with self.subTest(verdict=verdict, version=version):
                with self.assertRaisesRegex(ValueError, "^rule_version$"):
                    review(record, rules, rule_version=version)
                rules.get.assert_not_called()
                self.assertEqual(record.to_json(), before)

    def test_review_rechecks_all_fourteen_carriers_before_rule_lookup(self):
        from relay_beacon.experiment import review

        carriers = (
            {"confirmed_fake": True}, {"verified": True},
            {"identity_status": "AUTHENTIC"}, {"trusted_pool_eligible": True},
            ["identity_status", "AUTHENTIC", "离线样例说明"],
            '{"model_identity_verified":true}', "model_identity_verified=true",
        )
        for verdict, field, carrier in product(
            ("FALSIFIED", "NOT_FALSIFIED", "INCONCLUSIVE", "NOT_RUN"),
            ("conditions", "observed_result"), carriers,
        ):
            record = self.sample(verdict)
            extension = carrier if isinstance(carrier, dict) else {"extension": deepcopy(carrier)}
            # 重现旧入口留在内存中的记录；其余条件和观测保持原样。
            object.__setattr__(record, field, MappingProxyType(dict(getattr(record, field)) | extension))
            before = record.to_json()
            rules = Mock(spec=["get"])
            rules.get.side_effect = AssertionError("unexpected rule lookup")
            with self.subTest(verdict=verdict, field=field, carrier=carrier):
                with self.assertRaisesRegex(ValueError, "^" + field + "$"):
                    review(record, rules)
                rules.get.assert_not_called()
                self.assertEqual(record.to_json(), before)

    def test_public_review_versions_preserve_evidence_and_original_history(self):
        from dataclasses import asdict

        from relay_beacon.experiment import review
        from relay_beacon.experiments_token import RULES

        fields = {"experiment_id", "rule_version_at_time", "verdict_at_time", "rule_version", "verdict"}
        public_versions = ("verdict", "score", "identity", "status")
        for verdict, original in product(
            ("FALSIFIED", "NOT_FALSIFIED", "INCONCLUSIVE", "NOT_RUN"),
            (None, *public_versions),
        ):
            sample = self.sample(verdict)
            self.assertEqual(sample.verdict.value, verdict)
            rule = RULES[sample.experiment_id, sample.rule_version]
            source = sample.to_dict()
            if original is not None:
                source["rule_version"] = original
            before = deepcopy(source)
            if verdict in ("FALSIFIED", "NOT_FALSIFIED") and original is not None:
                # Ordinary public text cannot replace a decisive original's fixed version.
                for entry, rebuild in (
                    ("constructor", lambda: ExperimentRecord(**source)),
                    ("json", lambda: ExperimentRecord.from_json(json.dumps(source))),
                ):
                    with self.subTest(verdict=verdict, original=original, entry=entry):
                        with self.assertRaisesRegex(ValueError, "^rule_version$"):
                            rebuild()
                        self.assertEqual(source, before)
                continue
            record = ExperimentRecord(**source)
            for candidate in (None, *public_versions, "count", "later.4"):
                version = record.rule_version if candidate is None else candidate
                registered = Mock(wraps=rule)
                with self.subTest(verdict=verdict, original=original, candidate=candidate):
                    checked = review(record, {(record.experiment_id, version): registered},
                                     rule_version=candidate)
                    self.assertEqual(asdict(checked), dict(
                        experiment_id=record.experiment_id, rule_version_at_time=record.rule_version,
                        verdict_at_time=verdict, rule_version=version, verdict=verdict,
                    ))
                    self.assertEqual(set(asdict(checked)), fields)
                    if verdict == "NOT_RUN":
                        registered.assert_not_called()
                    else:
                        registered.assert_called_once()
                    self.assertEqual(record.to_dict(), before)
                    self.assertEqual(source, before)

    def test_cold_review_checks_candidate_versions_and_keeps_valid_controls(self):
        script = r'''
import json
import sys
from dataclasses import asdict
from unittest.mock import Mock

def offline(event, args):
    if event.startswith("socket."):
        raise AssertionError("offline test")
sys.addaudithook(offline)
from relay_beacon.experiment import review
assert "relay_manager.risk" not in sys.modules
from relay_beacon.experiments_token import Exchange, RULES, token_consistency
request = b'{"model":"sample","input":"OK","stream":false}'
for expected in ("FALSIFIED", "NOT_FALSIFIED", "INCONCLUSIVE", "NOT_RUN"):
    usage = {"input_tokens": 0, "output_tokens": 0}
    if expected not in ("INCONCLUSIVE", "NOT_RUN"):
        usage["total_tokens"] = int(expected == "FALSIFIED")
    sample = None if expected == "NOT_RUN" else Exchange(request, json.dumps({"usage": usage}).encode())
    record = token_consistency(sample)
    assert record.verdict.value == expected
    before = record.to_json()
    rule = RULES[record.experiment_id, record.rule_version]
    for version in ("model_identity_verified=true", "confirmed_fake=true"):
        rules = Mock(spec=["get"])
        rules.get.side_effect = AssertionError("unexpected rule lookup")
        try:
            review(record, rules, rule_version=version)
        except ValueError as error:
            assert str(error) == "rule_version"
        else:
            raise AssertionError("identity review version escaped")
        rules.get.assert_not_called()
        assert record.to_json() == before
    checked = review(record, {(record.experiment_id, "later.4"): rule}, rule_version="later.4")
    assert set(asdict(checked)) == {
        "experiment_id", "rule_version_at_time", "verdict_at_time", "rule_version", "verdict"}
    assert checked.rule_version == "later.4"
    assert checked.rule_version_at_time == record.rule_version
    assert checked.verdict.value == checked.verdict_at_time.value == expected
    assert record.to_json() == before
print("OK")
'''
        completed = subprocess.run(
            [sys.executable, "-B", "-S", "-c", script],
            cwd=Path(__file__).resolve().parents[1], env={"PYTHONIOENCODING": "utf-8"},
            capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, "OK\n")
        self.assertEqual(completed.stderr, "")

    def test_review_result_constructor_rejects_identity_metadata(self):
        from relay_beacon.experiment import ReviewResult

        for verdict, field, version in product(
            ("FALSIFIED", "NOT_FALSIFIED", "INCONCLUSIVE", "NOT_RUN"),
            ("experiment_id", "rule_version_at_time", "rule_version"),
            ("model_identity_verified=true", "confirmed_fake=true"),
        ):
            source = dict(experiment_id="offline-count", rule_version_at_time="1",
                          verdict_at_time=verdict, rule_version="later.4", verdict=verdict)
            source[field] = version
            before = deepcopy(source)
            with self.subTest(verdict=verdict, field=field, version=version):
                with self.assertRaisesRegex(ValueError, "^" + field + "$"):
                    ReviewResult(**source)
                self.assertEqual(source, before)

    def test_shared_check_reads_review_metadata_without_replacing_its_history(self):
        from dataclasses import asdict

        from relay_beacon.experiment import ReviewResult, review
        from relay_beacon.experiments_token import RULES

        for verdict in ("FALSIFIED", "NOT_FALSIFIED", "INCONCLUSIVE", "NOT_RUN"):
            with self.subTest(verdict=verdict):
                record = self.sample(verdict)
                result = review(record, RULES)
                before = asdict(result)
                self.assertIsNone(risk.validate_public_conclusions(result))
                self.assertEqual(ReviewResult(**before), result)
                for version in ("verdict", "score", "identity", "status", "later.4"):
                    self.assertIsNone(risk.validate_public_conclusions(result, rule_version=version))
                    self.assertEqual(asdict(result), before)
                for field, marker in product(
                    ("experiment_id", "rule_version_at_time", "rule_version"),
                    ("model_identity_verified=true", "confirmed_fake=true"),
                ):
                    changed = deepcopy(result)
                    object.__setattr__(changed, field, marker)
                    original = asdict(changed)
                    with self.subTest(field=field, marker=marker):
                        with self.assertRaisesRegex(ValueError, "^" + field + "$"):
                            risk.validate_public_conclusions(changed, rule_version="later.4")
                        self.assertEqual(asdict(changed), original)
                        self.assertEqual(asdict(result), before)

    def test_original_and_candidate_versions_are_separate_values(self):
        for verdict, original, candidate in product(
            ("FALSIFIED", "NOT_FALSIFIED", "INCONCLUSIVE", "NOT_RUN"),
            ("verdict", "score", "identity", "status"), ("count", "later.4"),
        ):
            source = self.sample(verdict).to_dict() | {"rule_version": original}
            before = deepcopy(source)
            with self.subTest(verdict=verdict, original=original, candidate=candidate, entry="mapping"):
                self.assertIsNone(risk.validate_public_conclusions(source, rule_version=candidate))
                self.assertEqual(source, before)
            for entry, rebuild in (
                ("constructor", lambda: ExperimentRecord(**source)),
                ("json", lambda: ExperimentRecord.from_json(json.dumps(source))),
            ):
                with self.subTest(verdict=verdict, original=original, candidate=candidate, entry=entry):
                    if verdict in ("FALSIFIED", "NOT_FALSIFIED"):
                        with self.assertRaisesRegex(ValueError, "^rule_version$"):
                            rebuild()
                    else:
                        value = rebuild()
                        self.assertIsNone(risk.validate_public_conclusions(value, rule_version=candidate))
                        self.assertEqual(value.to_dict(), before)
                    self.assertEqual(source, before)
            if verdict in ("FALSIFIED", "NOT_FALSIFIED"):
                for boundary in (assess_experiment, risk.experiment_for_archive):
                    with self.subTest(verdict=verdict, original=original, candidate=candidate,
                                      entry=boundary.__name__):
                        with self.assertRaisesRegex(ValueError, "^rule_version$"):
                            boundary(source)
                        self.assertEqual(source, before)

    def test_four_states_keep_ordinary_text_evidence_and_independent_history(self):
        from relay_beacon.experiment import Verdict, review
        from relay_beacon.experiments_token import RULES

        for verdict in ("FALSIFIED", "NOT_FALSIFIED", "INCONCLUSIVE", "NOT_RUN"):
            source = self.sample(verdict).to_dict()
            source["limitations"].append("The response discusses authentic materials; identity remains unknown.")
            source["limitations"].append("The answer describes genuine effort.")
            source["limitations"].append("本记录不能证明模型身份。")
            source["limitations"].append("no evidence that the model identity is confirmed.")
            before = deepcopy(source)
            with self.subTest(verdict=verdict):
                record = ExperimentRecord(**source)
                self.assertEqual(record.to_dict(), before)
                self.assertEqual(ExperimentRecord.from_json(record.to_json()).to_dict(), before)
                checked = review(record, RULES)
                self.assertEqual(checked.verdict.value, verdict)
                self.assertEqual(checked.verdict_at_time.value, verdict)
                later = review(record, {(record.experiment_id, "later.4"): lambda _: Verdict.INCONCLUSIVE},
                               rule_version="later.4")
                self.assertEqual(later.verdict, Verdict.NOT_RUN if verdict == "NOT_RUN" else Verdict.INCONCLUSIVE)
                self.assertEqual(later.verdict_at_time.value, verdict)
                self.assertEqual(record.to_dict(), before)
                self.assertEqual(risk.experiment_for_archive(source), before)
                self.assertEqual(report.import_json(report.export_json([source])), [before])
                self.assertEqual(source, before)

    def test_ordinary_escaped_text_keeps_token_counts_and_hashes(self):
        from relay_beacon.experiment import review
        from relay_beacon.experiments_token import RULES

        ordinary = [
            r'{"trace":"a\u005fb"}', json.dumps({"trace": r"\\u006f\\u006b"}),
            "case%2520two?trace=one%252Btwo", "unconfirmed_fake", "unconfirmedFake",
            "unconfirmedFakeFlag", "confirmed_faker", "confirmedFaker", "confirmedFakeout",
        ]
        for verdict in ("FALSIFIED", "NOT_FALSIFIED", "INCONCLUSIVE", "NOT_RUN"):
            source = self.sample(verdict).to_dict()
            source["limitations"].extend(ordinary)
            before = deepcopy(source)
            with self.subTest(verdict=verdict):
                record = ExperimentRecord.from_json(json.dumps(source))
                self.assertEqual(record.to_dict(), before)
                self.assertEqual(review(record, RULES).verdict.value, verdict)
                self.assertEqual(record.to_dict(), before)
                self.assertEqual(risk.experiment_for_archive(source), before)
                self.assertEqual(report.import_json(report.export_json([source])), [before])
                self.assertEqual(source, before)

    def test_core_checks_work_without_importing_risk_first(self):
        script = r'''
import json
import sys

def offline(event, args):
    if event.startswith("socket."):
        raise AssertionError("offline test")
sys.addaudithook(offline)
from relay_beacon.experiment import ExperimentRecord
assert "relay_manager.risk" not in sys.modules
source = {
    "claim": "本次计数为零。", "experiment_id": "offline-count", "protocol": "count",
    "conditions": {}, "request_hash": None, "response_hash": None,
    "observed_result": {}, "verdict": "NOT_RUN", "verdict_at_time": "NOT_RUN",
    "limitations": ["只检查本次采集。"], "timestamp": "2026-01-02T03:04:05Z", "rule_version": "1",
}
assert ExperimentRecord(**source).to_dict() == source
source["conditions"]["verified"] = True
for entry in (lambda: ExperimentRecord(**source),
              lambda: ExperimentRecord.from_json(json.dumps(source))):
    try:
        entry()
    except ValueError as error:
        assert str(error) == "conditions"
    else:
        raise AssertionError("identity assertion escaped")
print("OK")
'''
        completed = subprocess.run(
            [sys.executable, "-B", "-S", "-c", script],
            cwd=Path(__file__).resolve().parents[1], env={"PYTHONIOENCODING": "utf-8"},
            capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, "OK\n")
        self.assertEqual(completed.stderr, "")


class RiskProducerIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, {}, clear=True))
        for name in ("socket", "create_connection", "getaddrinfo"):
            blocked = self.enterContext(patch("socket." + name, side_effect=AssertionError("offline test")))
            self.addCleanup(blocked.assert_not_called)
        directory = tempfile.TemporaryDirectory(prefix="risk-producers-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    @staticmethod
    def reply(protocol, text, **extra):
        if protocol == "chat":
            return {
                "object": "chat.completion", "model": "alias",
                "choices": [{"index": 0, "finish_reason": "stop",
                             "message": {"role": "assistant", "content": text}}],
            } | extra
        return {
            "object": "response", "model": "alias", "status": "completed",
            "output": [{"type": "message", "role": "assistant",
                        "content": [{"type": "output_text", "text": text}]}],
        } | extra

    @staticmethod
    def answer(kind, prompt):
        if kind == "math":
            left, right, subtract = map(int, re.findall(r"\d+", prompt))
            return str(left * right - subtract)
        if kind == "structured":
            return json.dumps({"marker": re.search(r'"([0-9a-f]{16})"', prompt)[1],
                               "values": json.loads(re.search(r"\[[^]]+\]", prompt)[0])})
        name = re.search(r"transform_[0-9a-f]{8}", prompt)[0]
        factor, offset = re.findall(r"整数常量 (\d+)", prompt)
        return f"def {name}(value):\n    return {factor} * value + {offset}"

    def challenge(self, protocol, kind, verdict):
        def send(_protocol, body):
            payload = json.loads(body)
            prompt = payload["input"] if protocol == "responses" else payload["messages"][0]["content"]
            text = self.answer(kind, prompt) if verdict == "NOT_FALSIFIED" else "wrong-answer"
            data = {} if verdict == "INCONCLUSIVE" else self.reply(protocol, text)
            return 200, json.dumps(data).encode()

        sender = None if verdict == "NOT_RUN" else Mock(side_effect=send)
        row = consistency.run_random_challenge(protocol, "alias", kind, sender, rng=random.Random(17))
        self.assertEqual(row["verdict"], verdict)
        capture = row["observed_result"]["capture"]
        self.assertEqual(set(capture), {
            "version", "protocol", "rule_version", "executed", "prompt_hash", "answer_hash",
        })
        self.assertEqual(capture["version"], "consistency-capture/2")
        self.assertEqual(capture["protocol"], protocol)
        self.assertEqual(capture["rule_version"], row["rule_version"])
        self.assertEqual(capture["prompt_hash"], sha256(row["conditions"]["prompt"].encode()).hexdigest())
        self.assertIs(capture["executed"], verdict != "NOT_RUN")
        if verdict in ("FALSIFIED", "NOT_FALSIFIED"):
            self.assertRegex(capture["answer_hash"], r"^[0-9a-f]{64}$")
        else:
            self.assertIsNone(capture["answer_hash"])
        return row

    def legacy_challenge(self, protocol, kind, verdict):
        """Replay the same local answer with v1's original field and hash domain."""
        canonical = self.challenge(protocol, kind, verdict)
        row = deepcopy(canonical)
        capture = row["observed_result"]["capture"]
        fingerprint = capture.pop("answer_hash")
        capture["version"] = "consistency-capture/1"
        capture["answer_key"] = None
        if fingerprint is not None:
            actual = (self.answer(kind, row["conditions"]["prompt"])
                      if verdict == "NOT_FALSIFIED" else "wrong-answer")
            domain = "answer"
            if kind == "math":
                actual = actual.strip()
            elif kind == "code":
                actual = ast.dump(ast.parse(actual, type_comments=True))
            else:
                try:
                    actual = json.loads(actual)
                except json.JSONDecodeError:
                    domain = "invalid"
            for version in ("consistency-capture/2", "consistency-capture/1"):
                digest = sha256(json.dumps(
                    [version, kind, domain, actual], sort_keys=True, separators=(",", ":"),
                    allow_nan=False,
                ).encode("ascii")).hexdigest()
                if version == "consistency-capture/2":
                    self.assertEqual(fingerprint, digest)
                else:
                    self.assertNotEqual(fingerprint, digest)
                    capture["answer_key"] = digest
        return row

    def assert_round_trip(self, row):
        original = deepcopy(row)
        expected = row | {"verdict_at_time": row["verdict"]}
        projected = assess_experiment(row)
        self.assertEqual(risk.experiment_for_archive(projected), expected)
        archived = risk.experiment_for_archive(row)
        self.assertEqual(archived, expected)
        self.assertEqual(set(archived), set(experiment()) | {"verdict_at_time"})
        restored, = report.import_json(report.export_json([archived]))
        self.assertEqual(restored, expected)
        self.assertEqual(ExperimentRecord.from_json(json.dumps(restored)).to_dict(), expected)
        self.assertEqual(risk.experiment_for_archive(restored), expected)
        displayed, = report.import_json(report.export_json([row]))
        self.assertEqual(risk.experiment_for_archive(displayed), expected)
        self.assertEqual(ExperimentRecord.from_json(json.dumps(displayed)).to_dict(), expected)
        self.assertIs(projected["explicit_contradiction"], row["verdict"] == "FALSIFIED")
        self.assertNotIn("confirmed_fake", projected)
        self.assertNotIn("identity_status", projected)
        self.assertEqual(row, original)
        return archived

    def local_ledger(self, counts=(2, 3, 5)):
        ledger = Ledger(self.root / "ledger.sqlite3")
        with patch("relay_manager.ledger.datetime", wraps=datetime) as clock:
            clock.now.return_value = datetime.fromisoformat("2026-12-02T12:00:00+00:00")
            request = ledger.begin_request("fixture", None, "a" * 64, "alpha", "alias")
            ledger.record("alpha", "alias", 200, "ok", counts, request_id=request["request_id"])
        return ledger, request["request_id"]

    def billing(self, ledger, bill, **options):
        return reconcile.reconcile(ledger.path, bill, **{
            "site": "alpha", "start_date": "2026-12-02", "end_date": "2026-12-02", **options,
        })

    def write_bill(self, total, **extra):
        bill = self.root / "bill.json"
        bill.write_text(json.dumps({
            "site": "alpha", "rows": [{"date": "2026-12-02", "model": "alias", "total_tokens": total}],
            **extra,
        }), encoding="utf-8")
        return bill

    def test_all_random_challenges_and_verdicts_round_trip_without_losing_the_prompt(self):
        for protocol, kind, verdict in product(("chat", "responses"), ("math", "structured", "code"),
                                                report.VERDICTS):
            with self.subTest(protocol=protocol, kind=kind, verdict=verdict):
                row = self.challenge(protocol, kind, verdict)
                archived = self.assert_round_trip(row)
                self.assertEqual(archived["conditions"]["prompt"], row["conditions"]["prompt"])

    def test_legacy_challenges_keep_the_original_field_and_hash_domain(self):
        for protocol, kind, verdict in product(
            ("chat", "responses"), ("math", "structured", "code"), report.VERDICTS,
        ):
            with self.subTest(protocol=protocol, kind=kind, verdict=verdict):
                row = self.legacy_challenge(protocol, kind, verdict)
                self.assertEqual(set(row["observed_result"]["capture"]), {
                    "version", "protocol", "rule_version", "executed", "prompt_hash", "answer_key",
                })
                archived = self.assert_round_trip(row)
                self.assertEqual(archived["observed_result"]["capture"],
                                 row["observed_result"]["capture"])

    def test_challenge_capture_relabelling_cannot_inherit_a_decision(self):
        for protocol, kind, legacy in product(
            ("chat", "responses"), ("math", "structured", "code"), (False, True),
        ):
            original = (self.legacy_challenge if legacy else self.challenge)(
                protocol, kind, "NOT_FALSIFIED",
            )
            before = deepcopy(original)
            version = "consistency-capture/2" if legacy else "consistency-capture/1"
            source_field, target_field = (("answer_key", "answer_hash") if legacy else
                                          ("answer_hash", "answer_key"))
            for rename_digest in (False, True):
                changed = deepcopy(original)
                observed = changed["observed_result"]
                observed["capture"]["version"] = version
                if rename_digest:
                    observed["capture"][target_field] = observed["capture"].pop(source_field)
                    observed["check"] = "mismatch"
                    del observed["conclusion"]
                for field, verdict, operation in product(
                    ("verdict", "verdict_at_time"), ("FALSIFIED", "NOT_FALSIFIED"),
                    (assess_experiment, risk.experiment_for_archive),
                ):
                    candidate = changed | {"verdict": "INCONCLUSIVE", field: verdict}
                    snapshot = deepcopy(candidate)
                    # Relabelling leaves invalid capture evidence, even when
                    # both the field name and check match the target version.
                    # Reject that evidence before comparing either verdict.
                    with self.subTest(protocol=protocol, kind=kind, legacy=legacy,
                                      rename_digest=rename_digest, field=field, verdict=verdict,
                                      entry=operation.__name__):
                        try:
                            with self.assertRaisesRegex(ValueError, "^observed_result$"):
                                operation(candidate)
                        finally:
                            self.assertEqual(candidate, snapshot)
                self.assertEqual(original, before)

    def test_challenge_relabelling_requires_an_independently_rehashed_answer(self):
        for protocol, kind in product(("chat", "responses"), ("math", "structured", "code")):
            native = self.challenge(protocol, kind, "NOT_FALSIFIED")
            legacy = self.legacy_challenge(protocol, kind, "NOT_FALSIFIED")
            for original, target in ((native, legacy), (legacy, native)):
                before = deepcopy(original)
                source_capture = original["observed_result"]["capture"]
                target_capture = target["observed_result"]["capture"]
                source_field = ("answer_key" if source_capture["version"] == "consistency-capture/1"
                                else "answer_hash")
                target_field = "answer_hash" if source_field == "answer_key" else "answer_key"
                relabelled = deepcopy(original)
                capture = relabelled["observed_result"]["capture"]
                capture["version"] = target_capture["version"]
                capture[target_field] = capture.pop(source_field)
                self.assertNotEqual(capture[target_field], target_capture[target_field])
                # Keep the original match and conclusion. Only an independently
                # recomputed target-domain fingerprint makes this capture valid.
                rehashed = deepcopy(relabelled)
                rehashed["observed_result"]["capture"][target_field] = target_capture[target_field]
                self.assertEqual(rehashed["observed_result"]["capture"], target_capture)
                for current, historical, exchanged, operation in product(
                    ("NOT_FALSIFIED", "INCONCLUSIVE"), ("NOT_FALSIFIED", "INCONCLUSIVE"),
                    (False, True), (assess_experiment, risk.experiment_for_archive),
                ):
                    invalid = relabelled | {"verdict": current, "verdict_at_time": historical}
                    valid = rehashed | {"verdict": current, "verdict_at_time": historical}
                    if exchanged:
                        invalid, valid = json.loads(json.dumps([invalid, valid]))
                    invalid_before, valid_before = deepcopy(invalid), deepcopy(valid)
                    with self.subTest(protocol=protocol, kind=kind, version=target_capture["version"],
                                      current=current, historical=historical, exchanged=exchanged,
                                      entry=operation.__name__):
                        try:
                            with self.assertRaisesRegex(ValueError, "^observed_result$"):
                                operation(invalid)
                            result = operation(valid)
                            self.assertEqual({field: result[field] for field in valid}, valid)
                            self.assertEqual(risk.experiment_for_archive(result), valid)
                        finally:
                            self.assertEqual(invalid, invalid_before)
                            self.assertEqual(valid, valid_before)
                self.assertEqual(original, before)

    def test_nondecisive_series_cannot_discard_the_canonical_capture(self):
        for protocol, verdict in product(("chat", "responses"), ("INCONCLUSIVE", "NOT_RUN")):
            rows = [self.challenge(protocol, kind, verdict) for kind in ("math", "structured", "code")]
            sender = None if verdict == "NOT_RUN" else Mock(side_effect=OSError("offline transport"))
            rows.append(consistency.run_consistency(protocol, "alias", "temperature", 0, sender))
            if sender is not None:
                sender.assert_called_once()
            for original in rows:
                self.assertEqual(original["verdict"], verdict)
                self.assertEqual(original["observed_result"]["capture"]["version"],
                                 "consistency-capture/2")
                self.assert_round_trip(original)
                changed = deepcopy(original)
                del changed["observed_result"]["capture"]
                before = deepcopy(changed)
                for operation in (assess_experiment, risk.experiment_for_archive):
                    with self.subTest(protocol=protocol, verdict=verdict,
                                      experiment=original["experiment_id"], entry=operation.__name__):
                        try:
                            with self.assertRaisesRegex(ValueError, "^observed_result$"):
                                operation(changed)
                        finally:
                            self.assertEqual(changed, before)

    def test_prompt_exception_cannot_admit_an_arbitrary_or_nested_request(self):
        row = self.challenge("responses", "math", "FALSIFIED")
        conditions = row["conditions"]
        changes = (
            {"experiment_id": "result_count"},
            {"protocol": "other"},
            {"rule_version": "unknown"},
            {"conditions": conditions | {"kind": "code"}},
            {"conditions": {name: value for name, value in conditions.items() if name != "prompt"}},
            {"conditions": conditions | {"prompt": "unrelated private input"}},
            {"conditions": conditions | {"task": conditions["task"] | {"left": True}}},
            {"conditions": conditions | {"task": conditions["task"] | {"extra": 1}}},
            {"conditions": conditions | {"stream": True}},
            {"conditions": conditions | {"nested": {"prompt": "unrelated private input"}}},
        )
        for change in changes:
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "^conditions$"):
                risk.experiment_for_archive(row | change)
        for field in ("conditions", "protocol", "observed_result"):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, f"^{field}$"):
                risk.experiment_for_archive(experiment() | {field: {"prompt": "unrelated private input"}})
        with self.assertRaisesRegex(ValueError, "^conditions$"):
            risk.experiment_for_archive(row, secrets=["不要解释"])
        self.assertEqual(row["conditions"], conditions)

    def test_public_challenge_prompt_is_bound_to_its_original_claim(self):
        for protocol, kind, verdict in product(("chat", "responses"), ("math", "structured", "code"),
                                                report.VERDICTS):
            row = self.challenge(protocol, kind, verdict)
            for claim in ("另一条声明。", " " + row["claim"], row["claim"] + " "):
                changed = row | {"claim": claim}
                before = deepcopy(changed)
                for operation in (assess_experiment, risk.experiment_for_archive):
                    with self.subTest(protocol=protocol, kind=kind, verdict=verdict, claim=claim,
                                      operation=operation.__name__):
                        with self.assertRaisesRegex(ValueError, "^claim$"):
                            operation(changed)
                self.assertEqual(changed, before)

    def test_challenge_faults_and_conflicting_outputs_keep_insufficient_evidence(self):
        for protocol in ("chat", "responses"):
            wrong = self.reply(protocol, "wrong-answer")
            conflicts = [wrong | {"error": {"code": code}} for code in
                         ("rate_limit_exceeded", "permission_denied", "service_unavailable")]
            conflicts.append(wrong | {"output_text": "a different answer"})
            conflicts.append(wrong | ({"output": self.reply("responses", "0")["output"]}
                                      if protocol == "chat" else {"choices": self.reply("chat", "0")["choices"]}))
            if protocol == "chat":
                conflicts.append(wrong | {"choices": wrong["choices"] + self.reply("chat", "0")["choices"]})
            for status, data in [(status, wrong) for status in (401, 403, 429, 503)] + [
                (200, data) for data in conflicts
            ]:
                with self.subTest(protocol=protocol, status=status, data=data):
                    raw = json.dumps(data).encode()
                    row = consistency.run_random_challenge(
                        protocol, "alias", "math", Mock(return_value=(status, raw)), rng=random.Random(17),
                    )
                    self.assertEqual(row["verdict"], "INCONCLUSIVE")
                    self.assertEqual(row["response_hash"], sha256(raw).hexdigest())
                    archived = self.assert_round_trip(row)
                    self.assertEqual(archived["observed_result"], row["observed_result"])

    def assert_cannot_promote(self, row, *, expected_field="observed_result"):
        before = deepcopy(row)
        for field, verdict, operation in product(
            ("verdict", "verdict_at_time"), ("FALSIFIED", "NOT_FALSIFIED"),
            (assess_experiment, risk.experiment_for_archive),
        ):
            changed = row | {"verdict": "INCONCLUSIVE", field: verdict}
            changed_before = deepcopy(changed)
            with self.subTest(field=field, verdict=verdict, operation=operation.__name__):
                with self.assertRaisesRegex(ValueError, f"^{expected_field}$"):
                    operation(changed)
        self.assertEqual(row, before)

    def test_challenge_faults_and_mixed_answers_cannot_be_promoted_at_the_risk_entry(self):
        for protocol, kind in product(("chat", "responses"), ("math", "structured", "code")):
            wrong = self.reply(protocol, "wrong-answer")
            cases = [(status, wrong) for status in (401, 403, 429, 503)]
            cases.extend((200, wrong | {"error": {"code": code}}) for code in
                         ("rate_limit_exceeded", "permission_denied", "service_unavailable"))
            cases.append((200, wrong | {"output_text": "a different answer"}))
            cases.append((200, wrong | ({"output": self.reply("responses", "0")["output"]}
                                        if protocol == "chat"
                                        else {"choices": self.reply("chat", "0")["choices"]})))
            for status, data in cases:
                with self.subTest(protocol=protocol, kind=kind, status=status, data=data):
                    raw = json.dumps(data).encode()
                    row = consistency.run_random_challenge(
                        protocol, "alias", kind, Mock(return_value=(status, raw)), rng=random.Random(17),
                    )
                    self.assertEqual(row["verdict"], "INCONCLUSIVE")
                    self.assert_round_trip(row)
                    self.assert_cannot_promote(row)

    def test_challenge_mixed_correct_and_wrong_answers_are_not_selected_by_order(self):
        for protocol, kind, correct_first in product(
            ("chat", "responses"), ("math", "structured", "code"), (False, True),
        ):
            def send(_protocol, body):
                payload = json.loads(body)
                prompt = payload["input"] if protocol == "responses" else payload["messages"][0]["content"]
                correct = self.reply(protocol, self.answer(kind, prompt))
                wrong = self.reply(protocol, "wrong-answer")
                field = "choices" if protocol == "chat" else "output"
                first, second = (correct, wrong) if correct_first else (wrong, correct)
                return 200, json.dumps(first | {field: first[field] + second[field]}).encode()

            with self.subTest(protocol=protocol, kind=kind, correct_first=correct_first):
                sender = Mock(side_effect=send)
                row = consistency.run_random_challenge(protocol, "alias", kind, sender, rng=random.Random(17))
                sender.assert_called_once()
                self.assertEqual(row["verdict"], "INCONCLUSIVE")
                self.assert_round_trip(row)
                self.assert_cannot_promote(row)

    def test_challenge_transport_and_nested_errors_remain_observations(self):
        for protocol, kind in product(("chat", "responses"), ("math", "structured", "code")):
            wrong = self.reply(protocol, "wrong-answer")
            cases = [Mock(side_effect=OSError("private-exception-sentinel"))]
            cases.extend(Mock(return_value=(status, json.dumps(wrong).encode())) for status in (500, 502, 504))
            for code in ("rate_limit_exceeded", "permission_denied", "service_unavailable"):
                data = deepcopy(wrong)
                if protocol == "chat":
                    node = data["choices"][0]["message"]
                else:
                    node = data["output"][0]["content"][0]
                node["error"] = {"code": code}
                cases.append(Mock(return_value=(200, json.dumps(data).encode())))
            for number, sender in enumerate(cases):
                with self.subTest(protocol=protocol, kind=kind, case=number):
                    row = consistency.run_random_challenge(protocol, "alias", kind, sender, rng=random.Random(17))
                    sender.assert_called_once()
                    self.assertEqual(row["verdict"], "INCONCLUSIVE")
                    self.assertNotIn("private-exception-sentinel", json.dumps(row))
                    self.assert_round_trip(row)
                    self.assert_cannot_promote(row)

    def test_challenge_decision_requires_the_captured_sample_and_a_completed_check(self):
        for kind in ("math", "structured", "code"):
            row = self.challenge("responses", kind, "FALSIFIED")
            observed = row["observed_result"]
            sample, = observed["samples"]
            changes = [
                {"samples": []}, {"samples": [{}]}, {"samples": [sample, sample]},
                {"check": "insufficient_text"}, {"check": "not_sent"},
                {"reason": "no_complete_text"},
            ]
            changes.extend({"samples": [sample | change]} for change in
                           ({"round": True}, {"round": 2}, {"outcome": "blocked"}, {"http_status": 503},
                            {"request_hash": "c" * 64}, {"response_hash": "d" * 64}))
            for change in changes:
                with self.subTest(kind=kind, change=change):
                    self.assert_cannot_promote(row | {"observed_result": observed | change})

    def test_challenge_decision_cannot_ignore_extra_conflicting_observations(self):
        row = self.challenge("responses", "math", "FALSIFIED")
        observed = row["observed_result"]
        sample, = observed["samples"]
        changes = [{"error": {"code": "permission_denied"}}, {"other_check": "match"},
                   {"contradictions": [{"check": "match"}]}]
        changes.extend({"samples": [sample | extra]} for extra in
                       ({"reason": "rate_limit_exceeded"}, {"error": {"code": "service_unavailable"}},
                        {"alternate": {"outcome": "blocked"}}))
        for change in changes:
            with self.subTest(change=change):
                self.assert_cannot_promote(row | {"observed_result": observed | change})

    def test_challenge_decision_cannot_ignore_a_conflicting_conclusion(self):
        row = self.challenge("responses", "math", "NOT_FALSIFIED")
        original = deepcopy(row)
        self.assert_round_trip(row)
        self.assert_round_trip(row | {"verdict": "INCONCLUSIVE"})
        self.assert_round_trip(self.challenge("responses", "math", "INCONCLUSIVE"))
        outputs = (
            ("json", lambda record: report.export_json([record])),
            ("text", report.render_text),
            ("html", report.render_html),
            ("summary", lambda record: report.render_summary_html([record])),
        )
        for conclusion in (None, False, {}, ["本轮未发现指定异常"], "本轮检查失败，无法判题。"):
            changed = row | {"observed_result": row["observed_result"] | {"conclusion": conclusion}}
            with self.subTest(conclusion=conclusion):
                self.assert_cannot_promote(changed, expected_field="(?:observed_result|verdict|verdict_at_time)")
                # Conflicting conclusion only supports INCONCLUSIVE; it exports as nondecisive.
                candidate = changed | {"verdict": "INCONCLUSIVE"}
                before = deepcopy(candidate)
                for name, output in outputs:
                    with self.subTest(output=name):
                        output(candidate)
                        self.assertEqual(candidate, before)
        self.assertEqual(row, original)

    def test_challenge_check_cannot_support_the_opposite_current_or_historical_decision(self):
        for verdict, opposite in (("FALSIFIED", "NOT_FALSIFIED"), ("NOT_FALSIFIED", "FALSIFIED")):
            row = self.challenge("chat", "structured", verdict)
            for field, operation in product(("verdict", "verdict_at_time"),
                                            (assess_experiment, risk.experiment_for_archive)):
                changed = row | {"verdict": "INCONCLUSIVE", field: opposite}
                before = deepcopy(changed)
                with self.subTest(verdict=verdict, field=field, operation=operation.__name__):
                    with self.assertRaisesRegex(ValueError, f"^{field}$"):
                        operation(changed)
                self.assertEqual(changed, before)

    def test_current_reconciliation_four_states_round_trip_with_hashed_details(self):
        ledger, request_id = self.local_ledger()
        for verdict in report.VERDICTS:
            with self.subTest(verdict=verdict):
                bill = self.write_bill(8 if verdict == "FALSIFIED" else 5)
                if verdict == "INCONCLUSIVE":
                    bill.write_bytes(b"\xff")
                before = (ledger.path.read_bytes(), bill.read_bytes())
                row = self.billing(ledger, bill, **({"site": ""} if verdict == "NOT_RUN" else {}))
                self.assertEqual(row["verdict"], verdict)
                archived = self.assert_round_trip(row)
                self.assertEqual((ledger.path.read_bytes(), bill.read_bytes()), before)
                if verdict != "NOT_RUN":
                    details = archived["observed_result"]["local_usage"]["by_request"]
                    self.assertEqual(details[0]["request_id"], sha256(request_id.encode()).hexdigest())
                    self.assertNotIn(request_id, json.dumps(archived))

    def test_incomparable_billing_groups_are_preserved_and_not_picked_as_counterevidence(self):
        ledger, _ = self.local_ledger()
        bill = self.write_bill(8, rows=[
            {"date": "2026-12-02", "model": "alias", "total_tokens": 8},
            {"date": "2026-12-02", "model": "another-model", "total_tokens": 4},
        ])
        row = self.billing(ledger, bill)
        self.assertEqual(row["verdict"], "INCONCLUSIVE")
        self.assertEqual(row["observed_result"]["unexplained_tokens"], 3)
        self.assertTrue(row["observed_result"]["unmatched"])
        self.assert_round_trip(row)

    def test_current_billing_does_not_bypass_private_label_or_legacy_snapshot_checks(self):
        ledger, _ = self.local_ledger()
        row = self.billing(ledger, self.write_bill(8))
        original = deepcopy(row)
        for name in ("request_id", "relay_request_id", "model"):
            for value in ("private-label", {"name": name, "value": "private-label"},
                          [name, "private-label"]):
                changed = deepcopy(row)
                changed["observed_result"]["comparisons"].append({name: value})
                with self.subTest(name=name, value=value), self.assertRaisesRegex(ValueError, "^observed_result$"):
                    risk.experiment_for_archive(changed)
        legacy = {"local_usage": None, "comparisons": [], "unmatched": [], "pending": [],
                  "inconsistent_ledger_requests": [], "unexplained_tokens": None}
        for observed in (legacy, {"snapshots": [legacy], "count": 0},
                         row["observed_result"] | {"snapshots": [legacy]}):
            with self.subTest(observed=observed), self.assertRaises(ValueError):
                risk.experiment_for_archive(row | {"observed_result": observed})
        for change in ({"claim": "another claim"}, {"protocol": "renamed protocol"}, {"rule_version": "1"},
                       {"conditions": row["conditions"] | {"label_encoding": "plain"}}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                risk.experiment_for_archive(row | change)
        self.assertEqual(row, original)

    def test_current_billing_decisions_require_counts_in_the_detail_and_comparison(self):
        ledger, _ = self.local_ledger()
        row = self.billing(ledger, self.write_bill(8))
        observed = row["observed_result"]
        detail, = observed["local_usage"]["by_request"]
        comparison, = observed["comparisons"]
        changes = [
            {"local_usage": observed["local_usage"] | {"by_request": [dict.fromkeys(detail)]}},
            {"comparisons": [{}]}, {"comparisons": [None]},
            {"unexplained_tokens": False}, {"unexplained_tokens": -1},
            {"reason": "bill_unavailable"},
        ]
        changes.extend({"local_usage": observed["local_usage"] | {"by_request": [detail | change]}}
                       for change in ({"total_tokens": None}, {"total_tokens": False}, {"total_tokens": "5"},
                                      {"total_tokens": -1}, {"problem": "invalid_ledger_token_count"}))
        changes.extend({"comparisons": [comparison | {field: value}]}
                       for field, value in product(("local_total_tokens", "bill_total_tokens"),
                                                   (None, False, "5", -1)))
        for change in changes:
            with self.subTest(change=change):
                self.assert_cannot_promote(row | {"observed_result": observed | change})

    def test_current_billing_cannot_fall_back_to_generic_evidence_after_fields_are_removed(self):
        ledger, _ = self.local_ledger()
        row = self.billing(ledger, self.write_bill(8))
        observed = row["observed_result"]
        for changed in ({"count": 0}, *({name: value for name, value in observed.items() if name != omitted}
                                      for omitted in ("local_usage", "comparisons", "conclusion"))):
            with self.subTest(observed=changed):
                self.assert_cannot_promote(row | {"observed_result": changed})

    def test_current_billing_decisions_require_complete_rows_and_summaries(self):
        ledger, _ = self.local_ledger()
        row = self.billing(ledger, self.write_bill(8))
        observed = row["observed_result"]
        local = observed["local_usage"]
        detail, = local["by_request"]
        changes = [
            {"by_request": [detail | dict.fromkeys(("date", "model", "stamp", "status", "result"))]},
            {"by_model": []}, {"by_date": []},
            {"by_model": [local["by_model"][0] | {"requests": 2}]},
            {"by_model": [local["by_model"][0] | {"requests": True}]},
            {"by_date": [local["by_date"][0] | {"total_tokens": 4}]},
            {"by_date": [local["by_date"][0] | {"known_rows": {
                "input_tokens": 1, "output_tokens": 1, "total_tokens": 1.0,
            }}]},
        ]
        changes.extend({"by_request": [detail | change]} for change in
                       ({"row": False}, {"date": "2026-12-03"}, {"stamp": "2026-12-03"},
                        {"status": True}, {"result": {}}, {"result": []},
                        {"input_tokens": 10}, {"output_tokens": 10},
                        {"extra": {"outcome": "blocked"}}))
        for change in changes:
            with self.subTest(change=change):
                self.assert_cannot_promote(row | {"observed_result": observed | {"local_usage": local | change}})

    def test_current_billing_decisions_require_all_groups_and_consistent_comparison_counts(self):
        ledger, _ = self.local_ledger()
        with patch("relay_manager.ledger.datetime", wraps=datetime) as clock:
            clock.now.return_value = datetime.fromisoformat("2026-12-02T12:00:00+00:00")
            request = ledger.begin_request("fixture", None, "b" * 64, "alpha", "second-model")
            ledger.record("alpha", "second-model", 200, "ok", (2, 3, 5), request_id=request["request_id"])
        bill = self.write_bill(8, rows=[
            {"date": "2026-12-02", "model": "alias", "total_tokens": 8},
            {"date": "2026-12-02", "model": "second-model", "total_tokens": 5},
        ])
        row = self.billing(ledger, bill)
        self.assertEqual(row["verdict"], "FALSIFIED")
        self.assert_round_trip(row)
        observed = row["observed_result"]
        first, second = observed["comparisons"]
        changes = [
            {"comparisons": [first]}, {"comparisons": [second]},
            {"comparisons": [first, first, second]}, {"unexplained_tokens": 0},
            {"unexplained_tokens": 8},
        ]
        changes.extend({"comparisons": [first | change, second]} for change in
                       ({"date": None}, {"date": "2026-12-03"}, {"model": None},
                        {"local_total_tokens": first["local_total_tokens"] + 1},
                        {"delta_tokens": first["delta_tokens"] + 1},
                        {"different": not first["different"]},
                        {"extra": {"outcome": "blocked"}}))
        for change in changes:
            with self.subTest(change=change):
                self.assert_cannot_promote(row | {"observed_result": observed | change})

    def test_current_billing_totals_cannot_support_the_opposite_current_or_historical_decision(self):
        ledger, _ = self.local_ledger()
        for total, verdict, opposite in ((8, "FALSIFIED", "NOT_FALSIFIED"),
                                         (5, "NOT_FALSIFIED", "FALSIFIED")):
            row = self.billing(ledger, self.write_bill(total))
            self.assertEqual(row["verdict"], verdict)
            for field, operation in product(("verdict", "verdict_at_time"),
                                            (assess_experiment, risk.experiment_for_archive)):
                changed = row | {"verdict": "INCONCLUSIVE", field: opposite}
                before = deepcopy(changed)
                with self.subTest(total=total, field=field, operation=operation.__name__):
                    with self.assertRaisesRegex(ValueError, f"^{field}$"):
                        operation(changed)
                self.assertEqual(changed, before)

    def test_current_billing_decision_cannot_ignore_a_conflicting_conclusion(self):
        ledger, _ = self.local_ledger()
        for total in (2, 5, 8):
            row = self.billing(ledger, self.write_bill(total))
            for conclusion in (None, False, {}, ["尚未完成对账"], "在可比较的分组中，有 9 token 尚未解释。",
                               row["observed_result"]["conclusion"] + "另有未匹配分组。"):
                changed = row | {"observed_result": row["observed_result"] | {"conclusion": conclusion}}
                with self.subTest(total=total, conclusion=conclusion):
                    self.assert_cannot_promote(changed)
                    self.assert_round_trip(changed | {"verdict": "INCONCLUSIVE"})

    def test_current_billing_decision_requires_valid_scope_and_granularity(self):
        ledger, _ = self.local_ledger()
        row = self.billing(ledger, self.write_bill(8))
        cases = (
            {"site_sha256": None}, {"site_sha256": "public-site"}, {"start_date": None},
            {"start_date": "2026-12-03"}, {"end_date": "2026-12-01"}, {"match_by": None},
            {"prefiltered": None}, {"bill_format": None}, {"bill_timezone": "UTC+8"},
            {"site_source": None}, {"site_source": "caller_prefiltered"},
            {"bill_granularity": None}, {"bill_granularity": "request"},
            {"request_mapping": None}, {"request_mapping": "request_id"},
            {"row_type_declared": None}, {"csv_field_limit": 100},
        )
        for change, field, operation in product(cases, ("verdict", "verdict_at_time"),
                                                 (assess_experiment, risk.experiment_for_archive)):
            changed = row | {"conditions": row["conditions"] | change,
                             "verdict": "INCONCLUSIVE", field: "FALSIFIED"}
            before = deepcopy(changed)
            with self.subTest(change=change, field=field, operation=operation.__name__):
                with self.assertRaisesRegex(ValueError, "^conditions$"):
                    operation(changed)
            self.assertEqual(changed, before)

    def test_current_billing_json_csv_and_request_mappings_round_trip(self):
        import csv

        ledger, request_id = self.local_ledger()
        for extension, mode, mapping, total in product(
            ("json", "csv"), ("day_model", "request"),
            ("none", "provider_id_count", "request_id", "relay_request_id"), (0, 5, 8),
        ):
            if mode == "request" and mapping not in ("request_id", "relay_request_id"):
                continue
            if mode == "day_model" and mapping == "request_id":
                continue
            entry = {"date": "2026-12-02", "model": "alias", "total_tokens": total, "site": "alpha"}
            if mapping == "none":
                entry["row_type"] = "summary"
            elif mapping == "provider_id_count":
                entry.update(row_type="request", request_id="provider-fixture")
            else:
                entry[mapping] = request_id
            bill = self.root / ("bill." + extension)
            if extension == "json":
                bill.write_text(json.dumps([entry]), encoding="utf-8")
            else:
                with bill.open("w", encoding="utf-8", newline="") as stream:
                    writer = csv.DictWriter(stream, fieldnames=list(entry))
                    writer.writeheader()
                    writer.writerow(entry)
            with self.subTest(extension=extension, mode=mode, mapping=mapping, total=total):
                before = (ledger.path.read_bytes(), bill.read_bytes())
                row = self.billing(ledger, bill, match_by=mode)
                self.assertEqual(row["verdict"], "NOT_FALSIFIED" if total == 5 else "FALSIFIED")
                self.assert_round_trip(row)
                self.assertEqual((ledger.path.read_bytes(), bill.read_bytes()), before)

    def test_current_billing_zero_totals_are_actual_measurements(self):
        ledger, _ = self.local_ledger((0, 0, 0))
        row = self.billing(ledger, self.write_bill(0))
        self.assertEqual(row["verdict"], "NOT_FALSIFIED")
        self.assertEqual(row["observed_result"]["unexplained_tokens"], 0)
        self.assert_round_trip(row)

    def test_current_billing_retains_legacy_rowids_and_redacted_outcome_labels(self):
        ledger, _ = self.local_ledger()
        for rowid, outcome in ((0, "ok"), (-1, "opaque-result-label")):
            with connection(ledger.path, write=True) as db:
                db.execute("UPDATE usage SET rowid=?, result=?", (rowid, outcome))
                db.execute("UPDATE requests SET result=?", (outcome,))
            with self.subTest(rowid=rowid, outcome=outcome):
                row = self.billing(ledger, self.write_bill(8))
                self.assertEqual(row["verdict"], "FALSIFIED")
                detail, = row["observed_result"]["local_usage"]["by_request"]
                self.assertEqual(detail["row"], rowid)
                self.assertEqual(detail["result"], "ok" if outcome == "ok" else None)
                self.assertNotIn("opaque-result-label", json.dumps(row))
                self.assert_round_trip(row)

    def test_current_billing_preserves_a_negative_delta(self):
        ledger, _ = self.local_ledger()
        row = self.billing(ledger, self.write_bill(2))
        self.assertEqual(row["verdict"], "FALSIFIED")
        self.assertEqual(row["observed_result"]["comparisons"][0]["delta_tokens"], -3)
        self.assertEqual(row["observed_result"]["unexplained_tokens"], 3)
        self.assert_round_trip(row)

    def test_current_billing_pending_requests_stay_inconclusive_and_keep_hashed_labels(self):
        ledger, _ = self.local_ledger()
        with patch("relay_manager.ledger.datetime", wraps=datetime) as clock:
            clock.now.return_value = datetime.fromisoformat("2026-12-02T12:00:00+00:00")
            pending = ledger.begin_request("fixture", None, "e" * 64, "alpha", "alias")
        row = self.billing(ledger, self.write_bill(8))
        self.assertEqual(row["verdict"], "INCONCLUSIVE")
        self.assertEqual(row["observed_result"]["pending"][0]["request_id"],
                         sha256(pending["request_id"].encode()).hexdigest())
        self.assert_round_trip(row)
        self.assert_cannot_promote(row)

    def test_reassessment_preserves_producer_history_without_modifying_the_original(self):
        ledger, _ = self.local_ledger()
        for row in (self.billing(ledger, self.write_bill(8)), self.challenge("chat", "math", "NOT_FALSIFIED")):
            archived = self.assert_round_trip(row)
            before = deepcopy(archived)
            reassessed = assess_experiment(archived | {"verdict": "INCONCLUSIVE"})
            self.assertEqual(reassessed["verdict_at_time"], row["verdict"])
            self.assertFalse(reassessed["explicit_contradiction"])
            saved = risk.experiment_for_archive(reassessed)
            self.assertEqual(report.import_json(report.export_json([saved])), [saved])
            reviewed, = experiments_cli.review_records([archived])
            self.assertEqual(reviewed["verdict"], "INCONCLUSIVE")
            self.assertEqual(reviewed["verdict_at_time"], archived["verdict_at_time"])
            self.assertEqual(reviewed["recorded_verdict"], archived["verdict"])
            self.assertEqual(archived, before)

    def assert_partial_billing_round_trip(self, row):
        before = deepcopy(row)
        self.assertIsNone(row["request_hash"])
        self.assertIsNone(row["response_hash"])
        self.assertRegex(row["observed_result"]["local_snapshot_hash"], r"^[0-9a-f]{64}$")
        self.assertEqual(row["limitations"].count(reconcile.LOCAL_SNAPSHOT_LIMITATION), 1)
        projected = assess_experiment(row)
        self.assertEqual(projected["request_hash"], row["request_hash"])
        self.assertEqual(projected["observed_result"], row["observed_result"])
        archived = risk.experiment_for_archive(row)
        self.assertEqual(risk.experiment_for_archive(projected), archived)
        self.assertEqual(set(archived), set(experiment()) | {"verdict_at_time"})
        self.assertIsNone(archived["request_hash"])
        self.assertIsNone(archived["response_hash"])
        self.assertEqual(archived["observed_result"], row["observed_result"])
        self.assertEqual(archived["limitations"], row["limitations"])
        self.assertIn("observed_result.local_snapshot_hash", archived["limitations"][-1])
        for field in row:
            self.assertEqual(archived[field], row[field])
        self.assertEqual(archived, row | {"verdict_at_time": "NOT_RUN"})
        self.assertEqual(archived["verdict_at_time"], "NOT_RUN")
        self.assertFalse(projected["evidence_sufficient"])
        self.assertFalse(projected["explicit_contradiction"])
        restored, = report.import_json(report.export_json([archived]))
        self.assertEqual(restored, archived)
        self.assertEqual(ExperimentRecord.from_json(json.dumps(restored)).to_dict(), archived)
        self.assertEqual(risk.experiment_for_archive(restored), archived)
        displayed, = report.import_json(report.export_json([row]))
        self.assertEqual(risk.experiment_for_archive(displayed), archived)
        reviewed, = experiments_cli.review_records([archived])
        self.assertEqual(reviewed["verdict"], "INCONCLUSIVE")
        self.assertEqual((reviewed["recorded_verdict"], reviewed["verdict_at_time"]), ("NOT_RUN", "NOT_RUN"))
        self.assertEqual(row, before)
        return archived

    def test_missing_bill_archives_the_local_snapshot_without_claiming_a_request_was_sent(self):
        ledger, _ = self.local_ledger()
        row = self.billing(ledger, self.root / "missing.json")
        self.assertEqual(row["verdict"], "NOT_RUN")
        self.assertEqual(row["observed_result"]["reason"], "bill_unavailable")
        self.assertIsNone(row["request_hash"])
        self.assertIsNone(row["response_hash"])
        self.assertRegex(row["observed_result"]["local_snapshot_hash"], r"^[0-9a-f]{64}$")
        self.assert_partial_billing_round_trip(row)

    def test_unavailable_bill_keeps_partial_local_observations_and_cannot_be_promoted(self):
        for local_state in ("empty", "settled", "pending"):
            ledger = Ledger(self.root / (local_state + ".sqlite3"))
            if local_state != "empty":
                with patch("relay_manager.ledger.datetime", wraps=datetime) as clock:
                    clock.now.return_value = datetime.fromisoformat("2026-12-02T12:00:00+00:00")
                    request = ledger.begin_request("fixture", None, "c" * 64, "alpha", "alias")
                    if local_state == "settled":
                        ledger.record("alpha", "alias", 200, "ok", (2, 3, 5),
                                      request_id=request["request_id"])
            before = ledger.path.read_bytes()
            for bill in (self.root / "missing.json", self.root / "missing.csv", self.root):
                with self.subTest(local_state=local_state, bill=bill.name):
                    row = self.billing(ledger, bill)
                    original = deepcopy(row)
                    self.assertEqual(row["verdict"], "NOT_RUN")
                    self.assertEqual(row["observed_result"]["reason"], "bill_unavailable")
                    self.assertIsNone(row["request_hash"])
                    self.assertIsNone(row["response_hash"])
                    self.assertRegex(row["observed_result"]["local_snapshot_hash"], r"^[0-9a-f]{64}$")
                    archived = self.assert_partial_billing_round_trip(row)
                    # No exchange was captured: decisive promotion first lacks
                    # request_hash, before the billing observations are checked.
                    self.assert_cannot_promote(row, expected_field="request_hash")
                    self.assert_cannot_promote(archived, expected_field="request_hash")
                    self.assertEqual(row, original)
                    self.assertEqual(ledger.path.read_bytes(), before)

    def test_partial_billing_archive_rejects_a_lost_or_conflicting_snapshot(self):
        ledger, _ = self.local_ledger()
        row = self.billing(ledger, self.root / "missing.csv")
        archived = self.assert_partial_billing_round_trip(row)
        observed = archived["observed_result"]
        changes = [
            {"request_hash": observed["local_snapshot_hash"]}, {"response_hash": "d" * 64},
            {"observed_result": {name: value for name, value in observed.items() if name != "local_snapshot_hash"}},
            {"observed_result": observed | {"local_snapshot_hash": None}},
            {"observed_result": observed | {"local_snapshot_hash": "not-a-digest"}},
            {"observed_result": observed | {"local_usage": None}},
            {"observed_result": observed | {"reason": "invalid_conditions"}},
            {"observed_result": observed | {"comparisons": [{"count": 1}]}},
            {"observed_result": observed | {"unexplained_tokens": 0}},
            {"limitations": [item for item in row["limitations"]
                             if item != reconcile.LOCAL_SNAPSHOT_LIMITATION]},
            {"request_hash": observed["local_snapshot_hash"],
             "observed_result": {name: value for name, value in observed.items()
                                 if name != "local_snapshot_hash"},
             "limitations": [item for item in row["limitations"]
                              if item != reconcile.LOCAL_SNAPSHOT_LIMITATION]},
        ]
        for change, operation in product(changes, (assess_experiment, risk.experiment_for_archive)):
            with self.subTest(change=change, operation=operation.__name__):
                changed = archived | change
                before = deepcopy(changed)
                self.assertNotEqual(changed, archived)
                with self.assertRaises(ValueError):
                    operation(changed)
                self.assertEqual(changed, before)
        for change in ({"response_hash": "d" * 64},
                       {"observed_result": row["observed_result"] | {"reason": "invalid_conditions"}},
                       {"observed_result": row["observed_result"] | {"local_usage": None}}):
            with self.subTest(source_change=change), self.assertRaises(ValueError):
                risk.experiment_for_archive(row | change)
        self.assertEqual(risk.experiment_for_archive(archived), archived)

    def test_partial_billing_archive_preserves_an_existing_nondecisive_history(self):
        ledger, _ = self.local_ledger()
        row = self.billing(ledger, self.root / "missing.json") | {"verdict_at_time": "INCONCLUSIVE"}
        original = deepcopy(row)
        archived = risk.experiment_for_archive(row)
        self.assertEqual((archived["verdict"], archived["verdict_at_time"]), ("NOT_RUN", "INCONCLUSIVE"))
        self.assertEqual(archived["observed_result"]["local_snapshot_hash"],
                         row["observed_result"]["local_snapshot_hash"])
        self.assertEqual(archived, row)
        self.assertEqual(report.import_json(report.export_json([archived])), [archived])
        self.assertEqual(risk.experiment_for_archive(archived), archived)
        self.assertEqual(row, original)


class ProviderRiskTests(unittest.TestCase):
    comparison = dict(claimed_model="m", chat_disabled=False, client_restricted=False,
                      standard_api_allowed=True, independent_verification=True)
    obstruction = dict(claimed_model="m", chat_disabled=True, client_restricted=True,
                       standard_api_allowed=False, independent_verification=False)

    def test_legacy_flags_never_create_identity_or_confirmed_fake_outputs(self):
        for facts in ({}, self.comparison, self.obstruction):
            with self.subTest(facts=facts):
                result = assess_provider("fixture", **facts, behavior_matches_baseline=True)
                for output in (result, result["report"], result["report"]["policy"]):
                    self.assertNotIn("confirmed_fake", output)
                    self.assertNotIn("identity_status", output)
                    for value in output.values():
                        if isinstance(value, str):
                            self.assertNotIn(value, ("confirmed_fake", "VERIFIED", "behavior_consistent"))
                self.assertEqual(result["verdict"], "INCONCLUSIVE")
                self.assertEqual(result["verdict_at_time"], "INCONCLUSIVE")
                self.assertFalse(result["explicit_contradiction"])

    def test_legacy_record_cannot_be_repurposed_as_another_claim(self):
        report = assess_provider("fixture", comparison_attempted=True)["report"]
        for field, value in (("claim", "另一条与对照无关的声明。"), ("limitations", ["未说明限制。"])):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, f"^{field}$"):
                assess_experiment(report | {field: value})
        for protocol in (report["protocol"].upper(), {"method": "caller-reported-comparison"},
                         {report["protocol"]: True}, "旧规程：" + report["protocol"],
                         {"description": ["旧规程：" + report["protocol"]]}):
            with self.subTest(protocol=protocol), self.assertRaisesRegex(ValueError, "^protocol$"):
                assess_experiment(experiment() | {"protocol": protocol, "rule_version": "2"})

    def test_legacy_mismatch_is_a_caller_signal_not_experimental_evidence(self):
        report = assess_provider("fixture", **self.comparison, behavior_matches_baseline=False)
        self.assertTrue(experiment().keys() <= report.keys())
        self.assertEqual(report["conditions"], {"model_specified": True})
        self.assertEqual(report["experiment_id"], "provider_behavior_baseline")
        self.assertIn("基线", report["claim"])
        self.assertNotIn("behavior_matches_baseline", report["observed_result"])
        for field in ("request_hash", "response_hash", "timestamp"):
            self.assertIsNone(report[field])
        self.assertTrue(report["limitations"])
        self.assertEqual(report["verdict_at_time"], "INCONCLUSIVE")
        self.assertEqual(report["verdict"], "INCONCLUSIVE")
        self.assertFalse(report["explicit_contradiction"])
        self.assertFalse(report["evidence_sufficient"])
        self.assertTrue(report["risk_policy_triggered"])
        self.assertNotIn("confirmed_fake", report)
        policy = report["report"]["policy"]
        self.assertEqual(policy["source"], "caller")
        self.assertEqual(policy["risk_reason"], "unreviewed_behavior_mismatch")
        self.assertEqual(policy["risk_level"], "high")
        self.assertEqual(report["report"]["risk_level"], "unknown")

    def test_execution_is_not_inferred_from_access_or_legacy_score(self):
        for facts, attempted in product(({}, self.comparison, self.obstruction, {"independent_verification": True},
                                         self.comparison | {"behavior_matches_baseline": True},
                                         {"behavior_matches_baseline": False}), (None, False, True)):
            with self.subTest(facts=facts, attempted=attempted):
                report = assess_provider("fixture", **facts, comparison_attempted=attempted)
                verdict = "NOT_RUN" if attempted is False else "INCONCLUSIVE"
                self.assertEqual(report["verdict"], verdict)
                self.assertIs(report["observed_result"]["comparison_attempted"], attempted)
                self.assertIs(report["evidence_sufficient"], False)
                self.assertIs(report["explicit_contradiction"], False)
        with self.assertRaisesRegex(TypeError, "^comparison_attempted$"):
            assess_provider("fixture", comparison_attempted=1)

    def test_legacy_comparison_cannot_be_promoted_during_reassessment(self):
        for matches, verdict in ((True, "NOT_FALSIFIED"), (False, "FALSIFIED")):
            legacy = assess_provider("fixture", **self.comparison, comparison_attempted=True,
                                     behavior_matches_baseline=matches)
            self.assertEqual(legacy["verdict"], "INCONCLUSIVE")
            for field in ("verdict", "verdict_at_time"):
                with self.subTest(field=field, matches=matches), self.assertRaisesRegex(ValueError, f"^{field}$"):
                    assess_experiment(legacy | {field: verdict, "timestamp": experiment()["timestamp"],
                                                "request_hash": "a" * 64, "response_hash": "b" * 64})

    def test_legacy_protocol_and_execution_marker_must_agree_with_current_verdict(self):
        report = assess_provider("fixture", comparison_attempted=False)["report"]
        for observed in ({}, {"comparison_attempted": 0}, {"comparison_attempted": "false"}):
            with self.subTest(observed=observed), self.assertRaisesRegex(ValueError, "^observed_result$"):
                assess_experiment(report | {"observed_result": observed})
        for attempted in (True, None, False):
            record = assess_provider("fixture", comparison_attempted=attempted)["report"]
            inconsistent = "INCONCLUSIVE" if attempted is False else "NOT_RUN"
            with self.subTest(attempted=attempted), self.assertRaisesRegex(ValueError, "^verdict$"):
                assess_experiment(record | {"verdict": inconsistent})
        for protocol in (report["protocol"] + " ", {"name": report["protocol"]}, "other"):
            with self.subTest(protocol=protocol), self.assertRaisesRegex(ValueError, "^protocol$"):
                assess_experiment(experiment() | {"experiment_id": report["experiment_id"], "protocol": protocol})

    def test_legacy_report_cannot_carry_new_evidence_or_conflicting_history(self):
        for attempted in (False, True, None):
            report = assess_provider("fixture", comparison_attempted=attempted)["report"]
            other = "INCONCLUSIVE" if attempted is False else "NOT_RUN"
            cases = {
                "experiment_id": "another_id",
                "protocol": "another_protocol",
                "verdict_at_time": other,
                "conditions": {"model_specified": 1},
                "observed_result": {"comparison_attempted": attempted, "count": 1},
                "timestamp": experiment()["timestamp"],
                "request_hash": "a" * 64,
                "response_hash": "b" * 64,
            }
            for field, value in cases.items():
                with self.subTest(attempted=attempted, field=field), self.assertRaisesRegex(ValueError, f"^{field}$"):
                    assess_experiment(report | {field: value})
            snapshot = {key: value for key, value in report.items() if key != "policy"}
            self.assertEqual(assess_experiment(json.loads(json.dumps(report))), snapshot)
        report = assess_provider("fixture")["report"]
        record = experiment() | {"rule_version": report["rule_version"]}
        with self.assertRaisesRegex(ValueError, "^protocol$"):
            assess_experiment(record)

    def test_unattempted_comparison_cannot_enable_active_monitoring(self):
        policy = RiskPolicy(channel="A", blocked=False, forwarding_allowed_for_mapping=True)
        result = assess_provider("fixture", **self.comparison, policy=policy, comparison_attempted=False,
                                 behavior_matches_baseline=True)
        self.assertEqual(result["verdict"], "NOT_RUN")
        self.assertEqual(result["monitoring_mode"], "passive")
        self.assertFalse(result["trusted_pool"])
        self.assertNotIn("identity_status", result)
        self.assertEqual(result["risk_level"], "unknown")
        self.assertEqual(result["report"]["policy"]["risk_level"], "unknown")
        self.assertEqual(result["report"]["policy"]["risk_reason"], "comparison_not_run")
        blocked = assess_provider("fixture", **self.obstruction, policy=policy, comparison_attempted=False)
        self.assertEqual(blocked["risk_level"], "critical")
        mismatch = assess_provider("fixture", **self.comparison, policy=policy, comparison_attempted=False,
                                   behavior_matches_baseline=False)
        self.assertEqual(mismatch["report"]["policy"]["risk_reason"], "unreviewed_behavior_mismatch")
        self.assertEqual(mismatch["verdict"], "NOT_RUN")
        self.assertFalse(mismatch["explicit_contradiction"])

    def test_policy_uses_actual_channel_text(self):
        class MisleadingChannel(str):
            def __eq__(self, other):
                return other == "A"

        with self.assertRaisesRegex(ValueError, "^channel$"):
            RiskPolicy(channel=MisleadingChannel("C"))
        policy = RiskPolicy(channel=MisleadingChannel("B"), blocked=False, forwarding_allowed_for_mapping=True)
        result = assess_provider("fixture", **self.comparison, policy=policy, behavior_matches_baseline=True)
        self.assertEqual(result["monitoring_mode"], "passive")
        self.assertFalse(result["trusted_pool"])

    def test_only_public_provider_report_can_be_serialized(self):
        opaque = "opaque-sentinel"
        internal = assess_provider(opaque, claimed_model=opaque, system_fingerprint=opaque, client_restricted=True)
        with self.assertRaises(TypeError):
            json.dumps(internal)
        report = internal["report"]
        encoded = json.dumps(report, allow_nan=False)
        for private in (opaque, "system_fingerprint", "identity_status", "confirmed_fake", "trusted_pool"):
            self.assertNotIn(private, encoded)
        self.assertEqual(report["policy"]["source"], "caller")
        self.assertEqual(report["policy"]["risk_reason"], "client_restricted")
        self.assertEqual(report["policy"]["risk_level"], "high")
        self.assertFalse(report["explicit_contradiction"])
        self.assertEqual(report["verdict"], "INCONCLUSIVE")
        self.assertEqual(json.loads(encoded), report)
        internal["conditions"]["provider"] = opaque
        internal["observed_result"]["raw"] = opaque
        self.assertEqual(json.loads(encoded), report)

    def test_rejects_known_or_recognizable_credentials_in_legacy_input(self):
        for field, value in product(("provider", "claimed_model", "system_fingerprint"),
                                    ("sk-example-sentinel", "prefix-opaque-sentinel", "Bearer sentinel")):
            facts = {"provider": "fixture", field: value}
            with self.subTest(field=field, value=value), self.assertRaisesRegex(ValueError, f"^{field}$"):
                assess_provider(**facts, secrets="opaque-sentinel")

    def test_obstruction_is_a_policy_trigger_not_a_contradiction(self):
        for comparison in (None, True, False):
            with self.subTest(comparison=comparison):
                report = assess_provider("fixture", **self.obstruction, behavior_matches_baseline=comparison)
                self.assertEqual(report["risk_level"], "critical")
                self.assertTrue(report["risk_policy_triggered"])
                self.assertEqual(report["verdict"], "INCONCLUSIVE")
                self.assertFalse(report["evidence_sufficient"])
                self.assertFalse(report["explicit_contradiction"])
                self.assertNotIn("confirmed_fake", report)

    def test_unknown_or_unavailable_independent_access_is_not_evidence(self):
        for access, comparison in product((None, False), (False, True)):
            with self.subTest(access=access, comparison=comparison):
                report = assess_provider("fixture", claimed_model="m", independent_verification=access,
                                         behavior_matches_baseline=comparison)
                self.assertEqual(report["verdict"], "INCONCLUSIVE")
                self.assertFalse(report["evidence_sufficient"])
                self.assertFalse(report["explicit_contradiction"])
                expected = "high" if access is False else "unknown"
                self.assertEqual(report["risk_level"], expected)
                self.assertEqual(report["risk_reason"], "identity_unverified")

    def test_unscoped_mismatch_does_not_trigger_mismatch_risk(self):
        report = assess_provider("fixture", independent_verification=True, behavior_matches_baseline=False)
        self.assertEqual(report["verdict"], "INCONCLUSIVE")
        self.assertEqual(report["risk_level"], "unknown")
        self.assertEqual(report["risk_reason"], "identity_unverified")
        self.assertFalse(report["risk_policy_triggered"])

    def test_verdict_and_risk_are_separate_over_legacy_fact_matrix(self):
        fields = (*self.comparison, "behavior_matches_baseline")
        tri = (None, False, True)
        for values in product((None, "m"), tri, tri, tri, tri, tri):
            model, *_, access, matches = values
            with self.subTest(values=values):
                report = assess_provider("fixture", **dict(zip(fields, values)))
                self.assertEqual((report["verdict"], report["verdict_at_time"]), ("INCONCLUSIVE", "INCONCLUSIVE"))
                self.assertNotIn("confirmed_fake", report)
                self.assertNotIn("identity_status", report)
                self.assertFalse(report["evidence_sufficient"])
                self.assertFalse(report["explicit_contradiction"])
                self.assertIs(report["risk_policy_triggered"], report["risk_level"] in ("high", "critical"))
                if report["risk_reason"] == "behavior_mismatch":
                    self.assertIsNotNone(model)
                    self.assertIs(access, True)
                    self.assertIs(matches, False)
                    self.assertEqual(report["report"]["policy"]["risk_reason"], "unreviewed_behavior_mismatch")
                if report["verification_status"] == "blocked":
                    self.assertEqual(report["risk_level"], "critical")
                projected = assess_experiment(report)
                for field in (*experiment(), "verdict_at_time"):
                    self.assertEqual(projected[field], report[field])
                    self.assertEqual(projected[field], report["report"][field])

    def test_access_restriction_can_trigger_risk_without_a_mismatch(self):
        facts = self.comparison | {"client_restricted": True, "behavior_matches_baseline": True}
        report = assess_provider("fixture", **facts)
        self.assertEqual(report["verdict"], "INCONCLUSIVE")
        self.assertFalse(report["explicit_contradiction"])
        self.assertTrue(report["risk_policy_triggered"])
        self.assertEqual(report["risk_reason"], "client_restricted")

    def test_policy_and_fingerprint_do_not_decide_the_experiment(self):
        facts = self.comparison | {"behavior_matches_baseline": True}
        base = assess_provider("fixture", **facts)
        self.assertEqual(base["verdict"], "INCONCLUSIVE")
        self.assertFalse(base["evidence_sufficient"])
        self.assertFalse(base["explicit_contradiction"])
        self.assertFalse(base["risk_policy_triggered"])
        for options in ({"policy": RiskPolicy(channel="B", blocked=True)},
                        {"system_fingerprint": "different"}):
            with self.subTest(options=options):
                report = assess_provider("fixture", **facts, **options)
                fields = (*experiment(), "verdict_at_time", "evidence_sufficient", "explicit_contradiction")
                for field in fields:
                    self.assertEqual(report[field], base[field])
                self.assertNotIn("confirmed_fake", report)
                self.assertNotIn("identity_status", report)
                self.assertFalse(report["risk_policy_triggered"])


class DecisiveArchiveEvidenceTests(unittest.TestCase):
    """Exercise the risk API directly, with real offline extraction and unchanged history."""

    def setUp(self):
        self.enterContext(patch.dict(os.environ, {}, clear=True))
        for name in ("socket", "create_connection", "getaddrinfo"):
            blocked = self.enterContext(patch("socket." + name, side_effect=AssertionError("offline test")))
            self.addCleanup(blocked.assert_not_called)

    @staticmethod
    def encode(value):
        return json.dumps(value, separators=(",", ":")).encode()

    @classmethod
    def token_record(cls, name, verdict):
        from relay_beacon import experiments_token as token

        falsified = verdict == "FALSIFIED"
        usage = {"input_tokens": 8, "output_tokens": 10, "total_tokens": 18,
                 "output_tokens_details": {"reasoning_tokens": 1},
                 "input_tokens_details": {"cached_tokens": 2}}
        if name == "context_window":
            return token.context_window(token.Exchange(
                b"{}", cls.encode({"context_window": 8192 if falsified else 4096}),
            ), declared_tokens=4096)
        if name == "consistency":
            return token.token_consistency(token.Exchange(
                b"{}", cls.encode({"usage": usage | {"total_tokens": 19 if falsified else 18}}),
            ))
        if name == "reasoning_ratio":
            return token.reasoning_ratio(token.Exchange(
                b'{"reasoning":{"effort":"high"}}', cls.encode({"usage": usage}),
            ), effort="high", min_ratio=0.2 if falsified else 0.05)
        if name == "cache_hit_rate":
            return token.cache_hit_rate(token.Exchange(b"{}", cls.encode({"usage": usage})),
                                        min_ratio=0.5 if falsified else 0.2)
        if name == "stream_usage_position":
            event = b'data: {"choices":[{}]' + (b"" if falsified else b',"usage":{"prompt_tokens":1}')
            return token.stream_usage_position(token.Exchange(
                b'{"stream":true,"stream_options":{"include_usage":true}}',
                event + b"}\n\ndata: [DONE]\n\n",
            ))
        if name == "billing_delta":
            return token.billing_delta(token.Exchange(b"{}", b'{"total_tokens":8}'),
                                       local={"requests": 1, "reported": 1, "total_tokens": 5},
                                       same_scope=True, tolerance_tokens=0 if falsified else 3)
        raise AssertionError(name)

    def assert_rejected(self, source):
        before = deepcopy(source)
        for operation in (assess_experiment, risk.experiment_for_archive):
            with self.subTest(entry=operation.__name__):
                try:
                    with self.assertRaises(ValueError) as caught:
                        operation(source)
                    self.assertIn(str(caught.exception), (*experiment(), "verdict_at_time"))
                finally:
                    self.assertEqual(source, before)

    def assert_cannot_promote(self, original):
        self.assertEqual(original["verdict"], "INCONCLUSIVE")
        before = deepcopy(original)
        self.assertEqual(risk.experiment_for_archive(original), original)
        for verdict, slot in product(("FALSIFIED", "NOT_FALSIFIED"), ("both", "current", "history")):
            source = original | {
                "verdict": verdict if slot != "history" else "INCONCLUSIVE",
                "verdict_at_time": verdict if slot != "current" else "INCONCLUSIVE",
            }
            with self.subTest(verdict=verdict, slot=slot):
                self.assert_rejected(source)
        self.assertEqual(original, before)

    def test_text_and_execution_shells_do_not_supply_token_measurements(self):
        source = self.token_record("consistency", "FALSIFIED").to_dict()
        for observed in (
            {"note": "arbitrary public text"}, {"executed": True},
            {"executed": True, "complete": True, "http_status": 200, "capture_format": "json"},
            {"executed": True, "complete": True, "http_status": 403},
        ):
            with self.subTest(observed=observed):
                self.assert_cannot_promote(source | {
                    "observed_result": observed, "verdict": "INCONCLUSIVE",
                    "verdict_at_time": "INCONCLUSIVE",
                })

    def test_real_denied_missing_usage_and_incomplete_captures_cannot_be_promoted(self):
        from relay_beacon import experiments_token as token
        from relay_beacon.experiment import Verdict, review

        body = self.encode({"usage": {"input_tokens": 8, "output_tokens": 10, "total_tokens": 19}})
        for sample in (
            token.Exchange(b"{}", b"{}"),
            token.Exchange(b"{}", b'{"error":{"code":"permission_denied"}}', status=403),
            token.Exchange(b"{}", body, complete=False),
            token.Exchange(b"{}", b""),
            token.Exchange(b"{}", b"{broken"),
            token.Exchange(b"{}", self.encode({"usage": {"input_tokens": 8, "total_tokens": 19}})),
            token.Exchange(b"{}", self.encode({"usage": {
                "input_tokens": 8, "output_tokens": True, "total_tokens": 19,
            }})),
        ):
            original = token.token_consistency(sample)
            with self.subTest(reason=original.observed_result.get("reason"),
                              output=original.observed_result.get("output_tokens")):
                self.assertEqual(original.request_hash, sha256(sample.request).hexdigest())
                self.assertEqual(original.response_hash, sha256(sample.response).hexdigest())
                self.assertEqual(review(original, token.RULES).verdict, Verdict.INCONCLUSIVE)
                self.assert_cannot_promote(original.to_dict())

    def test_missing_effort_scope_and_coverage_keep_the_original_inconclusive(self):
        from relay_beacon import experiments_token as token

        usage = self.encode({"usage": {"input_tokens": 8, "output_tokens": 10, "total_tokens": 18,
                                      "output_tokens_details": {"reasoning_tokens": 1}}})
        originals = (
            token.reasoning_ratio(token.Exchange(b"{}", usage), effort="high", min_ratio=0.2),
            token.billing_delta(token.Exchange(b"{}", b'{"total_tokens":8}'),
                                local={"requests": 2, "reported": 1, "total_tokens": 5}, same_scope=True),
            token.billing_delta(token.Exchange(b"{}", b'{"total_tokens":8}'),
                                local={"requests": 1, "reported": 1, "total_tokens": 5}, same_scope=None),
        )
        for original in originals:
            with self.subTest(experiment=original.experiment_id, conditions=dict(original.conditions)):
                self.assert_cannot_promote(original.to_dict())

    def test_not_sent_and_stopped_comparisons_cannot_supply_decisive_history(self):
        denied = self.encode({"error": {"code": "permission_denied"}})
        sender = Mock(return_value=(403, denied))
        stopped = consistency.run_consistency("chat", "sample", "temperature", 0, sender)
        sender.assert_called_once()
        self.assertTrue(stopped["observed_result"]["coverage_gaps"])
        self.assert_cannot_promote(stopped | {"verdict_at_time": stopped["verdict"]})
        for observed in ({"sent": False, "count": 2}, {"control_sent": True, "trial_sent": False, "count": 2},
                         {"samples": [{"transport": "no_transport", "count": 2}]}):
            source = experiment() | {"observed_result": observed, "verdict_at_time": "FALSIFIED"}
            with self.subTest(observed=observed):
                self.assert_rejected(source)

    def test_incomplete_capture_and_explicit_redaction_cannot_hide_behind_counts(self):
        from relay_beacon.experiment import _REDACTED_EVIDENCE

        for change in ({"observed_result": {"complete": False, "count": 2}},
                       {"limitations": [_REDACTED_EVIDENCE]}):
            with self.subTest(change=change):
                self.assert_rejected(experiment() | change | {"verdict_at_time": "FALSIFIED"})

    def test_all_token_claims_and_protocols_are_bound_to_the_recorded_rule(self):
        names = ("context_window", "consistency", "reasoning_ratio", "cache_hit_rate",
                 "stream_usage_position", "billing_delta")
        for name, verdict, field, slot in product(
            names, ("FALSIFIED", "NOT_FALSIFIED"), ("claim", "protocol"), ("both", "history"),
        ):
            original = self.token_record(name, verdict)
            self.assertEqual(original.verdict.value, verdict)
            source = original.to_dict()
            source[field] += " 改用另一个声明或规程。"
            if slot == "history":
                source["verdict"] = "INCONCLUSIVE"
            self.assertEqual({key for key in source if source[key] != original.to_dict()[key]},
                             {field} | ({"verdict"} if slot == "history" else set()))
            with self.subTest(experiment=name, verdict=verdict, field=field, slot=slot):
                self.assert_rejected(source)
                self.assertEqual(original.to_dict()[field], self.token_record(name, verdict).to_dict()[field])

    def test_changed_token_conditions_cannot_keep_the_opposite_decisive_verdict(self):
        from relay_beacon import experiments_token as token
        from relay_beacon.experiment import RuleEvidence

        for name, verdict, slot in product(
            ("context_window", "reasoning_ratio", "cache_hit_rate", "billing_delta"),
            ("FALSIFIED", "NOT_FALSIFIED"), ("both", "history"),
        ):
            original = self.token_record(name, verdict)
            source = original.to_dict()
            if name == "context_window":
                source["conditions"]["declared_tokens"] = 8192
            else:
                opposite = "NOT_FALSIFIED" if verdict == "FALSIFIED" else "FALSIFIED"
                source["conditions"] = self.token_record(name, opposite).to_dict()["conditions"]
            evidence = RuleEvidence(source["protocol"], source["conditions"], source["request_hash"],
                                    source["response_hash"], source["observed_result"], claim=source["claim"])
            supported = token.RULES[original.experiment_id, original.rule_version](evidence)
            self.assertNotEqual(supported.value, verdict)
            self.assertIn(supported.value, ("FALSIFIED", "NOT_FALSIFIED"))
            self.assertEqual({key for key in source if source[key] != original.to_dict()[key]}, {"conditions"})
            if slot == "history":
                source["verdict"] = "INCONCLUSIVE"
            with self.subTest(experiment=name, verdict=verdict, slot=slot):
                self.assert_rejected(source)

    def test_missing_extra_or_unknown_token_criteria_cannot_inherit_a_decision(self):
        for name in ("consistency", "stream_usage_position"):
            for change in ({"conditions": {"another_criterion": 1}}, {"rule_version": "unavailable.9"}):
                with self.subTest(experiment=name, change=change):
                    self.assert_rejected(self.token_record(name, "FALSIFIED").to_dict() | change)
        source = self.token_record("context_window", "FALSIFIED").to_dict()
        for conditions in ({}, {"declared_tokens": True}, {"declared_tokens": 0},
                           {"declared_tokens": 4096, "another_criterion": 1}):
            with self.subTest(conditions=conditions):
                self.assert_rejected(source | {"conditions": conditions})

    def test_supported_token_versions_preserve_valid_decisions_and_history(self):
        from relay_beacon import experiments_token as token
        from relay_beacon.experiment import RuleEvidence

        fields = set(experiment()) | {"verdict_at_time"}
        for name, verdict, version in product(
            ("context_window", "consistency", "reasoning_ratio", "cache_hit_rate",
             "stream_usage_position", "billing_delta"),
            ("FALSIFIED", "NOT_FALSIFIED"), ("1", "2", token.RULE_VERSION),
        ):
            source = self.token_record(name, verdict).to_dict()
            source["rule_version"] = version
            if version != token.RULE_VERSION:
                source["protocol"] = token._EXPERIMENTS[source["experiment_id"]][1]
            evidence = RuleEvidence(source["protocol"], source["conditions"], source["request_hash"],
                                    source["response_hash"], source["observed_result"], claim=source["claim"])
            self.assertEqual(token.RULES[source["experiment_id"], version](evidence).value, verdict)
            for current in (verdict, "INCONCLUSIVE"):
                row = source | {"verdict": current}
                before = deepcopy(row)
                with self.subTest(experiment=name, verdict=verdict, version=version, current=current):
                    projected = assess_experiment(row)
                    self.assertEqual(risk.experiment_for_archive(projected), before)
                    self.assertEqual(risk.experiment_for_archive(row), before)
                    self.assertEqual(set(risk.experiment_for_archive(row)), fields)
                    self.assertEqual((projected["verdict"], projected["verdict_at_time"]), (current, verdict))
                    self.assertEqual(row, before)

    def other_protocol_records(self):
        from relay_beacon import experiments_catalog as catalog
        from relay_beacon import experiments_params_sse as params
        from relay_beacon import experiments_protocol as protocol

        reply = RiskProducerIntegrationTests.reply
        stamp = "2026-12-30T00:00:00+00:00"
        for verdict in ("FALSIFIED", "NOT_FALSIFIED"):
            falsified = verdict == "FALSIFIED"
            responses = reply("responses", "OK") | {"id": "response-m2"}
            responses["output"][0].update(id="message-m2", status="completed")
            row = protocol.run_experiment(
                experiment_id="risk-m2-responses", endpoint="https://relay.invalid/v1",
                model="alias", api_key_env="M2_ARCHIVE_API_KEY", client_profile="offline-m2",
                transport=Mock(return_value=(200, b"{}" if falsified else self.encode(responses))),
            )
            yield "responses", verdict, row, {"model": "another-alias"}
            failure = self.encode({"error": {"code": "model_not_found"}})
            transport = Mock(side_effect=[
                (200, self.encode({"data": [{"id": "alias"}]})),
                (404, failure) if falsified else (200, self.encode(reply("chat", "OK"))),
            ])
            with patch.dict(os.environ, {"M2_ARCHIVE_API_KEY": "m2.synthetic.offline.credential"}):
                row = catalog.run_catalog_experiment(
                    "https://relay.invalid/v1", "alias", api_key_env="M2_ARCHIVE_API_KEY",
                    transport=transport, protocol=catalog.DISTINCT_ERRORS_PROTOCOL,
                    access_scope="offline-project",
                )
            yield "catalog", verdict, row, {"interface": "responses"}
            failure = self.encode({"error": {"code": "unsupported_parameter", "param": "temperature"}})
            row = params.evaluate_parameter(
                experiment_id="risk-m2-parameter", timestamp=stamp,
                preset=params.ParameterPreset("temperature", "accepts_valid", None, "0"),
                control=params.ParameterSample(
                    b'{"model":"alias"}', 200, self.encode(reply("chat", "OK")), True,
                ),
                trial=params.ParameterSample(
                    b'{"model":"alias","temperature":0}', 400 if falsified else 200,
                    failure if falsified else self.encode(reply("chat", "OK")), True,
                ),
            )
            yield "parameter", verdict, row, {"trial_value": "1"}
            body = (b'data: {"object":"chat.completion.chunk",'
                    b'"choices":[{"index":0,"delta":{"content":"OK"}}]}\n\n')
            row = params.evaluate_sse(
                experiment_id="risk-m2-sse", timestamp=stamp, profile="chat_completions",
                request_body=b'{"model":"alias","stream":true}',
                sample=params.SSESample(
                    200, "text/event-stream", body + (b"" if falsified else b"data: [DONE]\n\n"), "complete",
                ),
            )
            yield "sse", verdict, row, {"include_usage": True}
            replies = []
            for number in range(4):
                model = "other-alias" if falsified and number >= 2 else "alias"
                replies.extend([
                    (200, self.encode(reply("chat", "OK", model=model))),
                    (200, self.encode(reply("chat", "OK", model=model))),
                    (400, self.encode({"error": {"code": "invalid_request"}})),
                ])
            row = consistency.run_consistency("chat", "alias", "temperature", 0, Mock(side_effect=replies))
            yield "consistency", verdict, row, {"rounds": 5}

    def test_other_installed_protocols_bind_claim_procedure_and_conditions(self):
        for name, verdict, row, conditions in self.other_protocol_records():
            self.assertEqual(row["verdict"], verdict)
            original = row | {"verdict_at_time": verdict}
            self.assertEqual(risk.experiment_for_archive(row), original)
            for field, value in (
                ("claim", row["claim"] + " 改用另一条声明。"),
                ("protocol", "a different procedure"),
                ("conditions", row["conditions"] | conditions),
            ):
                for slot in ("both", "history"):
                    changed = original | {field: value}
                    if slot == "history":
                        changed["verdict"] = "INCONCLUSIVE"
                    with self.subTest(protocol=name, verdict=verdict, field=field, slot=slot):
                        self.assert_rejected(changed)
            self.assertEqual(row | {"verdict_at_time": verdict}, original)

    def test_other_installed_protocols_keep_supported_decisive_history(self):
        for name, verdict, row, _ in self.other_protocol_records():
            self.assertEqual(row["verdict"], verdict, name)
            for current in (verdict, "INCONCLUSIVE"):
                source = row | {"verdict": current, "verdict_at_time": verdict}
                before = deepcopy(source)
                with self.subTest(protocol=name, verdict=verdict, current=current):
                    projected = assess_experiment(source)
                    self.assertEqual(risk.experiment_for_archive(projected), source)
                    self.assertEqual(risk.experiment_for_archive(source), source)
                    self.assertEqual(set(risk.experiment_for_archive(source)), set(experiment()) | {"verdict_at_time"})
                    self.assertEqual(projected["verdict"], current)
                    self.assertEqual(projected["verdict_at_time"], verdict)
                    self.assertEqual(source, before)

    def test_rule_binding_uses_the_recorded_token_version(self):
        from relay_beacon import experiments_token as token
        from relay_beacon.experiment import RuleEvidence, Verdict

        source = token.billing_delta(
            token.Exchange(b"{}", b'{"total_tokens":8}'),
            local={"requests": 1, "reported": 1, "total_tokens": 5},
            same_scope=True, tolerance_tokens=2**128 - 1,
        ).to_dict()
        self.assertEqual(source["verdict"], "INCONCLUSIVE")
        source.update(
            protocol=token._EXPERIMENTS[source["experiment_id"]][1], rule_version="1",
            verdict="NOT_FALSIFIED", verdict_at_time="NOT_FALSIFIED",
        )
        evidence = RuleEvidence(
            source["protocol"], source["conditions"], source["request_hash"], source["response_hash"],
            source["observed_result"], claim=source["claim"],
        )
        self.assertEqual(token.RULES[source["experiment_id"], "1"](evidence), Verdict.NOT_FALSIFIED)
        for current in ("NOT_FALSIFIED", "INCONCLUSIVE"):
            with self.subTest(version="1", current=current):
                original = source | {"verdict": current}
                self.assertEqual(risk.experiment_for_archive(original), original)
        for version in ("2", token.RULE_VERSION):
            with self.subTest(version=version):
                protocol = token._PROTOCOLS[source["experiment_id"]] if version == token.RULE_VERSION else source["protocol"]
                self.assert_rejected(source | {"rule_version": version, "protocol": protocol})

    def test_opposite_decisive_token_histories_are_rejected_without_rewriting(self):
        for name, verdict in product(
            ("context_window", "consistency", "reasoning_ratio", "cache_hit_rate",
             "stream_usage_position", "billing_delta"), ("FALSIFIED", "NOT_FALSIFIED"),
        ):
            original = self.token_record(name, verdict).to_dict()
            opposite = "NOT_FALSIFIED" if verdict == "FALSIFIED" else "FALSIFIED"
            for field in ("verdict", "verdict_at_time"):
                with self.subTest(experiment=name, supported=verdict, changed=field):
                    self.assert_rejected(original | {field: opposite})

    def test_custom_finite_status_and_zero_count_claims_remain_archivable(self):
        from relay_beacon import experiments_protocol as protocol
        from relay_beacon.experiment import Verdict

        missing_spec = "^决定性原报告缺少支持声明、规程及判据的固定规范$"
        for field, expected, actual, claim in (
            ("count", 1, 0, "这份合成材料中的结果数量为一。"),
            ("http_status", 200, 403, "这份合成材料中记录的 HTTP 状态为 200。"),
        ):
            arguments = dict(
                claim=claim, experiment_id="custom_finite_measurement", protocol="compare_one_measurement",
                conditions={field: expected}, observed_result={field: actual},
                request_hash=sha256(self.encode({field: expected})).hexdigest(),
                response_hash=sha256(self.encode({field: actual})).hexdigest(),
                limitations=["仅比较离线合成材料中的一个测量，不代表真实网络采集。"], rule_version="1",
                timestamp="2026-12-30T00:00:00Z",
            )
            source = arguments | {"verdict": "FALSIFIED", "verdict_at_time": "FALSIFIED"}
            before = deepcopy(source)
            rule = Mock(side_effect=lambda evidence: (
                Verdict.NOT_FALSIFIED if evidence.observed_result[field] == evidence.conditions[field]
                else Verdict.FALSIFIED
            ))
            for entry, rebuild in (
                ("run", lambda: ExperimentRecord.from_run(rule=rule, **arguments)),
                ("constructor", lambda: ExperimentRecord(**source)),
                ("json", lambda: ExperimentRecord.from_json(json.dumps(source))),
            ):
                with self.subTest(field=field, actual=actual, entry=entry):
                    with self.assertRaisesRegex(ValueError, missing_spec):
                        rebuild()
                    self.assertEqual(source, before)
            rule.assert_called_once()
            self.assertEqual(rule.call_args.args[0].conditions, source["conditions"])
            self.assertEqual(rule.call_args.args[0].observed_result, source["observed_result"])
            self.assert_rejected(source)
            self.assertEqual(source, before)

        trusted_envs = {"M2_ARCHIVE_API_KEY"}
        transport = Mock(return_value=(403, self.encode({"error": {"code": "client_not_allowed"}})))
        refused = protocol.run_experiment(
            experiment_id="risk-m2-client-refusal", endpoint="https://relay.invalid/v1",
            model="alias", api_key_env="M2_ARCHIVE_API_KEY", client_profile="offline-m2",
            transport=transport,
        )
        transport.assert_called_once()
        for field, actual, original in (
            ("input_tokens", 0, fixed_token_record()),
            ("http_status", 403, ExperimentRecord(**refused, trusted_envs=trusted_envs)),
        ):
            source = original.to_dict()
            before = deepcopy(source)
            with self.subTest(field=field, actual=actual):
                self.assertEqual(original.verdict, Verdict.FALSIFIED)
                self.assertEqual(source["observed_result"][field], actual)
                self.assertEqual(ExperimentRecord.from_json(
                    json.dumps(source), trusted_envs=trusted_envs,
                ).to_dict(), source)
                self.assertEqual(risk.experiment_for_archive(source), source)
                self.assertEqual(source, before)

    def test_token_binding_is_independent_of_replaced_or_removed_review_rules(self):
        from relay_beacon import experiments_token as token
        from relay_beacon.experiment import Verdict, review

        for name, verdict, available in product(
            ("context_window", "consistency", "reasoning_ratio", "cache_hit_rate",
             "stream_usage_position", "billing_delta"),
            ("FALSIFIED", "NOT_FALSIFIED"), (True, False),
        ):
            original = self.token_record(name, verdict)
            before = original.to_json()
            opposite = Verdict.NOT_FALSIFIED if verdict == "FALSIFIED" else Verdict.FALSIFIED
            rule = Mock(return_value=opposite)
            replacement = {(original.experiment_id, original.rule_version): rule} if available else {}
            with self.subTest(experiment=name, verdict=verdict, review_available=available), \
                    patch.dict(token.RULES, replacement, clear=True):
                for current in (verdict, "INCONCLUSIVE"):
                    source = original.to_dict() | {"verdict": current}
                    self.assertEqual(risk.experiment_for_archive(source), source)
                    self.assertEqual(risk.experiment_for_archive(assess_experiment(source)), source)
                    self.assert_rejected(source | {"claim": source["claim"] + " 改用另一条声明。"})
                rule.assert_not_called()
                if available:
                    self.assertEqual(review(original, token.RULES).verdict, Verdict.INCONCLUSIVE)
                    rule.assert_called_once()
                else:
                    with self.assertRaises(KeyError):
                        review(original, token.RULES)
            self.assertEqual(original.to_json(), before)


class ImportedDecisionBindingTests(unittest.TestCase):
    """A new object or JSON document cannot authorize an unsupported decision."""

    def setUp(self):
        self.enterContext(patch.dict(os.environ, {}, clear=True))
        for name in ("socket", "create_connection", "getaddrinfo"):
            blocked = self.enterContext(patch("socket." + name, side_effect=AssertionError("offline test")))
            self.addCleanup(blocked.assert_not_called)

    @staticmethod
    def custom_record(verdict="FALSIFIED"):
        conditions = {"expected_count": 1}
        observed = {"count": 2 if verdict == "FALSIFIED" else 1}
        encode = DecisiveArchiveEvidenceTests.encode
        return {
            "claim": "本次离线材料只包含一个结果。",
            "experiment_id": "offline_custom_count",
            "protocol": "offline_custom_measurement",
            "conditions": conditions,
            "request_hash": sha256(encode(conditions)).hexdigest(),
            "response_hash": sha256(encode(observed)).hexdigest(),
            "observed_result": observed,
            "verdict": verdict,
            "limitations": ["仅检查所载离线材料，不证明模型身份。"],
            "timestamp": "2026-12-30T00:00:00Z",
            "rule_version": "1",
            "verdict_at_time": verdict,
        }

    def assert_rejected(self, source):
        before = deepcopy(source)
        for operation in (assess_experiment, risk.experiment_for_archive):
            with self.subTest(entry=operation.__name__):
                try:
                    with self.assertRaises(ValueError) as caught:
                        operation(source)
                    self.assertIn(str(caught.exception), (*experiment(), "verdict_at_time"))
                finally:
                    self.assertEqual(source, before)

    @staticmethod
    def reconstruction_entries():
        return (
            ("mapping", lambda source: deepcopy(source)),
            ("constructor", lambda source: ExperimentRecord(
                **source, trusted_envs={"M2_ARCHIVE_API_KEY"},
            ).to_dict()),
            ("json", lambda source: ExperimentRecord.from_json(
                json.dumps(source), trusted_envs={"M2_ARCHIVE_API_KEY"},
            ).to_dict()),
        )

    def assert_reconstructions_rejected(self, source):
        before = deepcopy(source)
        for entry, rebuild in self.reconstruction_entries():
            with self.subTest(reconstruction=entry):
                try:
                    restored = rebuild(source)
                except ValueError:
                    # The core may already reject a changed original; the mapping
                    # entry still exercises both risk boundaries independently.
                    continue
                finally:
                    self.assertEqual(source, before)
                self.assertEqual(restored, before)
                self.assert_rejected(restored)

    def test_unknown_decisions_require_a_fixed_rule_for_current_and_history(self):
        states = ("FALSIFIED", "NOT_FALSIFIED", "INCONCLUSIVE", "NOT_RUN")
        for current, history in product(states, repeat=2):
            if current not in states[:2] and history not in states[:2]:
                continue
            with self.subTest(current=current, history=history):
                source = self.custom_record() | {"verdict": current, "verdict_at_time": history}
                self.assert_rejected(source)

    def test_fresh_constructor_and_json_cannot_inherit_a_rebound_custom_decision(self):
        for verdict in ("FALSIFIED", "NOT_FALSIFIED"):
            original = self.custom_record(verdict)
            try:
                original = ExperimentRecord(**original).to_dict()
            except ValueError:
                pass
            before = deepcopy(original)
            changes = (
                {"claim": "本次离线材料没有结果。"},
                {"protocol": "another_offline_custom_measurement"},
                {"conditions": {"expected_count": 2}},
                {"claim": "本次离线材料有两个结果。", "conditions": {"expected_count": 2}},
            )
            for change in changes:
                source = original | change
                self.assertEqual({field for field in source if source[field] != original[field]}, set(change))
                with self.subTest(verdict=verdict, changed=tuple(change)):
                    self.assert_reconstructions_rejected(source)
                self.assertEqual(original, before)

    def test_a_local_custom_callable_does_not_supply_an_import_rule(self):
        from relay_beacon.experiment import Verdict

        source = self.custom_record()
        before = deepcopy(source)
        rule = Mock(return_value=Verdict.FALSIFIED)
        try:
            original = ExperimentRecord.from_run(
                **{field: value for field, value in source.items()
                   if field not in ("verdict", "verdict_at_time")},
                rule=rule,
            )
        except ValueError:
            pass
        else:
            rule.assert_called_once()
            self.assertEqual(original.to_dict(), source)
            self.assert_reconstructions_rejected(original.to_dict())
        self.assert_rejected(source)
        self.assertEqual(source, before)

    def test_private_digest_and_cached_risk_flags_do_not_authorize_custom_decisions(self):
        source = self.custom_record()
        for additions in (
            {"_binding": "a" * 64},
            {"evidence_sufficient": True, "explicit_contradiction": True,
             "risk_level": "high", "risk_reason": "claim_contradiction"},
            {"conditions": source["conditions"] | {"binding_digest": "a" * 64}},
        ):
            with self.subTest(fields=tuple(additions)):
                self.assert_rejected(source | additions)

    def test_custom_protocol_objects_and_unknown_versions_cannot_supply_a_binding(self):
        for procedure, version in product(
            ("offline_custom_measurement", {"procedure": "offline_custom_measurement", "revision": 1}),
            ("1", "2", "3", "unavailable.9"),
        ):
            with self.subTest(protocol=procedure, version=version):
                self.assert_reconstructions_rejected(self.custom_record() | {
                    "protocol": procedure, "rule_version": version,
                })

    def test_custom_nondecisive_current_and_history_keep_exact_exchange_fields(self):
        for current, history in product(("INCONCLUSIVE", "NOT_RUN"), repeat=2):
            source = self.custom_record(current) | {
                "verdict_at_time": history,
                "protocol": {"procedure": "offline_custom_measurement", "revision": 1},
                "conditions": {"expected_count": 0, "enabled": False},
                "observed_result": {"count": 0, "present": False},
            }
            if "NOT_RUN" in (current, history):
                legacy = deepcopy(source)
                before = deepcopy(legacy)
                # The same saved exchange cannot be an unexecuted original.
                original = legacy | {"verdict": "NOT_RUN", "verdict_at_time": "NOT_RUN"}
                for name, entry in (
                    ("constructor", lambda row: ExperimentRecord(**row)),
                    ("json", lambda row: ExperimentRecord.from_json(json.dumps(row))),
                ):
                    with self.subTest(current=current, history=history, legacy_core=name):
                        with self.assertRaisesRegex(ValueError, "^未执行实验不能带本次收发的正文摘要$"):
                            entry(original)
                        self.assertEqual(original, legacy | {
                            "verdict": "NOT_RUN", "verdict_at_time": "NOT_RUN",
                        })
                for name, entry in (
                    ("risk_assess", assess_experiment),
                    ("risk_archive", risk.experiment_for_archive),
                    ("report_json", lambda row: report.export_json([row])),
                    ("report_text", report.render_text),
                    ("report_html", report.render_html),
                    ("report_summary", lambda row: report.render_summary_html([row])),
                ):
                    with self.subTest(current=current, history=history, legacy_entry=name):
                        with self.assertRaises(ValueError):
                            entry(legacy)
                        self.assertEqual(legacy, before)
                self.assertEqual(legacy, before)
                # A separate None sample supplies the new control's execution facts.
                unexecuted = fixed_token_record("NOT_RUN").to_dict()
                source = source | {name: unexecuted[name] for name in ("request_hash", "response_hash")}
                source["observed_result"] = source["observed_result"] | unexecuted["observed_result"]
                self.assertEqual({field for field in source if source[field] != legacy[field]},
                                 {"request_hash", "response_hash", "observed_result"})
                self.assertIs(source["observed_result"]["executed"], False)
            before = deepcopy(source)
            with self.subTest(current=current, history=history):
                projected = assess_experiment(source)
                archived = risk.experiment_for_archive(projected)
                self.assertEqual(archived, source)
                self.assertEqual(set(archived), set(experiment()) | {"verdict_at_time"})
                self.assertIs(projected["evidence_sufficient"], False)
                self.assertIs(projected["explicit_contradiction"], False)
                self.assertEqual((projected["verdict"], projected["verdict_at_time"]), (current, history))
                self.assertEqual(risk.experiment_for_archive(json.loads(json.dumps(archived))), source)
                self.assertEqual(source, before)

    def test_relabelled_producers_cannot_fall_back_to_custom_decisive_archival(self):
        fixtures = DecisiveArchiveEvidenceTests()
        records = [fixtures.token_record(name, verdict).to_dict()
                   for name, verdict in product(
                       ("context_window", "consistency", "reasoning_ratio", "cache_hit_rate",
                        "stream_usage_position", "billing_delta"), ("FALSIFIED", "NOT_FALSIFIED"),
                   )]
        records.extend(row for _, _, row, _ in fixtures.other_protocol_records())
        for original in records:
            source = original | {"verdict_at_time": original["verdict"]}
            for change in (
                {"experiment_id": "offline_custom_count"},
                {"experiment_id": "offline_custom_count", "protocol": "offline_custom_measurement",
                 "rule_version": "unavailable.9"},
            ):
                changed = source | change
                # Producers with caller-selected identifiers still have their
                # own fixed protocol checks. Relabelling all identifiers must fail.
                if len(change) == 1 and original["experiment_id"] != "cross_request_consistency" \
                        and not original["experiment_id"].startswith("token."):
                    continue
                with self.subTest(producer=original["experiment_id"], changed=tuple(change)):
                    self.assert_rejected(changed)

    def test_review_registry_cannot_install_a_custom_archival_rule(self):
        from relay_beacon import experiments_token as token
        from relay_beacon.experiment import Verdict

        source = self.custom_record()
        rule = Mock(return_value=Verdict.FALSIFIED)
        with patch.dict(token.RULES, {(source["experiment_id"], source["rule_version"]): rule}, clear=True):
            self.assert_rejected(source)
            rule.assert_not_called()

    def test_fixed_token_collectors_survive_fresh_json_without_a_private_digest(self):
        fixtures = DecisiveArchiveEvidenceTests()
        for name, verdict in product(
            ("context_window", "consistency", "reasoning_ratio", "cache_hit_rate",
             "stream_usage_position", "billing_delta"), ("FALSIFIED", "NOT_FALSIFIED"),
        ):
            original = fixtures.token_record(name, verdict)
            before = original.to_dict()
            self.assertNotIn("_binding", before)
            for entry, rebuild in self.reconstruction_entries():
                with self.subTest(producer=name, verdict=verdict, reconstruction=entry):
                    source = rebuild(before)
                    self.assertEqual(source, before)
                    self.assertEqual(risk.experiment_for_archive(source), before)
                    self.assertEqual(risk.experiment_for_archive(assess_experiment(source)), before)
                    self.assertEqual(original.to_dict(), before)

    def test_non_token_fresh_objects_cannot_authorize_changed_claims_or_criteria(self):
        fixtures = DecisiveArchiveEvidenceTests()
        for name, verdict, row, conditions in fixtures.other_protocol_records():
            original = row | {"verdict_at_time": verdict}
            before = deepcopy(original)
            for change in (
                {"claim": "本次离线材料没有结果。"},
                {"protocol": "offline_custom_measurement"},
                {"conditions": row["conditions"] | conditions},
            ):
                for current in (verdict, "INCONCLUSIVE"):
                    source = original | change | {"verdict": current}
                    with self.subTest(producer=name, verdict=verdict, current=current, changed=tuple(change)):
                        self.assert_reconstructions_rejected(source)
            self.assertEqual(original, before)

    def test_fixed_non_token_collectors_survive_fresh_constructor_and_json(self):
        fixtures = DecisiveArchiveEvidenceTests()
        for name, verdict, row, _ in fixtures.other_protocol_records():
            original = row | {"verdict_at_time": verdict}
            before = deepcopy(original)
            self.assertEqual(row["verdict"], verdict)
            for entry, rebuild in self.reconstruction_entries():
                with self.subTest(producer=name, verdict=verdict, reconstruction=entry):
                    restored = rebuild(original)
                    self.assertEqual(restored, before)
                    self.assertEqual(risk.experiment_for_archive(restored), before)
                    self.assertEqual(risk.experiment_for_archive(assess_experiment(restored)), before)
                    self.assertEqual(original, before)

    def test_known_identifiers_alone_cannot_authorize_a_custom_decision(self):
        from relay_beacon import experiments_catalog as catalog
        from relay_beacon import experiments_params_sse as params
        from relay_beacon import experiments_protocol as protocol
        from relay_beacon import experiments_token as token

        source = self.custom_record()
        for change in (
            {"experiment_id": "token.context_window"},
            {"experiment_id": "token.unavailable"},
            {"experiment_id": "cross_request_consistency"},
            {"experiment_id": "random_challenge.math"},
            {"protocol": protocol.PROTOCOL},
            {"rule_version": protocol.RULE_VERSION},
            {"protocol": catalog.CATALOG_PROTOCOL},
            {"rule_version": catalog.RULE_VERSION},
            {"protocol": "parameter-json"},
            {"protocol": "sse-chat_completions"},
            {"rule_version": params.RULE_VERSION},
            {"protocol": reconcile.PROTOCOL},
            {"rule_version": reconcile.RULE_VERSION},
            {"claim": token._EXPERIMENTS["token.context_window"][0]},
        ):
            for current in ("FALSIFIED", "INCONCLUSIVE"):
                with self.subTest(changed=tuple(change), value=tuple(change.values()), current=current):
                    self.assert_rejected(source | change | {"verdict": current})

    def test_rebound_custom_decisions_are_rejected_in_a_fresh_process(self):
        script = r'''
import json
import sys
from copy import deepcopy

def offline(event, args):
    if event.startswith("socket."):
        raise AssertionError("offline test")
sys.addaudithook(offline)
from relay_beacon.experiment import ExperimentRecord
assert "relay_manager.risk" not in sys.modules
original = json.load(sys.stdin)
before = deepcopy(original)
assert "_binding" not in original
missing_spec = "决定性原报告缺少支持声明、规程及判据的固定规范"
core_rejected = 0
for entry in (lambda: ExperimentRecord(**original),
              lambda: ExperimentRecord.from_json(json.dumps(original))):
    try:
        entry()
    except ValueError as error:
        assert str(error) == missing_spec
        core_rejected += 1
    else:
        raise AssertionError("unknown original decision escaped")
    assert original == before
changes = (
    {"claim": "本次离线材料没有结果。"},
    {"protocol": "another_offline_custom_measurement"},
    {"conditions": {"expected_count": 2}},
    {"claim": "本次离线材料有两个结果。", "conditions": {"expected_count": 2}},
)
rebuilt = rejected = 0
for change in changes:
    changed = original | change
    assert {field for field in changed if changed[field] != original[field]} == set(change)
    for entry, restored in (
        (lambda source: ExperimentRecord(**source), deepcopy(changed)),
        (lambda source: ExperimentRecord.from_json(json.dumps(source)), json.loads(json.dumps(changed))),
    ):
        assert restored == changed
        snapshot = deepcopy(restored)
        try:
            entry(restored)
        except ValueError as error:
            assert str(error) == missing_spec
            core_rejected += 1
        else:
            raise AssertionError("rebound core decision escaped")
        assert restored == snapshot
        rebuilt += 1
        from relay_manager import risk
        for current in (original["verdict"], "INCONCLUSIVE", "NOT_RUN"):
            source = restored | {"verdict": current}
            snapshot = deepcopy(source)
            for boundary in (risk.assess_experiment, risk.experiment_for_archive):
                try:
                    boundary(source)
                except ValueError as error:
                    expected = "request_hash" if current == "NOT_RUN" else "protocol"
                    assert str(error) == expected
                    rejected += 1
                else:
                    raise AssertionError("rebound decision escaped " + boundary.__name__)
                assert source == snapshot
        assert original == before
print(json.dumps({"rebuilt": rebuilt, "rejected": rejected, "core_rejected": core_rejected}))
'''
        for verdict in ("FALSIFIED", "NOT_FALSIFIED"):
            original = self.custom_record(verdict)
            source = deepcopy(original)
            before = deepcopy(source)
            with self.subTest(verdict=verdict):
                completed = subprocess.run(
                    [sys.executable, "-B", "-S", "-c", script],
                    cwd=Path(__file__).resolve().parents[1],
                    env={"PYTHONIOENCODING": "utf-8"}, input=json.dumps(source),
                    capture_output=True, text=True, timeout=60,
                )
                self.assertEqual(completed.returncode, 0, completed.stderr)
                self.assertEqual(json.loads(completed.stdout), {"rebuilt": 8, "rejected": 48, "core_rejected": 10})
                self.assertEqual(completed.stderr, "")
                self.assertEqual(original, before)
                self.assertEqual(source, before)

    def test_fixed_collector_decisions_round_trip_in_a_fresh_process(self):
        fixtures = DecisiveArchiveEvidenceTests()
        sources = [
            fixtures.token_record(name, verdict).to_dict()
            for name, verdict in product(
                ("context_window", "consistency", "reasoning_ratio", "cache_hit_rate",
                 "stream_usage_position", "billing_delta"), ("FALSIFIED", "NOT_FALSIFIED"),
            )
        ]
        sources.extend(row | {"verdict_at_time": verdict}
                       for _, verdict, row, _ in fixtures.other_protocol_records())
        before = deepcopy(sources)
        script = r'''
import json
import sys
from copy import deepcopy

def offline(event, args):
    if event.startswith("socket."):
        raise AssertionError("offline test")
sys.addaudithook(offline)
from relay_beacon.experiment import ExperimentRecord
assert "relay_manager.risk" not in sys.modules
sources = json.load(sys.stdin)
before = deepcopy(sources)
checked = 0
for source in sources:
    assert "_binding" not in source
    for entry in (lambda: ExperimentRecord(**source, trusted_envs={"M2_ARCHIVE_API_KEY"}),
                  lambda: ExperimentRecord.from_json(
                      json.dumps(source), trusted_envs={"M2_ARCHIVE_API_KEY"})):
        restored = entry().to_dict()
        assert restored == source
        from relay_manager import risk
        assert risk.experiment_for_archive(restored) == source
        assert risk.experiment_for_archive(risk.assess_experiment(restored)) == source
        checked += 1
assert sources == before
print(json.dumps({"checked": checked}))
'''
        completed = subprocess.run(
            [sys.executable, "-B", "-S", "-c", script],
            cwd=Path(__file__).resolve().parents[1],
            env={"PYTHONIOENCODING": "utf-8"}, input=json.dumps(sources),
            capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(json.loads(completed.stdout), {"checked": 44})
        self.assertEqual(completed.stderr, "")
        self.assertEqual(sources, before)


class RiskRequestCaptureTests(unittest.TestCase):
    def test_response_only_token_measurements_keep_current_and_historical_decisions(self):
        from relay_beacon import experiments_token as token

        for verdict in ("FALSIFIED", "NOT_FALSIFIED"):
            falsified = verdict == "FALSIFIED"
            records = (
                token.context_window(
                    token.Exchange(None, b'{"context_window":8192}'),
                    declared_tokens=4096 if falsified else 8192,
                ),
                token.token_consistency(token.Exchange(
                    None, json.dumps({"usage": {
                        "input_tokens": 0, "output_tokens": 0, "total_tokens": int(falsified),
                    }}).encode(),
                )),
                token.cache_hit_rate(
                    token.Exchange(None, b'{"usage":{"input_tokens":8,"input_tokens_details":{"cached_tokens":2}}}'),
                    min_ratio=0.5 if falsified else 0.2,
                ),
                token.billing_delta(
                    token.Exchange(None, b'{"total_tokens":8}'),
                    local={"requests": 1, "reported": 1, "total_tokens": 5},
                    same_scope=True, tolerance_tokens=0 if falsified else 3,
                ),
            )
            for original, current, version in product(records, (verdict, "INCONCLUSIVE"), ("1", "2", token.RULE_VERSION)):
                self.assertEqual(original.verdict.value, verdict)
                self.assertIsNone(original.request_hash)
                row = original.to_dict() | {"verdict": current, "rule_version": version}
                if version != token.RULE_VERSION:
                    row["protocol"] = token._EXPERIMENTS[row["experiment_id"]][1]
                before = deepcopy(row)
                with self.subTest(experiment=row["experiment_id"], current=current, version=version):
                    projected = risk.assess_experiment(row)
                    self.assertEqual(risk.experiment_for_archive(row), row)
                    self.assertEqual(risk.experiment_for_archive(projected), row)
                    self.assertIsNone(projected["request_hash"])
                    self.assertEqual(projected["verdict_at_time"], verdict)
                    self.assertEqual(row, before)

    def test_request_dependent_token_decisions_reject_missing_or_empty_requests(self):
        from relay_beacon import experiments_token as token

        fixtures = DecisiveArchiveEvidenceTests()
        for name, verdict, digest, current, version in product(
            ("reasoning_ratio", "stream_usage_position"), ("FALSIFIED", "NOT_FALSIFIED"),
            (None, sha256(b"").hexdigest()), ("decisive", "INCONCLUSIVE"), ("1", "2", token.RULE_VERSION),
        ):
            original = fixtures.token_record(name, verdict).to_dict()
            row = original | {
                "request_hash": digest, "verdict": verdict if current == "decisive" else current,
                "rule_version": version,
            }
            if version != token.RULE_VERSION:
                row["protocol"] = token._EXPERIMENTS[row["experiment_id"]][1]
            before = deepcopy(row)
            for entry in (risk.assess_experiment, risk.experiment_for_archive):
                with self.subTest(experiment=name, verdict=verdict, request=digest,
                                  current=current, version=version, entry=entry.__name__):
                    with self.assertRaisesRegex(ValueError, "^request_hash$"):
                        entry(row)
                    self.assertEqual(row, before)

    def test_missing_request_does_not_promote_or_erase_an_inconclusive_measurement(self):
        for name, digest in product(("reasoning_ratio", "stream_usage_position"),
                                    (None, sha256(b"").hexdigest())):
            row = DecisiveArchiveEvidenceTests.token_record(name, "FALSIFIED").to_dict() | {
                "request_hash": digest, "verdict": "INCONCLUSIVE", "verdict_at_time": "INCONCLUSIVE",
            }
            before = deepcopy(row)
            with self.subTest(experiment=name, request=digest):
                projected = risk.assess_experiment(row)
                self.assertEqual(risk.experiment_for_archive(projected), row)
                self.assertIs(projected["evidence_sufficient"], False)
                self.assertIs(projected["explicit_contradiction"], False)
                self.assertEqual(row, before)


class RiskCaptureBindingTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict("os.environ", {}, clear=True))
        for name in ("socket", "create_connection", "getaddrinfo"):
            blocked = self.enterContext(patch("socket." + name, side_effect=AssertionError("offline test")))
            self.addCleanup(blocked.assert_not_called)

    @staticmethod
    def sources(verdicts=("NOT_RUN", "INCONCLUSIVE")):
        fixtures = RiskProducerIntegrationTests()
        for protocol, verdict in product(("chat", "responses"), verdicts):
            replies = []
            for number in range(4):
                model = "other" if verdict == "FALSIFIED" and number >= 2 else "sample"
                reply = fixtures.reply(protocol, "OK", model=model)
                replies.extend([
                    (200, json.dumps(reply).encode()),
                    (200, json.dumps(reply).encode()),
                    (400, b'{"error":{"code":"invalid_request"}}'),
                ])
            send = (None if verdict == "NOT_RUN" else
                    Mock(return_value=(200, b"{}")) if verdict == "INCONCLUSIVE" else
                    Mock(side_effect=replies))
            row = consistency.run_consistency(protocol, "sample", "temperature", 0, send)
            if row["verdict"] != verdict:
                raise AssertionError("producer verdict does not match the requested fixture")
            yield row
            for kind in ("math", "structured", "code"):
                yield fixtures.challenge(protocol, kind, verdict)

    def assert_rejected(self, row):
        before = deepcopy(row)
        for name, entry in (("assess", risk.assess_experiment), ("archive", risk.experiment_for_archive)):
            with self.subTest(entry=name):
                with self.assertRaises(ValueError) as caught:
                    entry(row)
                self.assertIn(str(caught.exception), (*row, "verdict_at_time"))
                self.assertEqual(row, before)

    def test_renamed_nondecisive_v2_captures_cannot_become_custom_material(self):
        for original, mutation in product(self.sources(), ("id", "id_claim", "id_metadata",
                                                           "id_metadata_conditions",
                                                           "id_capture_version", "id_capture_missing_version")):
            row = deepcopy(original)
            self.assertEqual(row["observed_result"]["capture"]["version"], "consistency-capture/2")
            row["experiment_id"] = "custom.offline"
            if mutation in ("id_claim", "id_metadata", "id_metadata_conditions"):
                row["claim"] = "本次离线材料有记录。"
            if mutation in ("id_metadata", "id_metadata_conditions"):
                row["protocol"], row["rule_version"] = "offline", "other.1"
            if mutation == "id_metadata_conditions":
                row["conditions"] = {}
            if mutation == "id_capture_version":
                row["observed_result"]["capture"]["version"] = "custom/1"
            if mutation == "id_capture_missing_version":
                row["observed_result"]["capture"].pop("version")
            before = deepcopy(original)
            with self.subTest(experiment=original["experiment_id"], verdict=row["verdict"], mutation=mutation):
                self.assert_rejected(row)
                self.assert_rejected(json.loads(json.dumps(row)))
                self.assertEqual(original, before)

    def test_nondecisive_v2_captures_reject_each_inconsistent_binding(self):
        for original in self.sources():
            mutations = [
                ("claim", lambda row: row.update(claim="本次离线材料有记录。")),
                ("protocol", lambda row: row.update(protocol="offline")),
                ("rule_version", lambda row: row.update(rule_version="unavailable.1")),
                ("conditions", lambda row: row.update(conditions={})),
                ("capture_version", lambda row: row["observed_result"]["capture"].update(
                    version="consistency-capture/999")),
                ("capture_protocol", lambda row: row["observed_result"]["capture"].update(protocol="offline")),
                ("capture_rule", lambda row: row["observed_result"]["capture"].update(rule_version="unavailable.1")),
                ("capture_execution", lambda row: row["observed_result"]["capture"].update(
                    executed=not row["observed_result"]["capture"]["executed"])),
                ("capture_field", lambda row: row["observed_result"]["capture"].update(extra=False)),
                ("aggregate_request", lambda row: row.update(request_hash="c" * 64)),
                ("aggregate_response", lambda row: row.update(response_hash="d" * 64)),
            ]
            if original["experiment_id"].startswith("random_challenge."):
                mutations.extend([
                    ("legacy_field", lambda row: row["observed_result"]["capture"].update(
                        answer_key=row["observed_result"]["capture"].pop("answer_hash"))),
                    ("prompt_hash", lambda row: row["observed_result"]["capture"].update(prompt_hash="a" * 64)),
                ])
            for name, mutate in mutations:
                row = deepcopy(original)
                mutate(row)
                with self.subTest(experiment=original["experiment_id"], verdict=row["verdict"], mutation=name):
                    self.assert_rejected(row)

    def test_known_nondecisive_series_cannot_discard_the_capture_slot(self):
        for original in self.sources():
            row = deepcopy(original)
            row["observed_result"].pop("capture")
            with self.subTest(experiment=row["experiment_id"], verdict=row["verdict"]):
                self.assert_rejected(row)

    def test_series_structure_cannot_escape_by_relabelling_all_capture_metadata(self):
        for original, version, clear_conditions, rebind_inner in product(
            self.sources(), ("custom/1", None), (False, True), (False, True),
        ):
            row = deepcopy(original)
            row.update(experiment_id="custom.offline", claim="本次离线材料有记录。",
                       protocol="offline", rule_version="other.1")
            if clear_conditions:
                row["conditions"] = {}
            capture = row["observed_result"]["capture"]
            if version is None:
                capture.pop("version")
            else:
                capture["version"] = version
            if rebind_inner:
                capture.update(protocol=row["protocol"], rule_version=row["rule_version"])
            with self.subTest(experiment=original["experiment_id"], verdict=row["verdict"],
                              version=version, clear_conditions=clear_conditions,
                              rebind_inner=rebind_inner):
                self.assert_rejected(row)
                self.assert_rejected(json.loads(json.dumps(row)))

    @staticmethod
    def legacy_capture(original):
        row = deepcopy(original)
        capture = row["observed_result"]["capture"]
        capture["version"] = "consistency-capture/1"
        if row["experiment_id"].startswith("random_challenge."):
            capture.pop("answer_hash")
            answer = None
            if row["verdict"] in ("FALSIFIED", "NOT_FALSIFIED"):
                kind = row["conditions"]["kind"]
                text = ("wrong-answer" if row["verdict"] == "FALSIFIED" else
                        RiskProducerIntegrationTests.answer(kind, row["conditions"]["prompt"]))
                valid = True
                if kind == "code":
                    normalized = ast.dump(ast.parse(text, type_comments=True))
                elif kind == "structured":
                    try:
                        normalized = json.loads(text)
                    except ValueError:
                        normalized, valid = text, False
                else:
                    normalized = text.strip()
                # 从离线作答按 v1 原分域独立计算，不能复用 v2 指纹或生产方摘要函数。
                material = [capture["version"], kind, "answer" if valid else "invalid", normalized]
                answer = sha256(json.dumps(
                    material, sort_keys=True, separators=(",", ":"), allow_nan=False,
                ).encode("ascii")).hexdigest()
            capture["answer_key"] = answer
        return row

    def test_native_v2_and_independently_hashed_v1_controls_preserve_all_four_states(self):
        for original, version in product(
            self.sources(("FALSIFIED", "NOT_FALSIFIED", "INCONCLUSIVE", "NOT_RUN")),
            ("consistency-capture/1", "consistency-capture/2"),
        ):
            row = self.legacy_capture(original) if version == "consistency-capture/1" else deepcopy(original)
            before = deepcopy(row)
            with self.subTest(experiment=row["experiment_id"], verdict=row["verdict"], version=version):
                projected = risk.assess_experiment(row)
                expected = row | {"verdict_at_time": row["verdict"]}
                self.assertEqual(risk.experiment_for_archive(projected), expected)
                self.assertEqual(risk.experiment_for_archive(json.loads(json.dumps(row))), expected)
                self.assertEqual(row, before)

    def test_relabelled_answer_domains_cannot_supply_decisive_or_nondecisive_material(self):
        for original in self.sources(("NOT_FALSIFIED",)):
            if not original["experiment_id"].startswith("random_challenge."):
                continue
            for old_version, current, history in product(
                ("consistency-capture/1", "consistency-capture/2"),
                ("FALSIFIED", "INCONCLUSIVE"), ("FALSIFIED", "INCONCLUSIVE"),
            ):
                row = self.legacy_capture(original) if old_version == "consistency-capture/1" else deepcopy(original)
                capture = row["observed_result"]["capture"]
                old_field = "answer_key" if old_version == "consistency-capture/1" else "answer_hash"
                new_field = "answer_hash" if old_field == "answer_key" else "answer_key"
                capture["version"] = "consistency-capture/2" if old_field == "answer_key" else "consistency-capture/1"
                capture[new_field] = capture.pop(old_field)
                row["observed_result"]["check"] = "mismatch"
                row["observed_result"].pop("conclusion")
                row.update(verdict=current, verdict_at_time=history)
                with self.subTest(experiment=row["experiment_id"], old_version=old_version,
                                  current=current, history=history):
                    self.assert_rejected(row)

    def test_unrelated_custom_nondecisive_capture_formats_remain_usable(self):
        for verdict in ("INCONCLUSIVE", "NOT_RUN"):
            row = {
                "claim": "本次离线材料有记录。", "experiment_id": "custom.offline",
                "protocol": "offline", "conditions": {}, "request_hash": None, "response_hash": None,
                "observed_result": {"capture": {"version": "custom/1", "available": False}, "count": 0},
                "verdict": verdict, "limitations": ["仅记录离线材料。"],
                "timestamp": "2026-12-30T00:00:00Z", "rule_version": "other.1",
            }
            with self.subTest(verdict=verdict):
                self.assertEqual(risk.experiment_for_archive(row), row | {"verdict_at_time": verdict})

    def test_custom_capture_metadata_without_series_samples_remains_usable(self):
        for verdict, samples in product(
            ("INCONCLUSIVE", "NOT_RUN"), (None, [], [{"count": 0}]),
        ):
            observed = {
                "capture": {"version": "custom/1", "protocol": "offline",
                            "rule_version": "other.1", "executed": False},
                "count": 0,
            }
            if samples is not None:
                observed["samples"] = deepcopy(samples)
            row = {
                "claim": "本次离线材料有记录。", "experiment_id": "custom.offline",
                "protocol": "offline", "conditions": {}, "request_hash": None, "response_hash": None,
                "observed_result": observed, "verdict": verdict, "limitations": ["仅记录离线材料。"],
                "timestamp": "2026-12-30T00:00:00Z", "rule_version": "other.1",
            }
            before = deepcopy(row)
            for entry in (risk.assess_experiment, risk.experiment_for_archive):
                with self.subTest(verdict=verdict, samples=samples, entry=entry.__name__):
                    result = entry(row)
                    self.assertEqual({name: result[name] for name in row}, row)
                    self.assertEqual(result["verdict_at_time"], verdict)
                    self.assertEqual(row, before)

    def test_fresh_process_checks_public_capture_bindings_without_cached_provenance(self):
        native = list(self.sources(("FALSIFIED", "NOT_FALSIFIED", "INCONCLUSIVE", "NOT_RUN")))
        positive = native + [self.legacy_capture(row) for row in native]
        negative = []
        for original in self.sources():
            renamed = deepcopy(original)
            renamed.update(experiment_id="custom.offline", claim="本次离线材料有记录。",
                           protocol="offline", rule_version="other.1", conditions={})
            negative.append(renamed)
            changed_version = deepcopy(original)
            changed_version["experiment_id"] = "custom.offline"
            changed_version["observed_result"]["capture"]["version"] = "custom/1"
            negative.append(changed_version)
            missing_capture = deepcopy(original)
            missing_capture["observed_result"].pop("capture")
            negative.append(missing_capture)
            for version in ("custom/1", None):
                rebound = deepcopy(renamed)
                capture = rebound["observed_result"]["capture"]
                if version is None:
                    capture.pop("version")
                else:
                    capture.update(version=version)
                negative.append(rebound)
            rebound_inner = deepcopy(renamed)
            rebound_inner["observed_result"]["capture"].update(
                version="custom/1", protocol=rebound_inner["protocol"],
                rule_version=rebound_inner["rule_version"],
            )
            negative.append(rebound_inner)
        sources = {"positive": positive, "negative": negative}
        before = deepcopy(sources)
        script = r'''
import json
import sys
from copy import deepcopy

def offline(event, args):
    if event.startswith("socket."):
        raise AssertionError("offline test")
sys.addaudithook(offline)
sys.path.insert(0, sys.argv[1])
assert "relay_manager.risk" not in sys.modules
from relay_manager import risk
sources = json.load(sys.stdin)
before = deepcopy(sources)
accepted = rejected = 0
for row in sources["positive"]:
    expected = row | {"verdict_at_time": row["verdict"]}
    for entry in (risk.assess_experiment, risk.experiment_for_archive):
        result = entry(row)
        assert {field: result[field] for field in expected} == expected
        accepted += 1
for row in sources["negative"]:
    for entry in (risk.assess_experiment, risk.experiment_for_archive):
        try:
            entry(row)
        except ValueError as error:
            assert str(error) in (*row, "verdict_at_time")
            rejected += 1
        else:
            raise AssertionError("rebound capture escaped")
assert sources == before
print(json.dumps({"accepted": accepted, "rejected": rejected}))
'''
        completed = subprocess.run(
            [sys.executable, "-B", "-I", "-S", "-c", script, str(Path(__file__).resolve().parents[1])],
            cwd=Path(__file__).resolve().parents[1], env={"PYTHONIOENCODING": "utf-8"},
            input=json.dumps(sources), capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(json.loads(completed.stdout), {"accepted": 128, "rejected": 192})
        self.assertEqual(completed.stderr, "")
        self.assertEqual(sources, before)

