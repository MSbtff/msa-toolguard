"""Deterministic JSON VCR cassette recording, redaction, replay, and Java format parity tests."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
import unittest

from msa_toolguard import (
    CASSETTE_VERSION,
    AccessLevel,
    ToolExecutionOutcome,
    ToolExecutionStatus,
    ToolPolicy,
    ToolSession,
    ToolTranscriptRecorder,
)


class VcrCassetteTest(unittest.TestCase):
    def test_records_redacts_saves_loads_and_replays_deterministically(self) -> None:
        with TemporaryDirectory() as tmp:
            recorder = ToolTranscriptRecorder()
            query_policy = ToolPolicy(
                name="get_stock_movements",
                access_level=AccessLevel.READ_ONLY,
                max_calls=3,
                bound_parameters=("accountId",),
            )
            reject_policy = ToolPolicy(
                name="validate_disposal",
                access_level=AccessLevel.READ_ONLY,
                max_calls=2,
            )

            record_session = ToolSession(bound_parameters={"accountId": 7})
            record_session.register_tool(
                query_policy,
                recorder.record(
                    "get_stock_movements",
                    lambda args: ToolExecutionOutcome.completed(
                        {
                            "page": args["page"],
                            " authorization ": "Bearer live-secret-token",
                            "nested": [{"api_key": "sk-live-999", "matched": True}],
                        }
                    ),
                ),
            )
            record_session.register_tool(
                reject_policy,
                recorder.record(
                    "validate_disposal",
                    lambda args: ToolExecutionOutcome.rejected(
                        "INSUFFICIENT_STOCK",
                        "Not enough quantity",
                        {"available": 2},
                    ),
                ),
            )

            record_session.execute("get_stock_movements", {"page": 0})
            record_session.execute("validate_disposal", {"qty": 5})

            cassette_file = Path(tmp) / "cassettes" / "flow.json"
            recorder.save_to(cassette_file)
            raw_json = cassette_file.read_text(encoding="utf-8")
            self.assertNotIn("live-secret-token", raw_json)
            self.assertNotIn("sk-live-999", raw_json)
            self.assertIn("[REDACTED]", raw_json)

            parsed_doc = json.loads(raw_json)
            self.assertEqual(CASSETTE_VERSION, parsed_doc["version"])
            self.assertEqual(2, len(parsed_doc["entries"]))
            self.assertEqual("get_stock_movements", parsed_doc["entries"][0]["toolName"])

            loaded = ToolTranscriptRecorder.load_from(cassette_file)
            replay_session = ToolSession(bound_parameters={"accountId": 7})
            replay_session.register_tool(query_policy, loaded.replay_handler("get_stock_movements"))
            replay_session.register_tool(reject_policy, loaded.replay_handler("validate_disposal"))

            q_out = replay_session.execute("get_stock_movements", {"page": 0})
            self.assertEqual(ToolExecutionStatus.COMPLETED, q_out.status)
            self.assertEqual("[REDACTED]", q_out.facts[" authorization "])
            self.assertEqual("[REDACTED]", q_out.facts["nested"][0]["api_key"])

            r_out = replay_session.execute("validate_disposal", {"qty": 5})
            self.assertEqual(ToolExecutionStatus.REJECTED, r_out.status)
            self.assertEqual("INSUFFICIENT_STOCK", r_out.rejection_code)
            self.assertEqual("Not enough quantity", r_out.message)

            with self.assertRaises(AssertionError):
                replay_session.execute("get_stock_movements", {"page": 0})

            mismatch_session = ToolSession(bound_parameters={"accountId": 7})
            mismatch_session.register_tool(
                query_policy,
                ToolTranscriptRecorder.from_json(raw_json).replay_handler("get_stock_movements"),
            )
            with self.assertRaises(AssertionError):
                mismatch_session.execute("get_stock_movements", {"page": 99})

    def test_validates_malformed_cassettes_and_supports_concurrent_replay(self) -> None:
        with self.assertRaises(ValueError):
            ToolTranscriptRecorder.from_json('{"version":99,"entries":[]}')
        with self.assertRaises(ValueError):
            ToolTranscriptRecorder.from_json('{"version":1,"entries":"bad"}')
        with self.assertRaises(ValueError):
            ToolTranscriptRecorder.from_json('{"version":true,"entries":[]}')

        recorder = ToolTranscriptRecorder()
        handler = recorder.record("ping", lambda args: ToolExecutionOutcome.completed({"n": args["n"]}))
        for _ in range(8):
            handler({"n": 1})

        loaded = ToolTranscriptRecorder.from_json(recorder.to_json())
        replay = loaded.replay_handler("ping")
        barrier = Barrier(8)

        def worker() -> ToolExecutionOutcome:
            barrier.wait(timeout=5)
            return replay({"n": 1})

        with ThreadPoolExecutor(max_workers=8) as pool:
            outcomes = [f.result(timeout=5) for f in [pool.submit(worker) for _ in range(8)]]
        self.assertEqual(8, sum(1 for o in outcomes if o.status == ToolExecutionStatus.COMPLETED))
        with self.assertRaises(AssertionError):
            replay({"n": 1})


if __name__ == "__main__":
    unittest.main()
