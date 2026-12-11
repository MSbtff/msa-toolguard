"""Unit and loopback MCP auto-schema tests for schema.py and LoopbackMcpServer."""

from __future__ import annotations

import http.client
import json
import unittest

from msa_toolguard import (
    AccessLevel,
    InMemoryApprovalGate,
    LoopbackMcpServer,
    ToolExecutionOutcome,
    ToolMetadata,
    ToolPolicy,
    ToolPolicyBundle,
    ToolSession,
    allowed_keys_rule,
    build_input_schema,
    build_tool_description,
    canonical_sha256,
    export_tools_json,
    forbid_keys_rule,
    integer_range_rule,
    to_anthropic_tool,
    to_anthropic_tools,
    to_mcp_tool,
    to_mcp_tools,
    to_openai_tool,
    to_openai_tools,
)


def _sample_bundle() -> ToolPolicyBundle:
    read_policy = ToolPolicy(
        name="list_disposals",
        access_level=AccessLevel.READ_ONLY,
        max_calls=3,
        bound_parameters=("accountId",),
        deny_rules=(
            forbid_keys_rule(["authorization", "api_key"]),
            integer_range_rule("page", 0, 50),
            integer_range_rule("page", 1, 20),
        ),
    )
    mutate_policy = ToolPolicy(
        name="retry_disposal",
        access_level=AccessLevel.MUTATING,
        max_calls=2,
        requires=("list_disposals",),
        bound_parameters=("accountId", "disposalId"),
        require_idempotency_key=True,
        require_approval=True,
        deny_rules=(
            forbid_keys_rule(["authorization"]),
            allowed_keys_rule(["accountId", "disposalId", "reason", "authorization", "priority"]),
            allowed_keys_rule(["accountId", "disposalId", "reason", "priority"]),
            integer_range_rule("priority", 1, 5),
        ),
    )
    return ToolPolicyBundle(name="schema-demo", policies=(read_policy, mutate_policy))


def _sample_metadata() -> dict[str, ToolMetadata]:
    return {
        "list_disposals": ToolMetadata(
            description="List disposals for current account.",
            input_properties={
                "accountId": {"type": "integer"},
                "Authorization": {"type": "string"},
                "query": {"type": "string", "description": "Filter query"},
                "page": {"type": "integer", "minimum": 2},
            },
            required_parameters=("accountId", "Authorization", "query"),
        ),
        "retry_disposal": ToolMetadata(
            description="Retry a failed disposal.",
            input_properties={
                "accountId": {"type": "integer"},
                "reason": {"type": "string", "description": "Retry reason"},
                "priority": {"type": "integer", "maximum": 4},
            },
            required_parameters=("accountId", "reason"),
        ),
    }


class ToolSchemaExporterTest(unittest.TestCase):
    def test_exports_mcp_openai_and_anthropic_schemas_matching_policy_rules(self) -> None:
        bundle = _sample_bundle()
        meta = _sample_metadata()

        mcp_tools = to_mcp_tools(bundle, metadata=meta)
        openai_tools = to_openai_tools(bundle, metadata=meta)
        anthropic_tools = to_anthropic_tools(bundle, metadata=meta)

        self.assertEqual(2, len(mcp_tools))
        self.assertEqual(2, len(openai_tools))
        self.assertEqual(2, len(anthropic_tools))

        read_mcp = mcp_tools[0]
        self.assertEqual("list_disposals", read_mcp["name"])
        self.assertTrue(read_mcp["description"].startswith("List disposals for current account."))
        self.assertIn("Host-bound parameters (injected automatically, do not pass): accountId.", read_mcp["description"])
        self.assertEqual(
            {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True},
            read_mcp["annotations"],
        )

        read_schema = read_mcp["inputSchema"]
        self.assertTrue(read_schema["additionalProperties"])
        self.assertNotIn("accountId", read_schema["properties"])
        self.assertNotIn("Authorization", read_schema["properties"])
        self.assertEqual({"type": "integer", "minimum": 2, "maximum": 20}, read_schema["properties"]["page"])
        self.assertEqual(["query"], read_schema["required"])

        mut_mcp = mcp_tools[1]
        self.assertEqual("retry_disposal", mut_mcp["name"])
        self.assertIn("Requires prerequisite tool(s): list_disposals.", mut_mcp["description"])
        self.assertIn("Requires explicit approval.", mut_mcp["description"])
        self.assertEqual(
            {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": True},
            mut_mcp["annotations"],
        )

        mut_schema = mut_mcp["inputSchema"]
        self.assertFalse(mut_schema["additionalProperties"])
        self.assertEqual(["priority", "reason", "requestId"], list(mut_schema["properties"].keys()))
        self.assertEqual(1, mut_schema["properties"]["priority"]["minimum"])
        self.assertEqual(4, mut_schema["properties"]["priority"]["maximum"])
        self.assertEqual(["reason", "requestId"], mut_schema["required"])

        self.assertEqual("function", openai_tools[1]["type"])
        self.assertEqual(mut_schema, openai_tools[1]["function"]["parameters"])
        self.assertEqual(mut_schema, anthropic_tools[1]["input_schema"])
        self.assertEqual(
            "5b8d785556ab67147373838e46458de8270565c4e5d8ade0d44a5cd34d86b4ea",
            canonical_sha256(mcp_tools),
        )
        self.assertEqual(
            "da9422f037ef9a7e0501f40eae4065a3e0e6c23444dd30a7c1d92b5299a22b92",
            canonical_sha256(openai_tools),
        )
        self.assertEqual(
            "0fd40eee07a713b57ae7d064ddb6393f75873bd50d97c05f3e9870c107988e5b",
            canonical_sha256(anthropic_tools),
        )
        self.assertIn("retry_disposal", export_tools_json(mcp_tools))

    def test_filters_inaccessible_tools_and_validates_metadata(self) -> None:
        read_only = ToolPolicy(name="ping", deny_rules=(allowed_keys_rule([]),))
        mutating = ToolPolicy(name="purge_cache", access_level=AccessLevel.MUTATING, require_idempotency_key=False)
        session = ToolSession(max_access_level=AccessLevel.READ_ONLY)
        session.register_tool(read_only, lambda args: ToolExecutionOutcome.completed({"ok": True}))
        session.register_tool(mutating, lambda args: ToolExecutionOutcome.completed({"ok": True}))

        self.assertEqual(2, len(session.registered_policies))
        self.assertEqual(1, len(session.accessible_policies))

        visible = to_mcp_tools(session)
        self.assertEqual(1, len(visible))
        self.assertEqual("ping", visible[0]["name"])
        self.assertEqual("Guarded tool 'ping' (READ_ONLY).", build_tool_description(read_only))
        self.assertEqual({"type": "object", "properties": {}, "additionalProperties": False}, build_input_schema(read_only))
        self.assertEqual(2, len(to_mcp_tools(session, include_inaccessible=True)))
        self.assertEqual(1, len(to_openai_tools(session)))
        self.assertEqual(1, len(to_anthropic_tools(session)))
        self.assertFalse(to_mcp_tool(mutating)["annotations"]["idempotentHint"])
        self.assertEqual("function", to_openai_tool(read_only)["type"])
        self.assertEqual("ping", to_anthropic_tool(read_only)["name"])

        self.assertIsNone(ToolMetadata(description="   ").description)
        with self.assertRaises(ValueError):
            ToolMetadata(input_properties={" ": {}})
        with self.assertRaises(ValueError):
            ToolMetadata(required_parameters=(" ",))
        with self.assertRaises(ValueError):
            to_mcp_tools(123)

    def test_loopback_mcp_server_for_session_and_for_bundle_auto_generate_tools_list(self) -> None:
        bundle = _sample_bundle()
        meta = _sample_metadata()
        gate = InMemoryApprovalGate()
        handlers = {
            "list_disposals": lambda args: ToolExecutionOutcome.completed(
                {"accountId": args["accountId"], "page": args.get("page", 1)}
            ),
            "retry_disposal": lambda args: ToolExecutionOutcome.completed(
                {"disposalId": args["disposalId"], "reason": args.get("reason")}
            ),
        }

        ro_session = bundle.create_session(
            handlers,
            max_access_level=AccessLevel.READ_ONLY,
            bound_parameters={"accountId": 7, "disposalId": "disp-1"},
        )
        with LoopbackMcpServer.for_session(ro_session, metadata=meta) as ro_server:
            listed = ro_server.dispatch({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            self.assertEqual(["list_disposals"], [t["name"] for t in listed["result"]["tools"]])

        with LoopbackMcpServer.for_bundle(
            bundle,
            handlers,
            metadata=meta,
            session_kwargs={
                "scope_key": "acct-mcp",
                "max_access_level": AccessLevel.MUTATING,
                "approval_gate": gate,
                "bound_parameters": {"accountId": 7, "disposalId": "disp-1"},
            },
        ) as server:
            def post(body: dict) -> tuple[int, dict]:
                conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=3)
                headers = {
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {server.secret}",
                }
                try:
                    conn.request("POST", "/mcp", json.dumps(body).encode("utf-8"), headers)
                    resp = conn.getresponse()
                    return resp.status, json.loads(resp.read())
                finally:
                    conn.close()

            status, listed = post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            self.assertEqual(200, status)
            tools_by_name = {t["name"]: t for t in listed["result"]["tools"]}
            self.assertEqual({"list_disposals", "retry_disposal"}, set(tools_by_name))
            self.assertEqual(["reason", "requestId"], tools_by_name["retry_disposal"]["inputSchema"]["required"])

            status, read_res = post(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "list_disposals", "arguments": {"query": "milk", "page": 2}},
                }
            )
            self.assertEqual(200, status)
            self.assertFalse(read_res["result"]["isError"])
            read_payload = json.loads(read_res["result"]["content"][0]["text"])
            self.assertEqual(7, read_payload["accountId"])

            gate.grant(
                "acct-mcp",
                "retry_disposal",
                {"accountId": 7, "disposalId": "disp-1", "reason": "expired", "priority": 2},
                "ops",
                ttl_seconds=300,
            )
            status, mut_res = post(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "retry_disposal",
                        "arguments": {"requestId": "req-mcp-1", "reason": "expired", "priority": 2},
                    },
                }
            )
            self.assertEqual(200, status)
            self.assertFalse(mut_res["result"]["isError"])
            mut_payload = json.loads(mut_res["result"]["content"][0]["text"])
            self.assertEqual("disp-1", mut_payload["disposalId"])


if __name__ == "__main__":
    unittest.main()
