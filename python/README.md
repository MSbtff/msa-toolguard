# msa-toolguard Python MCP/A2A Harness SDK (Phase 2)

Java `toolguard-core` 및 `contracts/*.schema.json` · `contracts/canonical-digest-vectors-v1.json` 계약을 공유하는 순수 Python 3.10+ 표준 라이브러리 기반 AI 에이전트 가드레일·하네스 SDK입니다.

## 주요 기능

- **Deterministic Policy, Declarative DenyRules & Policy Bundle (`ToolPolicy`, `ToolPolicyBundle`)**:
  - `READ_ONLY`/`MUTATING` 등급, 호출 예산(차단 시 예산 롤백), 선행 도구(`requires`), 호스트 고정 파라미터(`bound_parameters`)
  - 4종 계약 직렬화 가능 선언적 규칙(`ForbidKeysRule` / `AllowedKeysRule` / `IntegerRangeRule` / `ForbidValuePatternRule`, 중첩 객체·배열 재귀 검사 및 대소문자 무시 금지 키 지원)
  - `ToolPolicyBundle` (`contracts/tool-policy-bundle-v1.schema.json`): 복수 도구 정책·세션 기본값(`SessionDefaults`, `enforcement_mode` 포함) JSON 파일 `load`/`save`, 중복 도구·미존재 `requires`·DAG 순환·미정의 필드 검증, Java와 바이트 동일한 `canonical_digest()`, `register_all()` / `create_session()` 일괄 구성, `diff_policy_bundles()` / `bundle.diff(target)` 보안 회귀 분류(`RELAXATION` / `TIGHTENING` / `INFO`)
- **Shadow / Dry-Run Gradual Rollout Mode (`EnforcementMode.ENFORCE` / `EnforcementMode.SHADOW`, Per-Tool Override)**:
  - 세션 기본 `enforcement_mode` 외에 개별 `ToolPolicy(enforcement_mode=EnforcementMode.SHADOW | EnforcementMode.ENFORCE)`로 도구별 오버라이드를 지정할 수 있습니다(`None`이면 세션 기본값 상속 및 JSON 생략으로 기존 번들 SHA-256 호환 유지). `session.effective_enforcement_mode(tool_name)`으로 실효 모드를 조회합니다.
  - 실효 모드가 `SHADOW`인 도구에서는 정책·운영 위반 7종(`PREREQUISITE_NOT_MET`, `POLICY_DENIED`, `MISSING_IDEMPOTENCY_KEY`, `CALL_BUDGET_EXCEEDED`, `CIRCUIT_OPEN`, `RATE_LIMITED`, `APPROVAL_REQUIRED`)을 실행 차단 없이 `shadowed=True` 감사 이벤트로 기록하며(리스너 예외 격리), 핵심 격리·무결성 경계 5종(`UNREGISTERED_TOOL`, `ACCESS_DENIED`, `SCOPE_VIOLATION`, `IDEMPOTENCY_CONFLICT`, `SESSION_TIMEOUT`)은 항상 fail-closed 차단 유지
- **Idempotent Execution Stores (`InMemoryToolExecutionStore`, `SQLiteToolExecutionStore`)**:
  - `requestId` 멱등성·충돌 감지(`IDEMPOTENCY_CONFLICT`), 재시작/새 세션 리플레이 시 `EvidenceLedger` 자동 동기화, `find_replayed_outcome()`을 통한 완료 결과 재실행·재승인 우회, `UncertainExecutionError` 시 `PENDING` 유지
  - `InMemoryToolExecutionStore`: 256-stripe 락 + 충돌 없는 튜플 키 + `max_entries`/`entry_ttl_seconds` 기반 LRU/TTL 축출
  - `SQLiteToolExecutionStore` (`sqlite3`): `:memory:` 영속 연결·WAL 모드·`BEGIN IMMEDIATE` 락·재시작 복구·락 타임아웃 시 `PENDING` 반환·`purge_terminal_before()` 정리 지원
- **Resilience Guardrails (`InMemoryToolRateLimiter`, `InMemoryToolCircuitBreaker`)**:
  - `(scope_key, tool_name)`별 유계 LRU 슬라이딩 윈도우 레이트 리미터(`ViolationCode.RATE_LIMITED`)
  - 3-상태 서킷 브레이커(`CLOSED` / `OPEN` / `HALF_OPEN`, `ViolationCode.CIRCUIT_OPEN`), 단일 `HALF_OPEN` 프로브 제어 및 차단/리플레이 시 프로브 슬롯 해제(`release_permission`)
- **Persistent Human-in-the-Loop Approval Gates (`InMemoryApprovalGate`, `SQLiteApprovalGate`)**:
  - `require_approval=True` 고정 승인 및 `approval_predicate` 조건부 동적 승인, fail-closed 기본값(`DENY_ALL_APPROVAL_GATE`)
  - `(scope_key, tool_name, payload_digest)` 바인딩·TTL·철회(`revoke`)·원자적 1회 소비(동일 `request_id` 멱등 재시도 허용)
  - `ApprovalTicket` HITL 워크플로우(`request_approval`, `list_pending`, `approve_ticket`, `reject_ticket`, `purge_expired_before`, 민감 인자 자동 `[REDACTED]` 마스킹)
- **Execution & Session Timeouts**:
  - `ToolPolicy(execution_timeout_ms=...)`: 시간 초과 시 자동으로 `UncertainExecutionError` → `PENDING` 전환
  - `ToolSession(session_timeout_seconds=...)`: 세션 데드라인 초과 시 `ViolationCode.SESSION_TIMEOUT` 차단
- **Post-Execution Tool Result Sanitizer (`ToolResultSanitizer`)**:
  - `ToolSession(result_sanitizer=ToolResultSanitizer.defaults(max_string_length=..., max_collection_items=...))`으로 도구 반환 `facts`·`message`·`PENDING` 사유·리플레이 결과의 민감 키, Bearer 토큰, API 키, 멀티라인 PEM 개인키 전체 블록, 커스텀 패턴을 `EvidenceLedger` 기록 및 LLM 컨텍스트 전달 전에 멱등하게 `[REDACTED]` 마스킹·트런케이션
- **Evidence Ledger, Output Secret Leak Guard & Auto-Repair (`EvidenceLedger`, `OutputVerifier`, `VerifiedAgentRunner`)**:
  - `contracts/evidence-record-v1.schema.json` 호환 불변 근거 발급 및 결정론적 자가수정 피드백 루프
  - `forbid_default_secrets=True`, `forbid_output_keys`, `forbid_output_patterns`으로 최종 출력의 값뿐 아니라 Dict 키의 시크릿·PII 유출까지 값 미노출 상태(`attributes.<key>`)로 차단(`SECRET_LEAK_DETECTED`, `FORBIDDEN_OUTPUT_KEY`, `FORBIDDEN_OUTPUT_PATTERN`)
- **Audit Log Formatter, Thread-Safe JSONL File Sink & VCR Cassette Harness (`AuditLogFormatter`, `AuditTrailListener`, `JsonlFileAuditSink`, `ToolTranscriptRecorder`)**:
  - `contracts/audit-event-v1.schema.json` 호환 JSONL(`shadowed` 포함) / `format_session_json()` / `format_session_markdown()` 감사 리포트 및 중첩 깊이 상한(`_MAX_DEPTH=64`) 시크릿 재귀 마스킹
  - `JsonlFileAuditSink`: 컨텍스트 매니저 지원 스레드 안전 append-only JSONL 파일 싱크(`ToolExecutionListener`, 문자열 라인, `write_evidence` 마스킹 기록)
  - `ToolTranscriptRecorder` (`CASSETTE_VERSION = 1`): 도구 호출 녹화·민감 키 마스킹·JSON 저장/로드·스레드 안전한 결정론적 재생
- **Automatic Tool Schema Exporter & Loopback MCP/A2A Harness (`schema.py`, `LoopbackMcpServer`, `LoopbackA2AServer`, `LoopbackA2AClient`)**:
  - `to_mcp_tools`, `to_openai_tools`, `to_anthropic_tools`: `bound_parameters`·`FORBID_KEYS` 제외, `ALLOWED_KEYS`·`INTEGER_RANGE` 반영, `requestId` 필수 주입, MCP `2025-03-26` `annotations` 자동 생성(Java `ToolSchemaExporter`와 바이트 동일)
  - `LoopbackMcpServer.for_session(session)` / `LoopbackMcpServer.for_bundle(bundle, handlers, ...)`: `127.0.0.1` 전용 멀티스레드 JSON-RPC 2.0 MCP 서버(상수시간 Bearer 검증, `Origin` 헤더 차단, `tools/list` 스키마 자동 생성)
  - `LoopbackA2AClient` / `LoopbackA2AServer`: A2A 1.0 Agent Card 검증, `/message:send`, `/tasks/{id}` 폴링, `messageId` 멱등성 및 409/429 제어
- **Operational & CI CLI (`python -m msa_toolguard` / `toolguard`)**:
  - `validate <bundle.json> [--json]`, `digest <bundle.json>`, `diff <base.json> <target.json> [--format text|json|markdown] [--fail-on-relaxation] [--fail-on-change]`, `export-schema <bundle.json> --format mcp|openai|anthropic`, `audit verify <files...> [--json] [--check-secrets] [--events-only]`, `audit summary <files...> [--session ID] [--tool NAME] [--format text|json|markdown] [--fail-on-shadow] [--fail-on-blocked]`, `approvals list|show|approve|reject|revoke|purge --db <sqlite>`

## CLI 예시

```bash
PYTHONPATH=src python3 -m msa_toolguard validate policies.json --json
PYTHONPATH=src python3 -m msa_toolguard diff policies-v1.json policies-v2.json --format markdown --fail-on-relaxation
PYTHONPATH=src python3 -m msa_toolguard export-schema policies.json --format mcp --pretty
PYTHONPATH=src python3 -m msa_toolguard audit verify events.jsonl --check-secrets
PYTHONPATH=src python3 -m msa_toolguard audit summary events.jsonl --format markdown --fail-on-shadow
PYTHONPATH=src python3 -m msa_toolguard approvals list --db approvals.db
```

## 테스트 실행

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```
