# msa-toolguard

Java 21 / Spring Boot 4 및 Python 3.10+ 환경에서 LLM·AI 에이전트의 도구(Tool) 호출을 결정론적으로 통제하는 **도구 실행 가드레일·HITL 승인 게이트·복원력(레이트 리미터/서킷 브레이커)·분산 멱등성·근거/시크릿 검증 미들웨어 라이브러리**입니다.

LLM은 확률적 추론에 기반하므로 시스템 프롬프트만으로는 권한 격리, 고위험 작업 승인, 호출 순서 보장, 중복 쓰기 방지, 과호출·장애 전파 차단, 타임아웃 격리, 출력 사실·시크릿 유출 검증을 신뢰 경계(Trust Boundary)로 강제할 수 없습니다.  
`msa-toolguard`는 **정책 엔진·번들 로더(`ToolPolicyBundle`), Shadow/Dry-Run 점진 적용 감사 모드(`EnforcementMode`), MCP/OpenAI/Anthropic 스키마 자동 생성기(`ToolSchemaExporter`), 영속 HITL 승인 게이트(`ManageableApprovalGate`), 슬라이딩 윈도우 레이트 리미터·3-상태 서킷 브레이커, 가상 스레드 타임아웃 격리, 분산 멱등성 스토어(`ToolExecutionStore`), 불변 근거 원장(`EvidenceLedger`), 출력·시크릿 유출 검증기(`OutputVerifier`), OpenTelemetry 트레이싱·JSONL 감사 파일 싱크**를 코드 레벨 실행 레이어로 제공하여 에이전트와 백엔드 시스템 사이에 결정론적 안전 경계를 구축합니다.

> **설계 배경**: MSA 환경의 분산 폐기 멱등성(G4) 처리 및 MCP/A2A 기반 `PENDING` 상태 조사 에이전트 운영 과정에서 드러난 문제(테넌트 스코프 이탈, 재시도 중복 쓰기, 미승인 고위험 변경, 다운스트림 장애 연쇄 전파·행(hang), 시크릿 유출·미검증 출력, 스키마-정책 불일치, 결정론적 회귀 테스트·감사 부재)를 범용 백엔드 라이브러리로 일반화했습니다.

---

## 실행 파이프라인

```text
[LLM / AI Agent (Tool Calling · MCP · A2A)]
       │  Tool Discovery (ToolSchemaExporter: MCP / OpenAI / Anthropic)
       │  Tool Invocation / Structured Output
       ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                             msa-toolguard                               │
│  1. Pre-Execution  : SessionDeadline · AccessLevel · DAG · Scope ·      │
│                      Declarative DenyRules · EnforcementMode(SHADOW) ·  │
│                      CircuitBreaker · RateLimiter · ApprovalGate · Budget│
│  2. Execution      : Idempotency Key · Distributed Lock / Lua Fencing · │
│                      Java 21 Virtual-Thread Timeout → PENDING           │
│  3. Post-Execution : ToolResultSanitizer · EvidenceLedger(E1..En) ·     │
│                      Replay Sync · OutputVerifier(Invariants + Secret) ·│
│                      AuditLogFormatter · JsonlFileAuditSink · OTel      │
└─────────────────────────────────────────────────────────────────────────┘
       │  Policy-Compliant, Approved, Resilient & Verified Call
       ▼
[Backend Service / RDBMS / Redis / SQLite / Downstream MSA]
```

---

## 핵심 기능

### 1. Pre-Execution: 정책·번들·복원력·HITL 승인·예산 통제

도구 실행 직전 호스트 측에서 세션 데드라인, 호출 권한, 선행 의존성, 파라미터 스코프, 선언적 인자 규칙, 서킷 브레이커, 슬라이딩 윈도우 레이트 리미터, Human-in-the-Loop 승인, 호출 예산을 검증하고 위반 시 즉시 `GuardrailException`(`ViolationCode`)으로 차단합니다. 차단된 호출(`CIRCUIT_OPEN`, `RATE_LIMITED`, `APPROVAL_REQUIRED`, `IDEMPOTENCY_CONFLICT` 포함)은 호출 예산을 소모하지 않으며, 이미 완료된 멱등 재생(`findReplayedOutcome`)은 레이트 리밋·서킷 차단·재승인 없이 안전하게 결과를 재반환합니다.

- **세션 데드라인 (`sessionTimeout`)**: 세션 전체 실행 시한 초과 시 즉시 `SESSION_TIMEOUT`으로 차단하고, 실행 시점 잔여 세션 시간을 개별 도구 타임아웃 상한으로 적용
- **접근 등급 격리 (`AccessLevel`)**: `READ_ONLY` 세션에서 `MUTATING` 도구 호출 차단 (`ACCESS_DENIED`), 미등록 도구 차단 (`UNREGISTERED_TOOL`)
- **호스트 스코프 바인딩 (`boundParameters`)**: `accountId`, `disposalId` 등 테넌트·리소스 식별자를 세션 컨텍스트에서 강제 주입하며, 모델 인자의 스코프 덮어쓰기 차단 (`SCOPE_VIOLATION`)
- **선행 의존성 강제 (`requires`)**: 도구 간 실행 순서를 DAG 조건으로 강제 (`PREREQUISITE_NOT_MET`)
- **선언적 인자 규칙 (`DeclarativeDenyRule`, `DenyRules`)**:
  - 대소문자 무시 재귀 금지 키(`FORBID_KEYS`), 허용 키 화이트리스트(`ALLOWED_KEYS`), 정수 범위(`INTEGER_RANGE`), 값 정규식 패턴 차단(`FORBID_VALUE_PATTERN`) (`POLICY_DENIED`)
  - 4종 규칙 모두 `contracts/tool-policy-v1.schema.json`과 양방향 직렬화되며, 비선언적 커스텀 람다나 비호환 외부 정규식 플래그는 직렬화 시 fail-closed 차단
- **공통 정책 번들 (`ToolPolicyBundle`, `PolicyBundleDiff`, `contracts/tool-policy-bundle-v1.schema.json`)**:
  - 복수 도구 정책과 세션 기본값(`maxAccessLevel`, `maxTotalCalls`, `sessionTimeoutMs`, `enforcementMode`)을 단일 JSON 파일로 외부화하여 Java와 Python이 바이트 단위로 동일한 정규화 SHA-256 다이제스트(`toCanonicalDigest()` / `canonical_digest()`)로 공유
  - 로드 시점에 중복 도구명·미존재 `requires` 대상·DAG 순환 의존성(3-color DFS)·미정의 오타 필드를 즉시 검증하고, Spring Boot에서는 `toolguard.policy-bundle-location`으로 기동 시 자동 로딩
  - `PolicyBundleDiff.compare(base, target)` / `bundle.diff(target)`: 두 정책 번들을 비교해 권한 승격·승인/멱등성 해제·스코프/선행조건/거부 규칙 축소·예산/복원력 완화·`ENFORCE -> SHADOW` 전환 등 모든 변경을 `RELAXATION` / `TIGHTENING` / `INFO`로 자동 분류하고 텍스트·JSON·PR 리뷰용 Markdown으로 출력
- **Shadow / Dry-Run 점진 적용 감사 모드 (`EnforcementMode`: `ENFORCE` | `SHADOW`)**:
  - 신규 정책을 프로덕션에 단계적으로 도입할 때 세션 기본값(`EnforcementMode.SHADOW`)뿐 아니라 개별 `ToolPolicy.enforcementMode` / `@GuardedTool(enforcementMode = ToolEnforcementMode.SHADOW | ENFORCE)`로 **도구별 오버라이드**를 지정할 수 있습니다. 기존 도구는 `ENFORCE`로 유지하면서 신규 도구만 `SHADOW` 카나리 배포하거나, 반대로 `SHADOW` 세션에서 고위험 `MUTATING` 도구만 `ENFORCE`로 고정할 수 있습니다(`null`/`INHERIT` 시 세션 기본값 상속, JSON 계약 생략으로 기존 번들 SHA-256 호환 유지).
  - 정책·운영 위반 7종(`PREREQUISITE_NOT_MET`, `POLICY_DENIED`, `MISSING_IDEMPOTENCY_KEY`, `CALL_BUDGET_EXCEEDED`, `CIRCUIT_OPEN`, `RATE_LIMITED`, `APPROVAL_REQUIRED`)은 실행 차단 대신 `shadowed=true` 감사 이벤트·`toolguard.tool.shadow_violations` 전용 메트릭·`toolguard.shadow.*` OTel 스팬으로 기록하고 실행을 진행합니다(리스너 오류가 실트래픽을 깨뜨리지 않도록 격리).
  - 핵심 격리·무결성 경계 5종(`UNREGISTERED_TOOL`, `ACCESS_DENIED`, `SCOPE_VIOLATION`, `IDEMPOTENCY_CONFLICT`, `SESSION_TIMEOUT`)은 세션/도구 `SHADOW` 모드에서도 항상 fail-closed 차단 유지
- **슬라이딩 윈도우 레이트 리미터 (`ToolRateLimiter` → `RATE_LIMITED`)**:
  - `(scopeKey, toolName)`별 `maxCalls` / `window` 슬라이딩 윈도우 로그 제한
  - `InMemoryToolRateLimiter`(유계 LRU) 및 `RedisToolRateLimiter`(단일 키 Sorted Set + Lua 원자 스크립트, Redis Cluster 호환) 제공
- **3-상태 서킷 브레이커 (`ToolCircuitBreaker` → `CIRCUIT_OPEN`)**:
  - `CLOSED` / `OPEN` / `HALF_OPEN` 상태 머신으로 `PENDING`(타임아웃·`UncertainExecutionException`) 및 미처리 예외가 연속 임계치에 도달하면 즉시 차단하고, 도메인 `REJECTED`·`COMPLETED`는 정상 응답으로 간주해 실패 카운트를 초기화
  - `HALF_OPEN` 단일 프로브 제어 및 `releasePermission` 해제 지원 (`InMemoryToolCircuitBreaker` 및 프로브 장애 자동 복구용 `probeLeaseTimeout`이 포함된 `RedisToolCircuitBreaker` Lua 원자 구현)
- **영속·분산 Human-in-the-Loop 승인 게이트 (`ApprovalGate`, `ManageableApprovalGate`)**:
  - `requireApproval(true)` 고정 승인 및 `requireApprovalWhen(...)` 조건부 동적 승인, fail-closed 기본값(`ApprovalGate.DENY_ALL`)
  - `(scopeKey, toolName, payloadDigest)` SHA-256 바인딩·TTL 만료·1회 소비(동일 `requestId`+동일 인자 멱등 재시도 허용)로 승인 후 인자 변조 및 재사용 차단
  - 미승인 호출 시 민감 인자가 마스킹된 `PENDING` `ApprovalTicket` 자동 발급 및 `listPending` / `approveTicket` / `rejectTicket` / `revoke` / `purgeExpiredBefore` 지원
  - 구현체: `InMemoryApprovalGate`, `JdbcApprovalGate`(PostgreSQL/MariaDB/H2), `RedisApprovalGate`(Lua 원자 소비), `SQLiteApprovalGate`(Python)
- **호출 예산 (`maxTotalCalls`, `maxCalls`)**: 세션 전체·도구별 호출 상한 초과 차단 (`CALL_BUDGET_EXCEEDED`)

### 2. Execution: 영속 멱등 실행, 가상 스레드 타임아웃 및 보존 정리 (`ToolExecutionStore`, `ToolGuardRetentionCleaner`)

`MUTATING` 도구 호출 시 네트워크 타임아웃·응답 유실·중복 재시도로 인한 중복 쓰기와 상태 불일치를 방지합니다.

- **멱등성 키 강제 및 교차 언어 다이제스트**: `requireIdempotencyKey` 활성화 시 `requestId` 누락 차단 (`MISSING_IDEMPOTENCY_KEY`), `(scopeKey, toolName, requestId)`와 `CanonicalDigest.sha256`으로 실행 상태 추적 (`contracts/canonical-digest-vectors-v1.json`으로 Java↔Python 바이트 동등성 검증)
- **결정론적 재생, 리플레이 원장 동기화 및 충돌 감지**:
  - 완료된 `requestId` + 동일 인자 재호출 → 하위 도구 재실행 없이 저장 결과 반환 (`replayed = true`)하며 새 세션의 `EvidenceLedger`에도 근거 자동 동기화
  - 동일 `requestId` + 상이한 인자 재호출 → 즉시 차단 (`IDEMPOTENCY_CONFLICT`, 예산·`HALF_OPEN` 프로브 슬롯 롤백)
- **Java 21 가상 스레드 실행 타임아웃 (`executionTimeout` → `PENDING`) & 불확실 실패 격리 (`UncertainExecutionException`)**:
  - `executionTimeout` 초과 시 가상 스레드(`Thread.ofVirtual()`)에 인터럽트를 보내고 자동으로 `UncertainExecutionException` → `PENDING`으로 전환
  - 원격 커밋 여부를 판별할 수 없는 경우 임의 성공 처리하지 않고 `PENDING` 상태로 영속화하여 재시작 이후 안전하게 재개
- **실행 스토어 및 보존 정리기**:
  - `InMemoryToolExecutionStore`: 256-stripe 고정 락 + 충돌 없는 복합 키 + `maxEntries`/`entryTtl` LRU/TTL 축출
  - `JdbcToolExecutionStore`: `SELECT ... FOR UPDATE` 행 잠금, `lockTimeout`(타임아웃 시 `PENDING`), `purgeTerminalBefore(Instant)` 및 `(status, updated_at_ms)` 인덱스 지원 (PostgreSQL / MariaDB / H2)
  - `RedisToolExecutionStore`: 충돌 없는 SHA-256 키, `SET NX PX` 분산 락, Lua 원자적 펜싱 쓰기(`FENCED_SET_SCRIPT`) 및 Lua 락 해제
  - `ToolGuardRetentionCleaner`: `toolguard.retention.*` 설정으로 완료 실행 기록·만료 승인 티켓을 주기적으로 자동 정리

### 3. Post-Execution, Observability & Schema Export: 근거 원장·시크릿 유출 차단·관측성·도구 스키마 자동 생성

도구 실행 결과를 불변 근거로 기록하고, 최종 구조화 출력 검증·관측성(OpenTelemetry/Micrometer/JSONL 파일 싱크)·LLM 도구 스키마 자동 내보내기를 제공합니다.

- **도구 반환값 시크릿 자동 마스킹·위생화 (`ToolResultSanitizer`)**:
  - 다운스트림 도구가 반환한 `ToolExecutionOutcome.facts`·`message`(및 `UncertainExecutionException` `PENDING` 사유·리플레이 결과)가 `EvidenceLedger`나 LLM 컨텍스트로 전달되기 전에 민감 키·Bearer 토큰·API 키·멀티라인 PEM 개인키 전체 블록·커스텀 정규식을 멱등하게 `[REDACTED]` 마스킹하고, `maxStringLength`·`maxCollectionItems`로 과대 응답을 트런케이션합니다(`toolguard.result-sanitizer.*`로 Spring Boot 자동 구성 지원).
- **불변 근거 원장 (`EvidenceLedger`)**: 모든 도구 실행 결과를 순번(`E1`, `E2`, ...)과 Canonical SHA-256 다이제스트로 호스트 측 원장에 자동 기록
- **출력·시크릿 유출 검증 및 자가수정 루프 (`OutputVerifier`, `VerifiedAgentRunner`)**:
  - 필수 도구 실행 여부, 근거 ID 시퀀스 일치, 도메인 불변식(Invariant) 검증
  - `forbidDefaultSecrets()`, `forbidOutputKeys(...)`, `forbidOutputPattern(...)`으로 최종 `AgentOutput`의 결론·속성 중첩 구조(값과 Map/Dict 키 모두) 내 Bearer 토큰, API 키(`sk-`, `ghp_`, `AKIA` 등), PEM 개인키, 민감 키 유출을 값 미노출 상태(`attributes.<key>`)로 차단(`SECRET_LEAK_DETECTED`, `FORBIDDEN_OUTPUT_KEY`, `FORBIDDEN_OUTPUT_PATTERN`)하고 `maxAttempts` 내에서 자가수정 유도
- **구조화 감사 로깅, 스레드 안전 JSONL 파일 싱크 및 선택적 OpenTelemetry 트레이싱**:
  - `AuditLogFormatter`: `contracts/audit-event-v1.schema.json` 호환 JSONL / 세션 JSON / Markdown(`Shadowed` 집계 및 `SHADOW:<CODE>` 포함) 직렬화 및 중첩 깊이 상한(`MAX_DEPTH=64`)·배열 포함 민감 키 재귀 `[REDACTED]` 마스킹
  - `JsonlFileAuditSink` (Java & Python): 멀티스레드 환경에서도 라인 인터리빙 없이 감사 이벤트와 근거 레코드를 append-only JSONL 파일로 안전하게 기록 (`toolguard.audit.jsonl-file-path`로 Spring Boot 자동 구성 지원)
  - `OpenTelemetryToolExecutionListener` (Spring Boot Starter, `compileOnly io.opentelemetry:opentelemetry-api`): 클래스패스에 OpenTelemetry가 있을 때만 자동 등록되어 `toolguard.tool.<name>` / `toolguard.shadow.<name>` 내부 스팬, `toolguard.*` 속성, `toolguard.shadow_violation` 이벤트를 발행
- **정책 기반 도구 스키마 자동 생성 (`ToolSchemaExporter` / `msa_toolguard.schema`)**:
  - `ToolPolicy`, `ToolPolicyBundle`, `ToolSession`에서 MCP `2025-03-26` `tools/list`(`annotations`: `readOnlyHint`, `destructiveHint`, `idempotentHint` 포함), OpenAI Function Calling, Anthropic Tools JSON Schema를 자동 생성 (Java↔Python 바이트 동일 출력)
  - `boundParameters`·`FORBID_KEYS` 자동 제거, `ALLOWED_KEYS`(`additionalProperties: false`)·`INTEGER_RANGE` 반영, `requireIdempotencyKey` 시 `requestId` 필수 속성 자동 주입, `READ_ONLY` 세션에서 `MUTATING` 도구 기본 숨김

---

## 빠른 시작 (Quick Start)

### 1. Gradle 의존성 설정

로컬 개발 환경에서는 `mavenLocal()`을, CI·컨테이너 빌드에서는 `v*` 태그로 배포되는 **GitHub Packages**의 불변 버전을 참조합니다.

```groovy
repositories {
    mavenLocal()
    maven {
        url = uri('https://maven.pkg.github.com/MSbtff/msa-toolguard')
        credentials {
            username = System.getenv('GITHUB_ACTOR') ?: findProperty('gpr.user') ?: ''
            password = System.getenv('GITHUB_TOKEN') ?: findProperty('gpr.key') ?: ''
        }
    }
    mavenCentral()
}

dependencies {
    implementation 'io.github.msbtff:toolguard-spring-boot-starter:0.1.2'
    testImplementation 'io.github.msbtff:toolguard-test-fixtures:0.1.2'
}
```

### 2. Spring Boot 프로퍼티 (`application.yml`)

`toolguard.store.type`(`in-memory` | `jdbc` | `redis`), `toolguard.approval.type`(`deny-all` | `in-memory` | `jdbc` | `redis`), `toolguard.resilience.type`(`in-memory` | `redis`), `toolguard.retention.*`, `toolguard.policy-bundle-location`으로 백엔드 구성을 선언적으로 전환할 수 있습니다.

```yaml
toolguard:
  enabled: true
  default-access-level: READ_ONLY
  default-enforcement-mode: ENFORCE
  default-max-total-calls: 20
  default-session-timeout: 60s
  policy-bundle-location: classpath:toolguard-policies.json
  store:
    type: jdbc
    in-memory:
      max-entries: 10000
      entry-ttl: 24h
    jdbc:
      table-name: toolguard_executions
      initialize-schema: true
      lock-timeout: 10s
    redis:
      key-prefix: "toolguard:exec:"
      lock-ttl: 30s
      lock-acquire-timeout: 10s
      state-ttl: 24h
  approval:
    type: jdbc
    auto-pending-ticket-ttl: 15m
    in-memory:
      max-grants: 10000
    jdbc:
      table-name: toolguard_approvals
      initialize-schema: true
      lock-timeout: 10s
    redis:
      key-prefix: "toolguard:approval:"
  resilience:
    type: redis
    in-memory:
      max-buckets: 10000
      max-circuits: 10000
    redis:
      rate-limiter-key-prefix: "toolguard:rl:"
      circuit-breaker-key-prefix: "toolguard:cb:"
      probe-lease-timeout: 30s
      circuit-state-ttl: 24h
  retention:
    enabled: true
    execution-retention: 7d
    approval-retention: 7d
    purge-interval: 1h
  audit:
    enabled: true
    jsonl-file-path: logs/toolguard-audit.jsonl
    jsonl-flush-on-write: true
  tracing:
    enabled: true
    instrumentation-name: io.github.msbtff.toolguard
  result-sanitizer:
    enabled: true
    redact-default-secrets: true
    max-string-length: 4096
    max-collection-items: 100
```

### 3. `@GuardedTool` 등록, 복원력·승인·세션 실행

도구 메서드에 `@GuardedTool`을 선언하면 스코프 바인딩, 금지/허용 키, 멱등성, 승인, 타임아웃, 레이트 리밋, 서킷 브레이커, 도구별 `enforcementMode`(`INHERIT` | `ENFORCE` | `SHADOW`) 오버라이드를 선언적으로 적용할 수 있습니다.

```java
@Component
public class DisposalTools {

    @GuardedTool(
        name = "get_disposal",
        accessLevel = AccessLevel.READ_ONLY,
        maxCalls = 2,
        boundParameters = {"accountId", "disposalId"},
        forbidKeys = {"authorization", "api_key"},
        rateLimitMaxCalls = 10,
        rateLimitWindowMs = 60000
    )
    public ToolExecutionOutcome getDisposal(Map<String, Object> args) {
        return ToolExecutionOutcome.completed(Map.of(
            "disposalId", args.get("disposalId"),
            "status", "PENDING"
        ));
    }

    @GuardedTool(
        name = "retry_disposal",
        accessLevel = AccessLevel.MUTATING,
        requires = {"get_disposal"},
        boundParameters = {"accountId", "disposalId"},
        allowedKeys = {"mode"},
        idempotency = IdempotencyMode.REQUIRED,
        requireApproval = true,
        timeoutMs = 3000,
        rateLimitMaxCalls = 5,
        rateLimitWindowMs = 60000,
        circuitBreakerFailureThreshold = 3,
        circuitBreakerOpenDurationMs = 30000
    )
    public ToolExecutionOutcome retryDisposal(Map<String, Object> args) {
        return ToolExecutionOutcome.completed(Map.of("status", "COMPLETED"));
    }
}
```

자동 구성된 `ToolSessionFactory`(공유 `ToolExecutionStore`, `ApprovalGate`, `ToolRateLimiter`, `ToolCircuitBreaker`, 감사·Micrometer 리스너 자동 주입)로 세션을 만들고, `ToolSchemaExporter`로 LLM에 전달할 도구 스키마를 즉시 추출합니다.

```java
ToolSession.Builder builder = toolSessionFactory.newSession("account-" + accountId)
    .maxAccessLevel(AccessLevel.MUTATING)
    .bindParameter("accountId", accountId)
    .bindParameter("disposalId", disposalId);

AnnotatedToolBinder.registerAll(builder, disposalTools);
ToolSession session = builder.build();

String mcpToolsJson = ToolSchemaExporter.toJson(ToolSchemaExporter.toMcpTools(session));
ToolExecutionOutcome detail = session.execute("get_disposal", Map.of());
ToolExecutionOutcome retried = session.execute("retry_disposal", Map.of("mode", "safe"), "req-uuid-1");
```

실행 결과, 정책 위반(`RATE_LIMITED`, `CIRCUIT_OPEN`, `APPROVAL_REQUIRED` 포함), 섀도 위반, 핸들러 장애 이벤트는 SLF4J 감사 로그(`WARN`/`INFO`), JSONL 감사 파일(`JsonlFileAuditSink`), Micrometer 메트릭(`toolguard.tool.calls`, `toolguard.tool.violations`, `toolguard.tool.shadow_violations`, `toolguard.tool.duration`), 선택적 OpenTelemetry 스팬(`OpenTelemetryToolExecutionListener`)으로 자동 발행됩니다.

### 4. 근거·시크릿 유출 검증 및 자가수정 루프 (`VerifiedAgentRunner`)

`OutputVerifier.builder().forbidDefaultSecrets()`를 함께 활성화하면 근거 불일치뿐 아니라 최종 출력 내 시크릿 유출까지 결정론적으로 차단하고 자가수정을 유도합니다.  
외부 LLM·인프라 없이 단독 실행 가능한 전체 예제(정책 번들 라운드트립 + MCP 스키마 추출 + 시크릿 유출 차단 자가수정 + HITL 티켓 승인 + 가상 스레드 타임아웃 `PENDING` 복구 + 마스킹 감사 마크다운)는 [`DisposalGuardSample.java`](samples/src/main/java/io/github/msbtff/toolguard/samples/DisposalGuardSample.java)에서 확인할 수 있습니다.

```java
OutputVerifier verifier = OutputVerifier.builder()
    .requireExactEvidenceOrder(true)
    .requireToolExecuted("get_disposal")
    .requireToolExecuted("get_stock_movements")
    .forbidDefaultSecrets()
    .addInvariant(
        "MATCHED_CONCLUSION",
        (out, ledger) -> Boolean.TRUE.equals(ledger.find("E2").orElseThrow().facts().get("matched"))
            && "matched".equals(out.conclusion()),
        "결론이 재고 이동 근거와 일치해야 합니다.",
        "E2에서 이동이 확인되었으므로 conclusion을 'matched'로 수정하세요."
    )
    .build();

VerifiedAgentRunner runner = VerifiedAgentRunner.builder(verifier).maxAttempts(3).build();

VerifiedRunResult result = runner.runOrThrow(session, (s, priorFailures, attempt) -> {
    String repairPrompt = priorFailures.isEmpty()
        ? ""
        : VerifiedAgentRunner.formatRepairFeedback(VerificationResult.fail(priorFailures), s.evidenceLedger());
    return callLlmAndReturnStructuredOutput(s, repairPrompt);
});
```

### 5. Python MCP / A2A 하네스 (`python/`)

`python/`(`msa_toolguard`)은 Java 코어와 동일한 정책 번들·선언적 규칙·승인 티켓·복원력·시크릿 차단·VCR 카세트·도구 스키마 자동 생성을 순수 Python 표준 라이브러리로 구현합니다. `LoopbackMcpServer.for_bundle(...)` 또는 `LoopbackMcpServer.for_session(session)`은 등록된 정책에서 `tools/list` JSON Schema를 자동 생성합니다.

```python
from msa_toolguard import (
    LoopbackMcpServer,
    SQLiteApprovalGate,
    SQLiteToolExecutionStore,
    ToolExecutionOutcome,
    ToolPolicyBundle,
)

bundle = ToolPolicyBundle.load("policies.json")
store = SQLiteToolExecutionStore("toolguard_exec.db")
gate = SQLiteApprovalGate("toolguard_approvals.db", auto_pending_ticket_ttl_seconds=900)

handlers = {
    "get_disposal": lambda args: ToolExecutionOutcome.completed(
        {"disposalId": args["disposalId"], "status": "PENDING"}
    ),
    "retry_disposal": lambda args: ToolExecutionOutcome.completed({"retried": True}),
}

with LoopbackMcpServer.for_bundle(
    bundle,
    handlers,
    session_kwargs={
        "scope_key": "account-7",
        "bound_parameters": {"accountId": 7, "disposalId": "disp-7"},
        "execution_store": store,
        "approval_gate": gate,
    },
) as server:
    config = server.config()
```

### 6. 결정론적 Record/Replay VCR 테스트 (`toolguard-test-fixtures` & Python `vcr.py`)

Java `ToolTranscriptRecorder`와 Python `msa_toolguard.ToolTranscriptRecorder` 모두 버전드 JSON VCR 카세트(`cassetteVersion: 1`)로 도구 호출을 녹화·재생하며, 민감 키(`[REDACTED]`)를 자동 마스킹해 외부 LLM·네트워크 없이 회귀 테스트를 실행할 수 있습니다. ([`ReplayHarnessTest.java`](toolguard-test-fixtures/src/test/java/io/github/msbtff/toolguard/testing/ReplayHarnessTest.java), [`test_vcr.py`](python/tests/test_vcr.py))

### 7. 운영 CLI (`python -m msa_toolguard`) & Spring Boot Actuator (`/actuator/toolguard`)

- **Python CLI**: CI 정책 검증·다이제스트 산출·정책 번들 보안 회귀 Diff·도구 스키마 생성·JSONL 감사 로그 검증/섀도 위반 요약·SQLite HITL 승인 티켓 운영을 지원합니다.

```bash
PYTHONPATH=python/src python3 -m msa_toolguard validate policies.json --json
PYTHONPATH=python/src python3 -m msa_toolguard digest policies.json
PYTHONPATH=python/src python3 -m msa_toolguard diff policies-v1.json policies-v2.json --format markdown --fail-on-relaxation
PYTHONPATH=python/src python3 -m msa_toolguard export-schema policies.json --format mcp --pretty
PYTHONPATH=python/src python3 -m msa_toolguard audit verify logs/toolguard-audit.jsonl --check-secrets
PYTHONPATH=python/src python3 -m msa_toolguard audit summary logs/toolguard-audit.jsonl --format markdown --fail-on-shadow
PYTHONPATH=python/src python3 -m msa_toolguard approvals list --db toolguard_approvals.db
PYTHONPATH=python/src python3 -m msa_toolguard approvals approve <approval-id> --db toolguard_approvals.db --approver ops-lead --ttl-seconds 300
```

- **Spring Boot Actuator (`/actuator/toolguard`)**: `spring-boot-actuator`가 클래스패스에 있을 때 자동 활성화되어 런타임 설정·`defaultEnforcementMode`·로드된 `ToolPolicyBundle` 다이제스트·대기 승인 티켓 조회(`GET /actuator/toolguard`, `GET /actuator/toolguard/approvals`, `GET /actuator/toolguard/bundle`)와 티켓 승인·거절·철회·보존 정리(`POST /actuator/toolguard/{approve|reject|revoke|purge}`)를 제공합니다.

---

## 모듈 구성

| 모듈 | 역할 | 의존성 |
|---|---|---|
| `toolguard-core` | 정책·선언적 `DenyRules`·`ToolPolicyBundle`·`PolicyBundleDiff`·`EnforcementMode`(ENFORCE/SHADOW)·`ToolSchemaExporter`·예산·스코프·HITL `ApprovalGate`·`ToolRateLimiter`·`ToolCircuitBreaker`·가상 스레드 타임아웃·`ToolResultSanitizer`·근거 원장·시크릿 유출 차단 `OutputVerifier`·`VerifiedAgentRunner`·`AuditLogFormatter`·`JsonlFileAuditSink`·멱등 실행 코어 | 순수 Java 21 (외부 런타임 의존성 없음) |
| `toolguard-spring-boot-starter` | Spring Boot 4 AutoConfiguration, `@GuardedTool`, `Jdbc/RedisToolExecutionStore`, `Jdbc/RedisApprovalGate`, `RedisToolRateLimiter`, `RedisToolCircuitBreaker`, `ToolGuardRetentionCleaner`, 선택적 `/actuator/toolguard` 엔드포인트, SLF4J 감사 로그, `JsonlFileAuditSink` 자동 구성, Micrometer 메트릭, 선택적 `OpenTelemetryToolExecutionListener` | Spring Boot 4.1+, JDBC/Redis/Actuator/Micrometer/OpenTelemetry (optional) |
| `toolguard-test-fixtures` | Record/Replay(VCR) 하네스 및 정책·근거 검증 JUnit 5 단언 유틸 | JUnit 5 |
| `samples` | 외부 MSA·LLM 없이 단독 실행 가능한 정책 번들·Shadow/Dry-Run·MCP 스키마·시크릿 차단·HITL 티켓·타임아웃·자가수정·JSONL/Markdown 감사로그 데모 | `toolguard-core`, `toolguard-test-fixtures` |
| `python/` | Phase 2 Python MCP/A2A Harness SDK (`msa_toolguard`: 정책 번들·SQLite 스토어/승인 게이트·복원력·시크릿 검증·VCR·스키마 자동 생성·`python -m msa_toolguard` CLI·MCP/A2A 루프백 하네스) | 순수 Python 3.10+ 표준 라이브러리 |
| `contracts/` | Java와 Python SDK가 공유하는 언어 중립 JSON Schema 계약(`tool-policy-v1`, `tool-policy-bundle-v1`, `evidence-record-v1`, `audit-event-v1`) 및 SHA-256 교차 검증 골든 벡터(`canonical-digest-vectors-v1.json`) | 언어 중립 |
| `.agents/hooks/` | `toolguard-core` 순수성·시크릿 차단(`PreToolUse`) 및 `contracts/` 계약 검증(`Stop`) 훅 | 순수 Python 3 |

## 빌드 및 테스트

```bash
./gradlew unitTest
./gradlew jacocoTestCoverageVerification
./gradlew check
./gradlew publishToMavenLocal
PYTHONPATH=python/src python3 -m unittest discover -s python/tests -v
python3 -m unittest discover -s .agents/hooks -p 'test_*.py' -v
```
