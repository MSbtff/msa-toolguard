CREATE TABLE IF NOT EXISTS toolguard_executions (
    scope_key       VARCHAR(191) NOT NULL,
    tool_name       VARCHAR(191) NOT NULL,
    request_id      VARCHAR(191) NOT NULL,
    payload_digest  VARCHAR(64)  NOT NULL,
    status          VARCHAR(32)  NOT NULL,
    evidence_id     VARCHAR(64),
    rejection_code  VARCHAR(128),
    message         TEXT,
    facts_json      TEXT         NOT NULL,
    created_at_ms   BIGINT       NOT NULL,
    updated_at_ms   BIGINT       NOT NULL,
    PRIMARY KEY (scope_key, tool_name, request_id)
);

CREATE INDEX IF NOT EXISTS idx_toolguard_executions_status_updated
    ON toolguard_executions (status, updated_at_ms);

CREATE TABLE IF NOT EXISTS toolguard_approvals (
    approval_id         VARCHAR(64)  NOT NULL,
    scope_key           VARCHAR(191) NOT NULL,
    tool_name           VARCHAR(191) NOT NULL,
    payload_digest      VARCHAR(64)  NOT NULL,
    status              VARCHAR(32)  NOT NULL,
    approver            VARCHAR(191),
    reason              TEXT,
    arguments_json      TEXT         NOT NULL,
    consumed_request_id VARCHAR(191),
    created_at_ms       BIGINT       NOT NULL,
    updated_at_ms       BIGINT       NOT NULL,
    expires_at_ms       BIGINT       NOT NULL,
    PRIMARY KEY (approval_id)
);

CREATE INDEX IF NOT EXISTS idx_toolguard_approvals_lookup
    ON toolguard_approvals (scope_key, tool_name, payload_digest, status);

CREATE INDEX IF NOT EXISTS idx_toolguard_approvals_status_updated
    ON toolguard_approvals (status, updated_at_ms);
