ALTER TABLE app_user DROP CONSTRAINT app_user_role_check;
ALTER TABLE app_user
    ADD CONSTRAINT app_user_role_check
    CHECK (role IN ('ceo', 'admin', 'manager', 'cleaner'));

CREATE TABLE role_request (
    id BIGSERIAL PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES app_user(id) ON DELETE CASCADE,
    requested_role VARCHAR(20) NOT NULL CHECK (requested_role IN ('admin', 'manager')),
    status VARCHAR(20) NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'approved', 'rejected')),
    requested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    reviewed_at TIMESTAMPTZ,
    reviewed_by BIGINT REFERENCES app_user(id) ON DELETE SET NULL,
    review_note VARCHAR(500)
);

CREATE UNIQUE INDEX role_request_one_pending_per_user_idx
    ON role_request(user_id) WHERE status = 'pending';
CREATE INDEX role_request_status_created_idx
    ON role_request(status, requested_at DESC);
