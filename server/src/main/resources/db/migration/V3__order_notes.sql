CREATE TABLE order_note (
    id BIGSERIAL PRIMARY KEY,
    order_id BIGINT NOT NULL REFERENCES cleaning_order(id) ON DELETE CASCADE,
    author_user_id BIGINT REFERENCES app_user(id) ON DELETE SET NULL,
    kind VARCHAR(30) NOT NULL
        CHECK (kind IN ('cleaner_report', 'quality_review')),
    content TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX order_note_order_created_idx
    ON order_note(order_id, created_at, id);
