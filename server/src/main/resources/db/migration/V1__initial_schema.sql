CREATE TABLE app_user (
    id BIGSERIAL PRIMARY KEY,
    username VARCHAR(80) NOT NULL UNIQUE,
    full_name VARCHAR(160) NOT NULL,
    password_hash VARCHAR(300) NOT NULL,
    role VARCHAR(20) NOT NULL CHECK (role IN ('admin', 'manager', 'cleaner')),
    active BOOLEAN NOT NULL DEFAULT TRUE,
    must_change_password BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE app_session (
    id_hash CHAR(64) PRIMARY KEY,
    csrf_hash CHAR(64) NOT NULL,
    user_id BIGINT NOT NULL REFERENCES app_user(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX app_session_user_idx ON app_session(user_id);
CREATE INDEX app_session_expiry_idx ON app_session(expires_at);

CREATE TABLE client (
    id BIGSERIAL PRIMARY KEY,
    kind VARCHAR(20) NOT NULL DEFAULT 'private' CHECK (kind IN ('private', 'business')),
    name VARCHAR(160) NOT NULL,
    phone VARCHAR(50) NOT NULL,
    email VARCHAR(254),
    address VARCHAR(300) NOT NULL,
    notes VARCHAR(2000),
    archived_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX client_active_name_idx ON client(name) WHERE archived_at IS NULL;

CREATE TABLE cleaning_order (
    id BIGSERIAL PRIMARY KEY,
    client_id BIGINT NOT NULL REFERENCES client(id),
    cleaner_id BIGINT REFERENCES app_user(id),
    created_by BIGINT NOT NULL REFERENCES app_user(id),
    service_type VARCHAR(40) NOT NULL CHECK (service_type IN ('standard', 'deep', 'after_repair')),
    scheduled_at TIMESTAMPTZ NOT NULL,
    duration_minutes INTEGER NOT NULL CHECK (duration_minutes BETWEEN 30 AND 1440),
    area_sqm NUMERIC(10,2) NOT NULL CHECK (area_sqm > 0 AND area_sqm <= 100000),
    address VARCHAR(300) NOT NULL,
    special_requests VARCHAR(2000),
    estimated_price NUMERIC(12,2) NOT NULL CHECK (estimated_price >= 0),
    status VARCHAR(30) NOT NULL DEFAULT 'new'
        CHECK (status IN ('new', 'assigned', 'on_the_way', 'in_progress', 'completed', 'cancelled')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    version INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX cleaning_order_schedule_idx ON cleaning_order(scheduled_at);
CREATE INDEX cleaning_order_cleaner_schedule_idx ON cleaning_order(cleaner_id, scheduled_at);
CREATE INDEX cleaning_order_status_idx ON cleaning_order(status);

CREATE TABLE inventory_item (
    id BIGSERIAL PRIMARY KEY,
    name VARCHAR(160) NOT NULL,
    category VARCHAR(30) NOT NULL DEFAULT 'chemical'
        CHECK (category IN ('chemical', 'equipment', 'other')),
    unit VARCHAR(30) NOT NULL,
    quantity NUMERIC(12,3) NOT NULL DEFAULT 0 CHECK (quantity >= 0),
    min_quantity NUMERIC(12,3) NOT NULL DEFAULT 0 CHECK (min_quantity >= 0),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX inventory_item_name_idx ON inventory_item(name);

CREATE TABLE inventory_movement (
    id BIGSERIAL PRIMARY KEY,
    item_id BIGINT NOT NULL REFERENCES inventory_item(id),
    actor_user_id BIGINT REFERENCES app_user(id),
    order_id BIGINT REFERENCES cleaning_order(id),
    delta NUMERIC(12,3) NOT NULL CHECK (delta <> 0),
    reason VARCHAR(500) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX inventory_movement_created_idx ON inventory_movement(created_at DESC);
CREATE INDEX inventory_movement_order_idx ON inventory_movement(order_id);

CREATE TABLE audit_event (
    id BIGSERIAL PRIMARY KEY,
    actor_user_id BIGINT REFERENCES app_user(id) ON DELETE SET NULL,
    action VARCHAR(100) NOT NULL,
    entity_type VARCHAR(60),
    entity_id BIGINT,
    ip_address VARCHAR(80),
    details VARCHAR(1000),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX audit_event_created_idx ON audit_event(created_at DESC);
CREATE INDEX audit_event_actor_idx ON audit_event(actor_user_id, created_at DESC);
