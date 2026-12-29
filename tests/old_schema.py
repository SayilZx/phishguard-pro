"""
The database schema of commit fe66fe0, used by the migration tests.

Written from ``git show fe66fe0:backend/community_db/models.py``.
"""

OLD_SCHEMA = """
CREATE TABLE api_consumers (
    id SERIAL PRIMARY KEY,
    api_token VARCHAR(128) NOT NULL UNIQUE,
    org_name VARCHAR(256) NOT NULL,
    email VARCHAR(256),
    is_active BOOLEAN NOT NULL,
    rate_limit_rpm INTEGER,
    total_requests BIGINT NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    last_seen_at TIMESTAMP WITH TIME ZONE,
    CONSTRAINT uq_api_consumers_token UNIQUE (api_token)
);
CREATE INDEX ix_api_consumers_api_token ON api_consumers (api_token);
CREATE INDEX ix_api_consumers_is_active ON api_consumers (is_active);

CREATE TABLE phishing_reports (
    id SERIAL PRIMARY KEY,
    url VARCHAR(2048),
    message_text TEXT,
    message_embedding JSON,
    attack_types JSON NOT NULL,
    url_score FLOAT,
    nlp_score FLOAT,
    combined_score FLOAT,
    confidence FLOAT NOT NULL,
    report_count INTEGER NOT NULL,
    source VARCHAR(32) NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL
);
CREATE INDEX ix_phishing_reports_url ON phishing_reports (url);
CREATE INDEX ix_phishing_reports_confidence ON phishing_reports (confidence);

CREATE TABLE scan_records (
    id SERIAL PRIMARY KEY,
    url_scanned VARCHAR(2048),
    message_scanned VARCHAR(1000),
    url_score FLOAT,
    nlp_score FLOAT,
    similarity_score FLOAT,
    combined_score FLOAT NOT NULL,
    verdict VARCHAR(16) NOT NULL,
    cues_detected JSON NOT NULL,
    scan_type VARCHAR(16) NOT NULL,
    ip_address VARCHAR(45),
    scanned_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL
);
CREATE INDEX ix_scan_records_scanned_at ON scan_records (scanned_at);
CREATE INDEX ix_scan_records_verdict ON scan_records (verdict);
CREATE INDEX ix_scan_records_url ON scan_records (url_scanned);
"""

# The fixed token that scripts/seed_database.py inserted in commit fe66fe0.
# Joined here so that a search for the whole string finds no usable copy.
PUBLISHED_SEED_TOKEN = "-".join(
    ["phishguard", "test", "token", "dev", "only", "do", "not", "use", "in", "production"]
)

# The schema of commit 42ce99b, the last one before accounts.
# Written by SQLAlchemy from ``backend/community_db/models.py`` of that commit.
SCHEMA_BEFORE_ACCOUNTS = """
CREATE TABLE api_consumers (
    id SERIAL NOT NULL,
    token_hash VARCHAR(64) NOT NULL,
    org_name VARCHAR(256) NOT NULL,
    email VARCHAR(256),
    is_active BOOLEAN NOT NULL,
    rate_limit_rpm INTEGER,
    total_requests BIGINT NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    last_seen_at TIMESTAMP WITH TIME ZONE,
    PRIMARY KEY (id),
    CONSTRAINT uq_api_consumers_token_hash UNIQUE (token_hash)
);
CREATE INDEX ix_api_consumers_is_active ON api_consumers (is_active);
CREATE TABLE phishing_reports (
    id SERIAL NOT NULL,
    url VARCHAR(2048),
    message_text TEXT,
    message_embedding JSON,
    attack_types JSON NOT NULL,
    url_score FLOAT,
    nlp_score FLOAT,
    combined_score FLOAT,
    confidence FLOAT NOT NULL,
    report_count INTEGER NOT NULL,
    source VARCHAR(32) NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    PRIMARY KEY (id)
);
CREATE INDEX ix_phishing_reports_confidence ON phishing_reports (confidence);
CREATE INDEX ix_phishing_reports_url ON phishing_reports (url);
CREATE TABLE scan_records (
    id SERIAL NOT NULL,
    url_scanned VARCHAR(2048),
    message_scanned VARCHAR(1000),
    url_score FLOAT,
    nlp_score FLOAT,
    similarity_score FLOAT,
    combined_score FLOAT NOT NULL,
    verdict VARCHAR(16) NOT NULL,
    cues_detected JSON NOT NULL,
    scan_type VARCHAR(16) NOT NULL,
    ip_address VARCHAR(45),
    scanned_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    consumer_id INTEGER,
    reported_at TIMESTAMP WITH TIME ZONE,
    report_confirmed BOOLEAN,
    PRIMARY KEY (id),
    CONSTRAINT fk_scan_records_consumer_id FOREIGN KEY(consumer_id) REFERENCES api_consumers (id) ON DELETE SET NULL
);
CREATE INDEX ix_scan_records_consumer_scanned ON scan_records (consumer_id, scanned_at);
CREATE INDEX ix_scan_records_scanned_at ON scan_records (scanned_at);
CREATE INDEX ix_scan_records_url ON scan_records (url_scanned);
CREATE INDEX ix_scan_records_verdict ON scan_records (verdict);
"""

# The account tables of commit cc5466a, the last one before the email address could be changed.
# Written by SQLAlchemy in the same way.
ACCOUNTS_BEFORE_EMAIL_CHANGE = """
CREATE TABLE users (
    id SERIAL NOT NULL,
    email VARCHAR(254) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    confirmed_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    PRIMARY KEY (id),
    CONSTRAINT uq_users_email UNIQUE (email)
);
CREATE TABLE email_links (
    id SERIAL NOT NULL,
    code_hash VARCHAR(64) NOT NULL,
    user_id INTEGER NOT NULL,
    purpose VARCHAR(16) NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    used_at TIMESTAMP WITH TIME ZONE,
    PRIMARY KEY (id),
    CONSTRAINT uq_email_links_code_hash UNIQUE (code_hash),
    CONSTRAINT fk_email_links_user_id FOREIGN KEY(user_id) REFERENCES users (id) ON DELETE CASCADE
);
CREATE INDEX ix_email_links_user_id ON email_links (user_id);
CREATE TABLE known_browsers (
    id SERIAL NOT NULL,
    user_id INTEGER NOT NULL,
    id_hash VARCHAR(64) NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    PRIMARY KEY (id),
    CONSTRAINT uq_known_browsers_user_id_hash UNIQUE (user_id, id_hash),
    CONSTRAINT fk_known_browsers_user_id FOREIGN KEY(user_id) REFERENCES users (id) ON DELETE CASCADE
);
CREATE TABLE user_sessions (
    id SERIAL NOT NULL,
    id_hash VARCHAR(64) NOT NULL,
    user_id INTEGER NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    last_used_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    PRIMARY KEY (id),
    CONSTRAINT uq_user_sessions_id_hash UNIQUE (id_hash),
    CONSTRAINT fk_user_sessions_user_id FOREIGN KEY(user_id) REFERENCES users (id) ON DELETE CASCADE
);
CREATE INDEX ix_user_sessions_user_id ON user_sessions (user_id);
ALTER TABLE api_consumers ADD COLUMN user_id INTEGER;
ALTER TABLE api_consumers ADD CONSTRAINT fk_api_consumers_user_id
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE;
CREATE INDEX ix_api_consumers_user_id ON api_consumers (user_id);
ALTER TABLE scan_records ADD COLUMN user_id INTEGER;
ALTER TABLE scan_records ADD CONSTRAINT fk_scan_records_user_id
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE;
CREATE INDEX ix_scan_records_user_scanned ON scan_records (user_id, scanned_at);
"""

# What the next version added: changing the email address.  Together with the two above this is
# the database of commit ecb0abe, the last one before the admin site.
EMAIL_CHANGE_BEFORE_ADMIN = """
ALTER TABLE users ADD COLUMN limit_key VARCHAR(64);
ALTER TABLE users ADD COLUMN limit_key_until TIMESTAMP WITH TIME ZONE;
ALTER TABLE email_links ADD COLUMN new_email VARCHAR(254);
CREATE TABLE given_up_addresses (
    id SERIAL NOT NULL,
    address_hash VARCHAR(64) NOT NULL,
    limit_key VARCHAR(64) NOT NULL,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    PRIMARY KEY (id),
    CONSTRAINT uq_given_up_addresses_address_hash UNIQUE (address_hash)
);
"""

# What the admin site added to the tables of the public app.  Together with the three above and
# create_admin_tables() this is the database of commit c6aecac, the last one before feedback.
ADMIN_BEFORE_FEEDBACK = """
ALTER TABLE users ADD COLUMN paused_at TIMESTAMP WITH TIME ZONE;
ALTER TABLE users ADD COLUMN checks_per_minute INTEGER;
ALTER TABLE api_consumers ADD COLUMN contact_note VARCHAR(200);
CREATE TABLE limit_hits (
    day DATE NOT NULL,
    kind VARCHAR(16) NOT NULL,
    count BIGINT NOT NULL,
    PRIMARY KEY (day, kind)
);
"""
