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
