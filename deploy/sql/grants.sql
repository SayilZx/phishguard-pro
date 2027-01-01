-- What each site may do in the database.  Run by tabbas-owner after every change of the
-- tables, and safe to repeat.  Everything is taken away first and given again in one
-- transaction, so a table that is not named here is open to neither site.
--
-- SELECT ... FOR UPDATE needs the right to change at least one column.  Rows that go with a
-- deleted account (ON DELETE CASCADE) need no right of the one who deletes the account.
--
-- When the app starts to write to another column of users, api_consumers, invitations or, for the admin
-- site, scan_records, name the column here.

BEGIN;

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC, "tabbas-web", "tabbas-admin";
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC, "tabbas-web", "tabbas-admin";
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC, "tabbas-web", "tabbas-admin";
REVOKE ALL ON SCHEMA public FROM PUBLIC, "tabbas-web", "tabbas-admin";
GRANT USAGE ON SCHEMA public TO "tabbas-web", "tabbas-admin";
-- PostgreSQL lets everybody run a new function, unless told otherwise
ALTER DEFAULT PRIVILEGES REVOKE ALL ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES REVOKE ALL ON SEQUENCES FROM PUBLIC;

-- --- The public site -------------------------------------------------------------------
-- Nothing on the tables admins, admin_*: it does not even know that they exist.

GRANT SELECT, INSERT, UPDATE, DELETE
    ON scan_records, phishing_reports, genuine_reports,
       user_sessions, email_links, known_browsers, given_up_addresses
    TO "tabbas-web";

-- Only an admin pauses an account or changes its limits
GRANT SELECT, DELETE ON users TO "tabbas-web";
GRANT INSERT (email, password_hash) ON users TO "tabbas-web";
GRANT UPDATE (email, password_hash, created_at, confirmed_at, limit_key, limit_key_until, google_check)
    ON users TO "tabbas-web";

GRANT SELECT, INSERT ON api_consumers TO "tabbas-web";
GRANT UPDATE (is_active, total_requests, last_seen_at) ON api_consumers TO "tabbas-web";

GRANT SELECT, INSERT, UPDATE ON limit_hits TO "tabbas-web";
GRANT SELECT ON site_corrections TO "tabbas-web";
-- Only an admin makes or cancels an invitation
GRANT SELECT, UPDATE (reserved_hash, reserved_until, used_at) ON invitations TO "tabbas-web";

-- The check against Google's list.  In stage 4 the counting moves to a service of its own
GRANT SELECT, INSERT, DELETE, UPDATE (used) ON known_list_account_usage TO "tabbas-web";
GRANT SELECT, INSERT, DELETE, UPDATE (kinds, expires_at) ON known_list_matches TO "tabbas-web";
GRANT SELECT, INSERT, UPDATE (used) ON known_list_usage TO "tabbas-web";
GRANT SELECT, INSERT, UPDATE (count) ON known_list_counts TO "tabbas-web";
GRANT SELECT, INSERT, UPDATE (state, problem, monthly_limit, changed_at, last_ok_at) ON known_list_state TO "tabbas-web";

GRANT USAGE
    ON SEQUENCE scan_records_id_seq, phishing_reports_id_seq, genuine_reports_id_seq,
       users_id_seq, user_sessions_id_seq, email_links_id_seq, known_browsers_id_seq,
       given_up_addresses_id_seq, api_consumers_id_seq
    TO "tabbas-web";

-- --- The admin site ----------------------------------------------------------------------

-- The log can only grow, see also the triggers in admin/models.py
GRANT SELECT, INSERT ON admin_log TO "tabbas-admin";

GRANT SELECT, INSERT, UPDATE ON admins TO "tabbas-admin";
GRANT SELECT, INSERT, UPDATE, DELETE
    ON admin_authenticators, admin_recovery_codes, admin_sessions
    TO "tabbas-admin";

GRANT SELECT, DELETE ON users TO "tabbas-admin";
GRANT UPDATE (paused_at, checks_per_minute, checks_per_day) ON users TO "tabbas-admin";
GRANT SELECT, DELETE ON user_sessions TO "tabbas-admin";
GRANT SELECT, INSERT, UPDATE ON given_up_addresses TO "tabbas-admin";

-- Never the links and messages that somebody checked, nor the IP address
GRANT SELECT (id, scanned_at, combined_score, consumer_id, user_id,
              feedback_link, feedback_may_improve, report_confirmed)
    ON scan_records TO "tabbas-admin";
GRANT UPDATE (feedback_link) ON scan_records TO "tabbas-admin";

GRANT SELECT, INSERT, UPDATE ON api_consumers, site_corrections TO "tabbas-admin";
GRANT SELECT, UPDATE, DELETE ON phishing_reports, genuine_reports TO "tabbas-admin";
GRANT SELECT ON limit_hits TO "tabbas-admin";
-- Totals and kinds of failure.  Nothing on known_list_matches and known_list_account_usage
GRANT SELECT ON known_list_usage, known_list_counts, known_list_state TO "tabbas-admin";
GRANT SELECT, INSERT, UPDATE ON invitations TO "tabbas-admin";

GRANT USAGE
    ON SEQUENCE admin_log_id_seq, admins_id_seq, admin_authenticators_id_seq, admin_recovery_codes_id_seq,
       admin_sessions_id_seq, api_consumers_id_seq, site_corrections_id_seq,
       given_up_addresses_id_seq, invitations_id_seq
    TO "tabbas-admin";

COMMIT;
