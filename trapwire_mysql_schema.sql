-- ===================================================================
-- TRAPWIRE — MySQL Database Schema (Hardened Production Build)
-- Digital Personal Data Protection (DPDP) Act, 2023 & CERT-In Support
-- Note: Schema only — zero default credentials or dummy records seeded.
-- Provision operators via: python -m app.provision_admin
-- Optional synthetic demo records: python seed_sample_data.py
-- ===================================================================

CREATE DATABASE IF NOT EXISTS `trapwire_db`
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE `trapwire_db`;

-- 1. E-Commerce Orders & Customer Profiles
CREATE TABLE IF NOT EXISTS `orders` (
  `id` INT AUTO_INCREMENT PRIMARY KEY,
  `order_id` VARCHAR(32) NOT NULL UNIQUE,
  `customer_name` VARCHAR(128) NOT NULL,
  `phone` VARCHAR(32),
  `email` VARCHAR(128),
  `aadhaar` VARCHAR(32),
  `pan` VARCHAR(32),
  `address` TEXT,
  `card_last4` VARCHAR(16),
  `item` VARCHAR(128),
  `order_value` DECIMAL(10, 2),
  `status` VARCHAR(32) DEFAULT 'Pending',
  `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 2. Live Security Alerts & Anomaly Telemetry
CREATE TABLE IF NOT EXISTS `alerts` (
  `id` VARCHAR(32) PRIMARY KEY,
  `message` TEXT NOT NULL,
  `level` VARCHAR(16) NOT NULL,
  `timestamp` DOUBLE NOT NULL,
  `meta_json` TEXT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 3. Incident Response & Breach Records
CREATE TABLE IF NOT EXISTS `incidents` (
  `incident_id` VARCHAR(32) PRIMARY KEY,
  `attacker_ip` VARCHAR(64),
  `attacker_isp` VARCHAR(128),
  `attacker_location` VARCHAR(128),
  `detected_at` DOUBLE,
  `status` VARCHAR(32),
  `stage` VARCHAR(32),
  `ack_number` VARCHAR(64),
  `severity` VARCHAR(16) DEFAULT 'high',
  `incident_status` VARCHAR(32) DEFAULT 'OPEN',
  `assigned_to` VARCHAR(128),
  `notes` TEXT,
  `authorized_by` VARCHAR(128),
  `authorized_at` DOUBLE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 4. Canary Tracking Tokens & Phone-Home Beacons
CREATE TABLE IF NOT EXISTS `canary_hits` (
  `id` INT AUTO_INCREMENT PRIMARY KEY,
  `token` VARCHAR(96) NOT NULL,
  `ip` VARCHAR(64),
  `isp` VARCHAR(128),
  `city` VARCHAR(64),
  `country` VARCHAR(64),
  `user_agent` TEXT,
  `screen` VARCHAR(32),
  `timezone` VARCHAR(64),
  `language` VARCHAR(32),
  `platform` VARCHAR(64),
  `cores` VARCHAR(32),
  `triggered_at` DOUBLE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 5. Submitted Compliance Breach Reports (Pending Review / Authorized)
CREATE TABLE IF NOT EXISTS `submitted_reports` (
  `id` INT AUTO_INCREMENT PRIMARY KEY,
  `incident_id` VARCHAR(32) NOT NULL,
  `stage` VARCHAR(32) NOT NULL,
  `filename` VARCHAR(255) NOT NULL,
  `ack_number` VARCHAR(64) NOT NULL UNIQUE,
  `ack_status` VARCHAR(32) NOT NULL,
  `attacker_ip` VARCHAR(64),
  `attacker_isp` VARCHAR(128),
  `detected_at` DOUBLE,
  `submitted_at` DOUBLE NOT NULL,
  `authorized_by` VARCHAR(128),
  `authorization_status` VARCHAR(32) DEFAULT 'PENDING_REVIEW',
  `filing_notes` TEXT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 6. Users, RBAC Roles, bcrypt Password Hashes & MFA Secrets
CREATE TABLE IF NOT EXISTS `users` (
  `id` INT AUTO_INCREMENT PRIMARY KEY,
  `username` VARCHAR(64) UNIQUE,
  `name` VARCHAR(128) NOT NULL,
  `email` VARCHAR(128) NOT NULL UNIQUE,
  `role` VARCHAR(64) DEFAULT 'Viewer',
  `dept` VARCHAR(64) DEFAULT 'Operations',
  `status` VARCHAR(32) DEFAULT 'Active',
  `password_hash` VARCHAR(255),
  `mfa_enabled` TINYINT(1) DEFAULT 0,
  `mfa_secret_enc` TEXT,
  `recovery_hashes_json` TEXT,
  `email_verified` TINYINT(1) DEFAULT 0,
  `failed_attempts` INT DEFAULT 0,
  `locked_until` DOUBLE DEFAULT 0,
  `last_login_at` DOUBLE,
  `password_changed_at` DOUBLE,
  `must_rotate_password` TINYINT(1) DEFAULT 0,
  `last_totp_step` BIGINT DEFAULT 0,
  `created_by` VARCHAR(128),
  `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 7. Enterprise Projects
CREATE TABLE IF NOT EXISTS `projects` (
  `id` INT AUTO_INCREMENT PRIMARY KEY,
  `name` VARCHAR(128) NOT NULL,
  `client` VARCHAR(128) NOT NULL,
  `owner` VARCHAR(128) NOT NULL,
  `deadline` VARCHAR(32),
  `budget` DECIMAL(12, 2) DEFAULT 0,
  `progress` INT DEFAULT 0,
  `status` VARCHAR(32) DEFAULT 'Planning',
  `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 8. Alert Dispatch Audit Log
CREATE TABLE IF NOT EXISTS `sms_audit` (
  `id` INT AUTO_INCREMENT PRIMARY KEY,
  `recipient` VARCHAR(32) NOT NULL,
  `message` TEXT NOT NULL,
  `status` VARCHAR(32) DEFAULT 'DISPATCHED',
  `sent_at` DOUBLE NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 9. Server-Side Revocable Sessions
CREATE TABLE IF NOT EXISTS `sessions` (
  `session_id_hash` VARCHAR(64) PRIMARY KEY,
  `user_id` INT,
  `username` VARCHAR(64),
  `email` VARCHAR(128),
  `role` VARCHAR(64),
  `csrf_token` VARCHAR(128) NOT NULL,
  `ip_address` VARCHAR(64),
  `user_agent` VARCHAR(255),
  `mfa_verified` TINYINT(1) DEFAULT 0,
  `reauth_at` DOUBLE DEFAULT 0,
  `created_at` DOUBLE NOT NULL,
  `last_seen_at` DOUBLE NOT NULL,
  `expires_at` DOUBLE NOT NULL,
  `revoked_at` DOUBLE DEFAULT NULL,
  `revoked_reason` VARCHAR(128),
  INDEX `idx_sessions_user` (`user_id`, `revoked_at`, `expires_at`),
  CONSTRAINT `fk_sessions_user` FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 10. Single-Use Time-Limited Verification & Password Reset Tokens
CREATE TABLE IF NOT EXISTS `security_tokens` (
  `token_hash` VARCHAR(64) PRIMARY KEY,
  `user_id` INT NOT NULL,
  `purpose` VARCHAR(32) NOT NULL,
  `created_at` DOUBLE NOT NULL,
  `expires_at` DOUBLE NOT NULL,
  `used_at` DOUBLE DEFAULT NULL,
  `requested_ip` VARCHAR(64),
  INDEX `idx_sec_tokens_user` (`user_id`, `purpose`),
  CONSTRAINT `fk_sec_tokens_user` FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 11. Tamper-Evident Security & Compliance Audit Logs (Hash Chained)
CREATE TABLE IF NOT EXISTS `audit_logs` (
  `id` INT AUTO_INCREMENT PRIMARY KEY,
  `correlation_id` VARCHAR(64),
  `actor_username` VARCHAR(64),
  `actor_role` VARCHAR(64),
  `event_type` VARCHAR(64) NOT NULL,
  `severity` VARCHAR(16) DEFAULT 'info',
  `target` VARCHAR(128),
  `outcome` VARCHAR(32) NOT NULL,
  `ip_address` VARCHAR(64),
  `details_json` TEXT,
  `prev_hash` VARCHAR(64),
  `entry_hash` VARCHAR(64),
  `created_at` DOUBLE NOT NULL,
  INDEX `idx_audit_created` (`created_at`),
  INDEX `idx_audit_event` (`event_type`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 12. Canary Token Registry (CSPRNG + TTL + Revocation)
CREATE TABLE IF NOT EXISTS `canary_tokens` (
  `token` VARCHAR(96) PRIMARY KEY,
  `created_by` VARCHAR(128),
  `purpose` VARCHAR(128),
  `created_at` DOUBLE NOT NULL,
  `expires_at` DOUBLE NOT NULL,
  `revoked_at` DOUBLE DEFAULT NULL,
  `hit_count` INT DEFAULT 0,
  `last_hit_at` DOUBLE DEFAULT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 13. Rate-Limit Violation Telemetry & Shared Sliding-Window Hits
CREATE TABLE IF NOT EXISTS `rate_limit_events` (
  `id` INT AUTO_INCREMENT PRIMARY KEY,
  `bucket` VARCHAR(64) NOT NULL,
  `client_key` VARCHAR(128) NOT NULL,
  `ip_address` VARCHAR(64),
  `endpoint` VARCHAR(128),
  `created_at` DOUBLE NOT NULL,
  INDEX `idx_rl_events_created` (`created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS `rate_limit_hits` (
  `id` INT AUTO_INCREMENT PRIMARY KEY,
  `bucket` VARCHAR(64) NOT NULL,
  `client_key` VARCHAR(128) NOT NULL,
  `created_at` DOUBLE NOT NULL,
  INDEX `idx_rl_hits_lookup` (`bucket`, `client_key`, `created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 14. Per-Device Hardware Credentials & Replay-Protection Nonces
CREATE TABLE IF NOT EXISTS `hardware_devices` (
  `device_id` VARCHAR(64) PRIMARY KEY,
  `device_name` VARCHAR(128) NOT NULL,
  `org_id` VARCHAR(64) DEFAULT 'default',
  `token_hash` VARCHAR(64) NOT NULL,
  `token_prefix` VARCHAR(16),
  `status` VARCHAR(24) DEFAULT 'ACTIVE',
  `allowed_ip` VARCHAR(64) DEFAULT '',
  `last_seen_at` DOUBLE DEFAULT NULL,
  `created_by` VARCHAR(128),
  `created_at` DOUBLE NOT NULL,
  `rotated_at` DOUBLE DEFAULT NULL,
  `revoked_at` DOUBLE DEFAULT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS `hardware_nonces` (
  `nonce_hash` VARCHAR(64) PRIMARY KEY,
  `device_id` VARCHAR(64) NOT NULL,
  `created_at` DOUBLE NOT NULL,
  `expires_at` DOUBLE NOT NULL,
  INDEX `idx_hw_nonces_exp` (`device_id`, `expires_at`),
  CONSTRAINT `fk_hw_nonces_dev` FOREIGN KEY (`device_id`) REFERENCES `hardware_devices`(`device_id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 14. DPDP Data Principal Rights & Governance Requests
CREATE TABLE IF NOT EXISTS `privacy_requests` (
  `id` INT AUTO_INCREMENT PRIMARY KEY,
  `request_id` VARCHAR(32) UNIQUE,
  `request_type` VARCHAR(32) NOT NULL,
  `subject_email` VARCHAR(128),
  `subject_order_id` VARCHAR(32),
  `status` VARCHAR(32) DEFAULT 'OPEN',
  `details` TEXT,
  `submitted_by` VARCHAR(128),
  `reviewed_by` VARCHAR(128),
  `created_at` DOUBLE NOT NULL,
  `updated_at` DOUBLE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- 15. Persistent Security & Retention Settings
CREATE TABLE IF NOT EXISTS `system_settings` (
  `setting_key` VARCHAR(64) PRIMARY KEY,
  `setting_value` TEXT NOT NULL,
  `updated_by` VARCHAR(128),
  `updated_at` DOUBLE NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
