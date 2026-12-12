require('dotenv').config();
const mysql = require('mysql2/promise');
(async () => {
  let db;
  try {
    db = await mysql.createConnection({ host: process.env.DB_HOST || '127.0.0.1', port: Number(process.env.DB_PORT || 3306), user: process.env.DB_USER || 'root', password: process.env.DB_PASSWORD || '', database: process.env.DB_NAME || 'examease', multipleStatements: true });
    const [cols] = await db.query("SHOW COLUMNS FROM users LIKE 'email_verified'");
    if (!cols.length) {
      await db.query('ALTER TABLE users ADD COLUMN email_verified TINYINT(1) NOT NULL DEFAULT 0 AFTER role');
      // Preserve accounts created before email verification was introduced.
      await db.query('UPDATE users SET email_verified=1');
    }
    const [sessionCols] = await db.query("SHOW COLUMNS FROM users LIKE 'session_version'");
    if (!sessionCols.length) await db.query('ALTER TABLE users ADD COLUMN session_version INT UNSIGNED NOT NULL DEFAULT 0 AFTER email_verified');
    await db.query(`CREATE TABLE IF NOT EXISTS auth_tokens (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY, user_id BIGINT UNSIGNED NOT NULL,
      purpose ENUM('verify_email','reset_password') NOT NULL, token_hash CHAR(64) NOT NULL UNIQUE,
      expires_at DATETIME NOT NULL, used_at DATETIME NULL, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
      CONSTRAINT fk_auth_tokens_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
      INDEX idx_auth_tokens_lookup (purpose, expires_at)) ENGINE=InnoDB`);
    await db.query(`CREATE TABLE IF NOT EXISTS audit_logs (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY, actor_user_id BIGINT UNSIGNED NULL,
      action VARCHAR(80) NOT NULL, entity_type VARCHAR(40) NOT NULL, entity_id VARCHAR(80) NULL,
      details JSON NULL, ip_address VARCHAR(45) NULL, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
      INDEX idx_audit_created (created_at), INDEX idx_audit_actor (actor_user_id),
      CONSTRAINT fk_audit_actor FOREIGN KEY (actor_user_id) REFERENCES users(id) ON DELETE SET NULL) ENGINE=InnoDB`);
    console.log('Migration complete. Existing accounts are preserved; new registrations must verify their email.');
  } catch (e) { console.error('Migration failed:', e.message); process.exitCode = 1; }
  finally { if (db) await db.end(); }
})();
