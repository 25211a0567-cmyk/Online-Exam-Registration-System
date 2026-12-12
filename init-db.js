require('dotenv').config();
const mysql = require('mysql2/promise');
const bcrypt = require('bcryptjs');
const fs = require('fs');
const path = require('path');
(async () => {
  let connection;
  try {
    connection = await mysql.createConnection({ host: process.env.DB_HOST || '127.0.0.1', port: Number(process.env.DB_PORT || 3306), user: process.env.DB_USER || 'root', password: process.env.DB_PASSWORD || '', database: process.env.DB_NAME || 'examease', multipleStatements: true });
    await connection.query(fs.readFileSync(path.join(__dirname, '..', 'db', 'schema.sql'), 'utf8'));
    const name = process.env.ADMIN_NAME || 'ExamEase Administrator';
    const email = (process.env.ADMIN_EMAIL || 'admin@examease.local').toLowerCase();
    const password = process.env.ADMIN_PASSWORD;
    if (!password || password.length < 12) throw new Error('Set ADMIN_PASSWORD in .env to at least 12 characters before creating the admin account.');
    const [rows] = await connection.execute('SELECT id FROM users WHERE email=? AND role=\'admin\' LIMIT 1', [email]);
    if (!rows.length) {
      const hash = await bcrypt.hash(password, 12);
      await connection.execute("INSERT INTO users(name,student_id,email,password_hash,role,email_verified) VALUES(?,NULL,?,?,'admin',1)", [name, email, hash]);
      console.log('Created initial administrator:', email);
    } else {
      console.log('Administrator already exists. Password was NOT changed. To rotate it, use the documented admin password reset procedure.');
    }
    console.log('Database schema is ready.');
  } catch (e) { console.error('Database initialization failed:', e.message); process.exitCode = 1; }
  finally { if (connection) await connection.end(); }
})();
