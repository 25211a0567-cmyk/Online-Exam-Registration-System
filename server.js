require('dotenv').config();
const express = require('express');
const path = require('path');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const mysql = require('mysql2/promise');
const crypto = require('crypto');
const cookieParser = require('cookie-parser');
const { sendMail, verificationMessage, resetMessage, registrationMessage, statusMessage } = require('./utils/mailer');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const isProduction = process.env.NODE_ENV === 'production';
if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) {
  console.error('JWT_SECRET must be set in .env and contain at least 32 characters.'); process.exit(1);
}
const pool = mysql.createPool({
  host: process.env.DB_HOST || '127.0.0.1', port: Number(process.env.DB_PORT || 3306),
  user: process.env.DB_USER || 'root', password: process.env.DB_PASSWORD || '',
  database: process.env.DB_NAME || 'examease', waitForConnections: true, connectionLimit: 10,
  queueLimit: 0, charset: 'utf8mb4'
});
app.disable('x-powered-by');
app.use(helmet({ contentSecurityPolicy: { directives: { defaultSrc: ["'self'"], scriptSrc: ["'self'"], styleSrc: ["'self'", "'unsafe-inline'"], imgSrc: ["'self'", 'data:'], objectSrc: ["'none'"], baseUri: ["'self'"], frameAncestors: ["'none'"] } } }));
app.use(express.json({ limit: '20kb' }));
app.use(express.urlencoded({ extended: false, limit: '20kb' }));
app.use(cookieParser());
app.use('/api/auth', rateLimit({ windowMs: 15 * 60 * 1000, limit: 20, standardHeaders: true, legacyHeaders: false }));
app.use('/api/password', rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: true, legacyHeaders: false }));
app.use(express.static(path.join(__dirname, 'public')));

const asyncRoute = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const clean = value => typeof value === 'string' ? value.trim() : '';
const emailValid = value => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
const cookieOptions = { httpOnly: true, secure: isProduction, sameSite: 'strict', path: '/' };
const csrfOptions = { httpOnly: false, secure: isProduction, sameSite: 'strict', path: '/' };
function makeToken(user) { return jwt.sign({ sub: String(user.id), role: user.role, sv: Number(user.session_version || 0) }, process.env.JWT_SECRET, { expiresIn: process.env.JWT_EXPIRES_IN || '8h', issuer: 'examease' }); }
function publicUser(row) { return { id: row.id, name: row.name, studentId: row.student_id, email: row.email, role: row.role, emailVerified: !!row.email_verified }; }
function setSession(res, user) {
  const token = makeToken(user);
  res.cookie('examease_session', token, { ...cookieOptions, maxAge: 8 * 60 * 60 * 1000 });
}
function newToken() { return crypto.randomBytes(32).toString('hex'); }
function hashToken(token) { return crypto.createHash('sha256').update(token).digest('hex'); }
async function issueAuthToken(userId, purpose) {
  const token = newToken();
  await pool.execute('INSERT INTO auth_tokens(user_id,purpose,token_hash,expires_at) VALUES(?,?,?,DATE_ADD(UTC_TIMESTAMP(), INTERVAL ? MINUTE))', [userId, purpose, hashToken(token), purpose === 'verify_email' ? 24 * 60 : 30]);
  return token;
}
async function audit(req, action, entityType, entityId, details = null) {
  await pool.execute('INSERT INTO audit_logs(actor_user_id,action,entity_type,entity_id,details,ip_address) VALUES(?,?,?,?,?,?)', [req.user?.id || null, action, entityType, entityId == null ? null : String(entityId), details ? JSON.stringify(details) : null, req.ip]);
}
const csrfCookie = 'examease_csrf';
app.get('/api/csrf', (req, res) => {
  let token = req.cookies[csrfCookie];
  if (!token || !/^[a-f0-9]{64}$/.test(token)) token = newToken();
  res.cookie(csrfCookie, token, { ...csrfOptions, maxAge: 8 * 60 * 60 * 1000 });
  res.json({ csrfToken: token });
});
app.use('/api', (req, res, next) => {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  const cookieToken = req.cookies[csrfCookie];
  const headerToken = req.get('x-csrf-token');
  if (!cookieToken || !headerToken || cookieToken.length !== headerToken.length || !crypto.timingSafeEqual(Buffer.from(cookieToken), Buffer.from(headerToken))) {
    return res.status(403).json({ message: 'Security token missing or expired. Refresh the page and try again.' });
  }
  next();
});
const authenticate = asyncRoute(async (req, res, next) => {
  const token = req.cookies.examease_session;
  if (!token) return res.status(401).json({ message: 'Please sign in to continue.' });
  let claims;
  try { claims = jwt.verify(token, process.env.JWT_SECRET, { issuer: 'examease' }); }
  catch (_) { res.clearCookie('examease_session', cookieOptions); return res.status(401).json({ message: 'Your session has expired. Please sign in again.' }); }
  const [rows] = await pool.execute('SELECT id,name,student_id,email,role,email_verified,session_version FROM users WHERE id=? LIMIT 1', [claims.sub]);
  if (!rows.length || Number(claims.sv) !== Number(rows[0].session_version || 0)) { res.clearCookie('examease_session', cookieOptions); return res.status(401).json({ message: 'Your session is no longer valid. Please sign in again.' }); }
  req.user = rows[0]; next();
});
const requireStudent = (req, res, next) => req.user.role === 'student' ? next() : res.status(403).json({ message: 'Student account required.' });
const requireAdmin = (req, res, next) => req.user.role === 'admin' ? next() : res.status(403).json({ message: 'Administrator access required.' });

app.get('/api/health', (req, res) => res.json({ status: 'ok', service: 'ExamEase API' }));
app.post('/api/auth/register', asyncRoute(async (req, res) => {
  const name = clean(req.body.name), studentId = clean(req.body.studentId), email = clean(req.body.email).toLowerCase(), password = typeof req.body.password === 'string' ? req.body.password : '';
  if (name.length < 2 || name.length > 100 || studentId.length < 3 || studentId.length > 40 || !emailValid(email) || email.length > 254 || password.length < 10 || password.length > 72)
    return res.status(400).json({ message: 'Enter a valid name, student ID, email, and password (10–72 characters).' });
  const hash = await bcrypt.hash(password, 12);
  try {
    const [result] = await pool.execute("INSERT INTO users(name,student_id,email,password_hash,role,email_verified) VALUES(?,?,?,?, 'student',0)", [name, studentId, email, hash]);
    const token = await issueAuthToken(result.insertId, 'verify_email');
    const link = `${process.env.APP_BASE_URL || `http://localhost:${PORT}`}/verify-email.html?token=${encodeURIComponent(token)}`;
    await sendMail({ to: email, ...verificationMessage(name, link) });
    res.status(201).json({ message: 'Account created. Check your email for the verification link before signing in.' });
  } catch (e) { if (e.code === 'ER_DUP_ENTRY') return res.status(409).json({ message: 'That student ID or email is already registered.' }); throw e; }
}));
app.post('/api/auth/verify-email', asyncRoute(async (req, res) => {
  const token = clean(req.body.token);
  if (!token) return res.status(400).json({ message: 'Verification token is required.' });
  const [rows] = await pool.execute("SELECT t.id,t.user_id FROM auth_tokens t WHERE t.purpose='verify_email' AND t.token_hash=? AND t.used_at IS NULL AND t.expires_at>UTC_TIMESTAMP() LIMIT 1", [hashToken(token)]);
  if (!rows.length) return res.status(400).json({ message: 'This verification link is invalid or expired. Please register again or request a new link.' });
  await pool.execute('UPDATE users SET email_verified=1 WHERE id=?', [rows[0].user_id]);
  await pool.execute('UPDATE auth_tokens SET used_at=UTC_TIMESTAMP() WHERE id=?', [rows[0].id]);
  res.json({ message: 'Email verified. You can now sign in.' });
}));
app.post('/api/auth/login', asyncRoute(async (req, res) => {
  const identifier = clean(req.body.identifier).toLowerCase(), password = typeof req.body.password === 'string' ? req.body.password : '';
  if (!identifier || !password) return res.status(400).json({ message: 'Enter your student ID/email and password.' });
  const [rows] = await pool.execute('SELECT id,name,student_id,email,password_hash,role,email_verified,session_version FROM users WHERE LOWER(email)=? OR LOWER(student_id)=? LIMIT 1', [identifier, identifier]);
  if (!rows.length || !(await bcrypt.compare(password, rows[0].password_hash))) return res.status(401).json({ message: 'Invalid login details.' });
  if (rows[0].role === 'student' && !rows[0].email_verified) return res.status(403).json({ message: 'Please verify your email before signing in.' });
  setSession(res, rows[0]);
  await audit({ ip: req.ip, user: rows[0] }, 'login', 'user', rows[0].id);
  res.json({ user: publicUser(rows[0]) });
}));
app.post('/api/auth/logout', authenticate, asyncRoute(async (req, res) => {
  await audit(req, 'logout', 'user', req.user.id);
  await pool.execute('UPDATE users SET session_version=session_version+1 WHERE id=?', [req.user.id]);
  res.clearCookie('examease_session', cookieOptions); res.json({ message: 'Signed out successfully.' });
}));
app.get('/api/auth/me', authenticate, asyncRoute(async (req, res) => res.json({ user: publicUser(req.user) })));
app.post('/api/password/forgot', asyncRoute(async (req, res) => {
  const email = clean(req.body.email).toLowerCase();
  // Always return the same message to prevent account enumeration.
  const [users] = await pool.execute("SELECT id,name,email FROM users WHERE email=? AND role='student' LIMIT 1", [email]);
  if (users.length) {
    const token = await issueAuthToken(users[0].id, 'reset_password');
    const link = `${process.env.APP_BASE_URL || `http://localhost:${PORT}`}/reset-password.html?token=${encodeURIComponent(token)}`;
    await sendMail({ to: users[0].email, ...resetMessage(users[0].name, link) });
  }
  res.json({ message: 'If an account exists for that email, a password reset link has been sent.' });
}));
app.post('/api/password/reset', asyncRoute(async (req, res) => {
  const token = clean(req.body.token), password = typeof req.body.password === 'string' ? req.body.password : '';
  if (password.length < 10 || password.length > 72) return res.status(400).json({ message: 'New password must be 10–72 characters.' });
  const [rows] = await pool.execute("SELECT id,user_id FROM auth_tokens WHERE purpose='reset_password' AND token_hash=? AND used_at IS NULL AND expires_at>UTC_TIMESTAMP() LIMIT 1", [hashToken(token)]);
  if (!rows.length) return res.status(400).json({ message: 'This password reset link is invalid or expired. Request another link.' });
  const hash = await bcrypt.hash(password, 12);
  await pool.execute('UPDATE users SET password_hash=?,session_version=session_version+1 WHERE id=?', [hash, rows[0].user_id]);
  await pool.execute('UPDATE auth_tokens SET used_at=UTC_TIMESTAMP() WHERE user_id=? AND purpose=\'reset_password\' AND used_at IS NULL', [rows[0].user_id]);
  await pool.execute('INSERT INTO audit_logs(actor_user_id,action,entity_type,entity_id,details) VALUES(?,?,?,?,?)', [rows[0].user_id, 'password_reset', 'user', String(rows[0].user_id), JSON.stringify({ method: 'email_token' })]);
  res.json({ message: 'Password reset successfully. Please sign in with your new password.' });
}));

const validOptions = {
  department: ['Computer Science & Engineering', 'Information Technology', 'Artificial Intelligence & ML', 'Electronics & Communication', 'Electrical & Electronics', 'Mechanical Engineering', 'Civil Engineering', 'Other'],
  year: ['1st Year', '2nd Year', '3rd Year', '4th Year'],
  exam: ['Mid-Semester Examination', 'End-Semester Examination', 'Supplementary Examination', 'Practical / Lab Examination', 'Model Examination'],
  semester: ['Semester 1', 'Semester 2', 'Semester 3', 'Semester 4', 'Semester 5', 'Semester 6', 'Semester 7', 'Semester 8'],
  session: ['November / December', 'April / May', 'June / July', 'Special session']
};
function registrationInput(body, user) {
  const item = { name: clean(body.fullName), studentId: clean(body.studentId), email: clean(body.email).toLowerCase(), phone: clean(body.phone), department: clean(body.department), year: clean(body.year), exam: clean(body.exam), semester: clean(body.semester), session: clean(body.session) };
  if (item.name.length < 2 || item.name.length > 100 || item.studentId !== user.student_id || item.email !== user.email || !emailValid(item.email) || !/^\d{10}$/.test(item.phone)) throw Object.assign(new Error('Check your name, account student ID/email, and 10-digit phone number.'), { status: 400 });
  for (const key of ['department', 'year', 'exam', 'semester', 'session']) if (!validOptions[key].includes(item[key])) throw Object.assign(new Error('One or more selected registration options are invalid.'), { status: 400 });
  return item;
}
const registrationSelect = `SELECT r.id,r.reference,r.name,r.student_id AS studentId,r.email,r.phone,r.department,r.study_year AS year,r.exam,r.semester,r.session_name AS session,r.status,r.created_at AS createdAt FROM registrations r`;
app.post('/api/registrations', authenticate, requireStudent, asyncRoute(async (req, res) => {
  const x = registrationInput(req.body, req.user);
  const reference = 'EX-' + Date.now().toString(36).toUpperCase() + '-' + crypto.randomBytes(3).toString('hex').toUpperCase();
  try {
    const [result] = await pool.execute('INSERT INTO registrations(reference,user_id,name,student_id,email,phone,department,study_year,exam,semester,session_name) VALUES(?,?,?,?,?,?,?,?,?,?,?)', [reference, req.user.id, x.name, x.studentId, x.email, x.phone, x.department, x.year, x.exam, x.semester, x.session]);
    const [rows] = await pool.execute(`${registrationSelect} WHERE r.id=?`, [result.insertId]);
    await audit(req, 'registration_created', 'registration', result.insertId, { reference });
    await sendMail({ to: req.user.email, ...registrationMessage(req.user.name, rows[0]) });
    res.status(201).json({ message: 'Registration submitted successfully.', registration: rows[0] });
  } catch (e) { if (e.code === 'ER_DUP_ENTRY') return res.status(409).json({ message: 'You have already registered for this exam, semester, and session.' }); throw e; }
}));
app.get('/api/registrations', authenticate, requireStudent, asyncRoute(async (req, res) => { const [registrations] = await pool.execute(`${registrationSelect} WHERE r.user_id=? ORDER BY r.created_at DESC`, [req.user.id]); res.json({ registrations }); }));
app.delete('/api/registrations', authenticate, requireStudent, asyncRoute(async (req, res) => { const [result] = await pool.execute("DELETE FROM registrations WHERE user_id=? AND status='Pending'", [req.user.id]); await audit(req, 'pending_registrations_deleted', 'registration', null, { count: result.affectedRows }); res.json({ message: 'Pending registrations removed.', deleted: result.affectedRows }); }));
app.delete('/api/registrations/:id', authenticate, requireStudent, asyncRoute(async (req, res) => { const [result] = await pool.execute("DELETE FROM registrations WHERE id=? AND user_id=? AND status='Pending'", [req.params.id, req.user.id]); if (!result.affectedRows) return res.status(404).json({ message: 'Pending registration not found. Approved/rejected records cannot be removed by students.' }); await audit(req, 'registration_deleted_by_student', 'registration', req.params.id); res.json({ message: 'Registration removed.' }); }));
app.get('/api/admin/registrations', authenticate, requireAdmin, asyncRoute(async (req, res) => { const [registrations] = await pool.execute(`${registrationSelect} ORDER BY r.created_at DESC`); res.json({ registrations }); }));
app.patch('/api/admin/registrations/:id/status', authenticate, requireAdmin, asyncRoute(async (req, res) => {
  const status = clean(req.body.status); if (!['Pending', 'Approved', 'Rejected'].includes(status)) return res.status(400).json({ message: 'Status must be Pending, Approved, or Rejected.' });
  const [rows] = await pool.execute('SELECT id,user_id,reference,status FROM registrations WHERE id=?', [req.params.id]); if (!rows.length) return res.status(404).json({ message: 'Registration not found.' });
  await pool.execute('UPDATE registrations SET status=? WHERE id=?', [status, req.params.id]);
  await audit(req, 'registration_status_changed', 'registration', req.params.id, { from: rows[0].status, to: status });
  const [users] = await pool.execute('SELECT name,email FROM users WHERE id=?', [rows[0].user_id]);
  if (users.length) await sendMail({ to: users[0].email, ...statusMessage(users[0].name, rows[0].reference, status) });
  res.json({ message: 'Status updated and student notification queued.' });
}));
app.delete('/api/admin/registrations/:id', authenticate, requireAdmin, asyncRoute(async (req, res) => { const [rows] = await pool.execute('SELECT reference FROM registrations WHERE id=?', [req.params.id]); if (!rows.length) return res.status(404).json({ message: 'Registration not found.' }); await pool.execute('DELETE FROM registrations WHERE id=?', [req.params.id]); await audit(req, 'registration_deleted_by_admin', 'registration', req.params.id, { reference: rows[0].reference }); res.json({ message: 'Registration deleted.' }); }));
app.get('/api/admin/audit-logs', authenticate, requireAdmin, asyncRoute(async (req, res) => { const [logs] = await pool.execute('SELECT id,actor_user_id,action,entity_type,entity_id,details,ip_address,created_at FROM audit_logs ORDER BY created_at DESC LIMIT 500'); res.json({ logs }); }));

app.use('/api', (req, res) => res.status(404).json({ message: 'API endpoint not found.' }));
app.use((err, req, res, next) => { console.error(err); const status = err.status || 500; res.status(status).json({ message: status === 500 ? 'An unexpected server error occurred.' : err.message }); });
if (require.main === module) { (async () => { try { await pool.query('SELECT 1'); app.listen(PORT, () => console.log(`ExamEase running at http://localhost:${PORT}`)); } catch (e) { console.error('Could not connect to MySQL. Check .env and initialize the database.', e.message); process.exit(1); } })(); }
module.exports = { app, pool };
