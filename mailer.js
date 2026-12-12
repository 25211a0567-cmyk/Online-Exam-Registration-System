require('dotenv').config();
const nodemailer = require('nodemailer');
let transporter = null;
function getTransporter() {
  if (!process.env.SMTP_HOST || !process.env.SMTP_USER || !process.env.SMTP_PASSWORD) return null;
  if (!transporter) transporter = nodemailer.createTransport({
    host: process.env.SMTP_HOST, port: Number(process.env.SMTP_PORT || 587),
    secure: String(process.env.SMTP_SECURE || 'false') === 'true',
    auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASSWORD }
  });
  return transporter;
}
async function sendMail({ to, subject, text, html }) {
  const transport = getTransporter();
  if (!transport) {
    // Local development fallback: copy the URL from the terminal. Configure SMTP before deployment.
    console.log(`\n[ExamEase email preview]\nTo: ${to}\nSubject: ${subject}\n${text}\n`);
    return { preview: true };
  }
  return transport.sendMail({ from: process.env.MAIL_FROM || process.env.SMTP_USER, to, subject, text, html });
}
const verificationMessage = (name, link) => ({ subject: 'Verify your ExamEase email', text: `Hello ${name},\n\nVerify your email to activate your ExamEase account: ${link}\nThis link expires in 24 hours. If you did not create this account, ignore this email.`, html: `<p>Hello ${escape(name)},</p><p>Verify your email to activate your ExamEase account.</p><p><a href="${escape(link)}">Verify email</a></p><p>This link expires in 24 hours.</p>` });
const resetMessage = (name, link) => ({ subject: 'Reset your ExamEase password', text: `Hello ${name},\n\nReset your ExamEase password using this link: ${link}\nThis link expires in 30 minutes. If you did not request this, ignore this email.`, html: `<p>Hello ${escape(name)},</p><p><a href="${escape(link)}">Reset your password</a></p><p>This link expires in 30 minutes. If you did not request this, ignore this email.</p>` });
const registrationMessage = (name, registration) => ({ subject: `ExamEase registration received: ${registration.reference}`, text: `Hello ${name},\nYour registration for ${registration.exam} has been received. Reference: ${registration.reference}. Status: ${registration.status}.`, html: `<p>Hello ${escape(name)},</p><p>Your registration for <strong>${escape(registration.exam)}</strong> has been received.</p><p>Reference: <strong>${escape(registration.reference)}</strong></p><p>Status: ${escape(registration.status)}</p>` });
const statusMessage = (name, reference, status) => ({ subject: `ExamEase registration status updated: ${reference}`, text: `Hello ${name},\nThe status of registration ${reference} is now ${status}.`, html: `<p>Hello ${escape(name)},</p><p>The status of registration <strong>${escape(reference)}</strong> is now <strong>${escape(status)}</strong>.</p>` });
function escape(value) { return String(value).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }
module.exports = { sendMail, verificationMessage, resetMessage, registrationMessage, statusMessage };
