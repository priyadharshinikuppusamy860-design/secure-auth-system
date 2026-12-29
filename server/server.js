import 'dotenv/config';
import express from 'express';
import mongoose from 'mongoose';
import helmet from 'helmet';
import cookieParser from 'cookie-parser';
import rateLimit from 'express-rate-limit';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import crypto from 'node:crypto';
import nodemailer from 'nodemailer';
import { User } from './models.js';

const { MONGO_URI, JWT_SECRET, ADMIN_EMAIL = '', SMTP_USER, SMTP_PASS, PORT = 5000, NODE_ENV } = process.env;
if (!MONGO_URI || !JWT_SECRET || JWT_SECRET.length < 32) throw new Error('Set MONGO_URI and a 32+ char JWT_SECRET in .env');

const app = express();
app.use(helmet(), express.json({ limit: '10kb' }), cookieParser());
app.use('/api/auth', rateLimit({ windowMs: 15 * 60 * 1000, limit: 50, message: { error: 'Too many requests. Try again later.' } }));

const mailer = SMTP_USER && nodemailer.createTransport({ service: 'gmail', auth: { user: SMTP_USER, pass: SMTP_PASS } });
const HOUR = 3600 * 1000;
const fail = (status, message) => Object.assign(new Error(message), { status });
const wrap = fn => (req, res, next) => fn(req, res, next).catch(next);
// Accept only strings, which blocks NoSQL operator injection like {"$ne": null}
const str = (v, label) => {
  if (typeof v !== 'string' || !v.trim() || v.length > 100) throw fail(400, `Enter a valid ${label}`);
  return v.trim();
};
const emailOf = v => str(v, 'email').toLowerCase();
const strong = p => {
  if (typeof p !== 'string' || p.length > 72 || !/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}$/.test(p))
    throw fail(400, 'Password needs 8+ characters with upper, lower, number and symbol');
  return p;
};

async function sendOtp(user, purpose) {
  // 60s cooldown between codes
  if (user.otp?.expires && user.otp.expires - Date.now() > 4 * 60 * 1000) return;
  const code = String(crypto.randomInt(100000, 1000000));
  user.otp = { hash: await bcrypt.hash(code, 10), purpose, expires: new Date(Date.now() + 5 * 60 * 1000), attempts: 0 };
  await user.save();
  if (mailer) await mailer.sendMail({ from: SMTP_USER, to: user.email, subject: 'Your verification code', text: `Code: ${code} (valid 5 minutes)` });
  else if (NODE_ENV !== 'production') console.log(`OTP for ${user.email}: ${code}`);
}

async function checkOtp(user, code, purpose) {
  const o = user?.otp;
  if (!o?.hash || o.purpose !== purpose || o.expires < Date.now() || o.attempts >= 5) throw fail(400, 'Invalid or expired code');
  if (!(await bcrypt.compare(str(code, 'code'), o.hash))) {
    await User.updateOne({ _id: user._id }, { $inc: { 'otp.attempts': 1 } });
    throw fail(400, 'Invalid or expired code');
  }
  user.otp = undefined;
}

app.post('/api/auth/register', wrap(async (req, res) => {
  const name = str(req.body.name, 'name'), email = emailOf(req.body.email), password = strong(req.body.password);
  let user = await User.findOne({ email });
  if (!user?.verified) {
    user ??= new User({ email });
    user.name = name;
    user.password = await bcrypt.hash(password, 12);
    await user.save();
    await sendOtp(user, 'verify');
  }
  res.json({ message: 'If this email is new, a code has been sent.' });
}));

app.post('/api/auth/verify', wrap(async (req, res) => {
  const user = await User.findOne({ email: emailOf(req.body.email) });
  if (!user || !(await bcrypt.compare(String(req.body.password), user.password))) throw fail(400, 'Invalid or expired code');
  await checkOtp(user, req.body.otp, 'verify');
  user.verified = true;
  if (user.email === ADMIN_EMAIL.toLowerCase()) user.role = 'admin';
  await user.save();
  res.json({ message: 'Email verified. You can log in now.' });
}));

app.post('/api/auth/login', wrap(async (req, res) => {
  const user = await User.findOne({ email: emailOf(req.body.email) });
  if (user?.lockUntil > Date.now()) throw fail(423, 'Account locked. Try again in 15 minutes.');
  if (!user || !(await bcrypt.compare(String(req.body.password), user.password))) {
    if (user) {
      user.failedLogins += 1;
      if (user.failedLogins >= 5) { user.lockUntil = new Date(Date.now() + HOUR / 4); user.failedLogins = 0; }
      await user.save();
    }
    throw fail(401, 'Wrong email or password');
  }
  if (!user.verified) throw fail(403, 'Verify your email first: register again to get a new code.');
  const sid = crypto.randomUUID();
  user.failedLogins = 0;
  user.sessions = user.sessions.filter(s => s.expires > Date.now()).slice(-4);
  user.sessions.push({ sid, agent: (req.get('user-agent') || 'Unknown').slice(0, 120), createdAt: new Date(), expires: new Date(Date.now() + HOUR) });
  await user.save();
  res.cookie('token', jwt.sign({ id: user.id, sid }, JWT_SECRET, { expiresIn: '1h' }),
    { httpOnly: true, sameSite: 'strict', secure: NODE_ENV === 'production', maxAge: HOUR });
  res.json({ message: 'Logged in' });
}));

app.post('/api/auth/forgot', wrap(async (req, res) => {
  const user = await User.findOne({ email: emailOf(req.body.email) });
  if (user) await sendOtp(user, 'reset');
  res.json({ message: 'If the account exists, a code has been sent.' });
}));

app.post('/api/auth/reset', wrap(async (req, res) => {
  const password = strong(req.body.password);
  const user = await User.findOne({ email: emailOf(req.body.email) });
  await checkOtp(user, req.body.otp, 'reset');
  Object.assign(user, { password: await bcrypt.hash(password, 12), verified: true, sessions: [], failedLogins: 0, lockUntil: undefined });
  await user.save();
  res.json({ message: 'Password changed. Log in with the new one.' });
}));

const auth = wrap(async (req, res, next) => {
  let data;
  try { data = jwt.verify(req.cookies.token, JWT_SECRET, { algorithms: ['HS256'] }); }
  catch { throw fail(401, 'Please log in'); }
  const user = await User.findById(data.id);
  if (!user?.sessions.some(s => s.sid === data.sid)) throw fail(401, 'Session ended. Log in again.');
  req.user = user; req.sid = data.sid; next();
});
const role = r => (req, res, next) => next(req.user.role === r ? undefined : fail(403, 'Access denied'));

app.get('/api/me', auth, (req, res) => {
  const { name, email, role, sessions } = req.user;
  res.json({ name, email, role, sessions: sessions.filter(s => s.expires > Date.now()).map(s => ({ agent: s.agent, createdAt: s.createdAt, current: s.sid === req.sid })) });
});

app.post('/api/logout', auth, wrap(async (req, res) => {
  req.user.sessions = req.body.all ? [] : req.user.sessions.filter(s => s.sid !== req.sid);
  await req.user.save();
  res.clearCookie('token').json({ message: 'Logged out' });
}));

app.get('/api/admin/users', auth, role('admin'), wrap(async (req, res) => {
  res.json(await User.find().select('name email role verified').limit(100));
}));

app.use((err, req, res, next) => {
  const status = err.status || 500;
  if (status === 500) console.error(err);
  res.status(status).json({ error: status === 500 ? 'Something went wrong' : err.message });
});

await mongoose.connect(MONGO_URI);
app.listen(PORT, () => console.log(`API running on http://localhost:${PORT}`));
