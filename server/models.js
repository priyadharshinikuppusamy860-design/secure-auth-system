import mongoose from 'mongoose';

const userSchema = new mongoose.Schema({
  name: { type: String, required: true, maxlength: 60 },
  email: { type: String, required: true, unique: true, lowercase: true },
  password: { type: String, required: true },
  role: { type: String, enum: ['user', 'admin'], default: 'user' },
  verified: { type: Boolean, default: false },
  otp: { hash: String, purpose: String, expires: Date, attempts: Number },
  failedLogins: { type: Number, default: 0 },
  lockUntil: Date,
  sessions: [{ sid: String, agent: String, createdAt: Date, expires: Date }]
}, { timestamps: true });

export const User = mongoose.model('User', userSchema);
