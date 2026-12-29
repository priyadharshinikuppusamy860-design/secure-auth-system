# Secure User Authentication System
React + Tailwind frontend, Node/Express REST API, MongoDB (Mongoose).

## Run
1. MongoDB Atlas la free cluster create panni connection string edunga.
2. Terminal 1: `cd server`, `npm install`, `.env.example` ah `.env` nu copy panni values fill pannunga, `npm run dev`
3. Terminal 2: `cd client`, `npm install`, `npm run dev`
4. http://localhost:5173 open pannunga. SMTP empty na OTP server terminal la varum.

Admin: ADMIN_EMAIL la kudutha email la register panni verify pannunga.

## Security features
| Requirement | Implementation |
|---|---|
| Password hashing | bcrypt, cost 12 |
| JWT authentication | 1 hour token in httpOnly, SameSite=Strict cookie |
| OTP verification | Hashed, 5 min expiry, 5 attempts |
| Session management | Server-side session IDs, logout and logout everywhere |
| Role-based authorization | user / admin, checked on the server |
| Extra | Rate limit, account lockout, Helmet headers, input type checks |

## API
POST /api/auth/register, verify, login, forgot, reset
GET /api/me | POST /api/logout | GET /api/admin/users (admin only)

## Testing
Weak password, wrong OTP, 5 wrong logins (lockout), normal user calling /api/admin/users (403).
OWASP ZAP scan unga own localhost app mela mattum run pannunga.
