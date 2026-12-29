import { useEffect, useState } from 'react';

async function api(path, body) {
  const res = await fetch('/api' + path, body && { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Cannot reach the server');
  return data;
}

const screens = {
  login: { title: 'Log in', fields: ['email', 'password'], button: 'Log in' },
  register: { title: 'Create account', fields: ['name', 'email', 'password'], button: 'Send code' },
  verify: { title: 'Verify email', fields: ['email', 'password', 'otp'], button: 'Verify email' },
  forgot: { title: 'Forgot password', fields: ['email'], button: 'Send code' },
  reset: { title: 'Set new password', fields: ['email', 'otp', 'password'], button: 'Change password' }
};
const next = { register: 'verify', verify: 'login', forgot: 'reset', reset: 'login' };
const labels = { name: 'Name', email: 'Email', password: 'Password', otp: '6-digit code' };
const btn = 'rounded bg-teal-700 px-4 py-2 font-semibold text-white hover:bg-teal-800 disabled:opacity-50';
const link = 'text-teal-800 underline';

export default function App() {
  const [screen, setScreen] = useState('login');
  const [form, setForm] = useState({});
  const [user, setUser] = useState(null);
  const [users, setUsers] = useState([]);
  const [msg, setMsg] = useState('');
  const [busy, setBusy] = useState(false);

  const load = async () => {
    const me = await api('/me');
    setUser(me);
    setUsers(me.role === 'admin' ? await api('/admin/users') : []);
  };
  useEffect(() => { load().catch(() => {}); }, []);

  const go = s => { setScreen(s); setMsg(''); };
  const submit = async e => {
    e.preventDefault();
    setBusy(true); setMsg('');
    try {
      const data = await api('/auth/' + screen, form);
      if (screen === 'login') { await load(); setForm({}); }
      else { setScreen(next[screen]); setMsg(data.message); }
    } catch (err) { setMsg(err.message); }
    setBusy(false);
  };
  const logout = async all => {
    try { await api('/logout', { all }); setUser(null); go('login'); }
    catch (err) { setMsg(err.message); }
  };

  if (user) return (
    <main className="mx-auto max-w-2xl space-y-6 p-6">
      <header><h1 className="text-3xl font-bold">Welcome, {user.name}</h1><p>{user.email}, signed in as {user.role}</p></header>
      <section className="rounded bg-white p-5">
        <h2 className="mb-2 text-xl font-semibold">Active sessions</h2>
        {user.sessions.map((s, i) => <p key={i} className="border-t py-2 text-sm">{new Date(s.createdAt).toLocaleString()} {s.current && <b>(this device)</b>}<br />{s.agent}</p>)}
        <div className="mt-3 flex gap-4"><button className={btn} onClick={() => logout(false)}>Log out</button><button className={link} onClick={() => logout(true)}>Log out everywhere</button></div>
      </section>
      {user.role === 'admin' && <section className="overflow-x-auto rounded bg-white p-5">
        <h2 className="mb-2 text-xl font-semibold">All users</h2>
        <table className="w-full text-left text-sm"><tbody>{users.map(u => <tr key={u._id} className="border-t"><td className="py-2">{u.name}</td><td>{u.email}</td><td>{u.role}</td><td>{u.verified ? 'Verified' : 'Pending'}</td></tr>)}</tbody></table>
      </section>}
      <p role="alert">{msg}</p>
    </main>
  );

  const { title, fields, button } = screens[screen];
  return (
    <main className="mx-auto mt-16 max-w-sm rounded border-t-8 border-teal-700 bg-white p-6">
      <h1 className="mb-4 text-2xl font-bold">{title}</h1>
      <form onSubmit={submit} className="space-y-3">
        {fields.map(f => <label key={f} className="block text-sm font-medium">{labels[f]}
          <input required className="mt-1 w-full rounded border border-slate-300 p-2"
            type={f === 'email' || f === 'password' ? f : 'text'} value={form[f] || ''}
            onChange={e => setForm({ ...form, [f]: e.target.value })} />
        </label>)}
        <button className={btn + ' w-full'} disabled={busy}>{busy ? 'Please wait' : button}</button>
      </form>
      <p role="alert" className="mt-3 text-sm">{msg}</p>
      <nav className="mt-4 flex justify-between text-sm">
        {screen === 'login'
          ? <><button className={link} onClick={() => go('register')}>Create account</button><button className={link} onClick={() => go('forgot')}>Forgot password?</button></>
          : <button className={link} onClick={() => go('login')}>Back to log in</button>}
      </nav>
    </main>
  );
}
