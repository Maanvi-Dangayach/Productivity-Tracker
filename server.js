const path = require('node:path');
const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const Database = require('better-sqlite3');

const app = express();
const port = Number(process.env.PORT) || 3000;
const sessionSecret = process.env.SESSION_SECRET;
if (process.env.NODE_ENV === 'production' && !sessionSecret) {
  throw new Error('Set SESSION_SECRET before starting Work IQ in production.');
}
if (process.env.NODE_ENV === 'production') {
  app.set('trust proxy', 1);
}
const database = new Database(process.env.DATABASE_PATH || path.join(__dirname, 'work-iq.sqlite'));

database.pragma('journal_mode = WAL');
database.pragma('foreign_keys = ON');
database.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS sessions (
    sid TEXT PRIMARY KEY,
    sess TEXT NOT NULL,
    expired_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS sessions_expired_at ON sessions(expired_at);
  CREATE TABLE IF NOT EXISTS user_state (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    state TEXT NOT NULL
  );
`);

class SQLiteSessionStore extends session.Store {
  constructor(db) {
    super();
    this.db = db;
    this.getStatement = db.prepare('SELECT sess FROM sessions WHERE sid = ? AND expired_at > ?');
    this.setStatement = db.prepare(`
      INSERT INTO sessions (sid, sess, expired_at) VALUES (?, ?, ?)
      ON CONFLICT(sid) DO UPDATE SET sess = excluded.sess, expired_at = excluded.expired_at
    `);
    this.destroyStatement = db.prepare('DELETE FROM sessions WHERE sid = ?');
    this.touchStatement = db.prepare('UPDATE sessions SET expired_at = ? WHERE sid = ?');
    this.cleanup = setInterval(() => {
      db.prepare('DELETE FROM sessions WHERE expired_at <= ?').run(Date.now());
    }, 15 * 60 * 1000);
    this.cleanup.unref();
  }

  get(sid, callback) {
    try {
      const row = this.getStatement.get(sid, Date.now());
      callback(null, row ? JSON.parse(row.sess) : null);
    } catch (error) {
      callback(error);
    }
  }

  set(sid, sess, callback = () => {}) {
    try {
      const expiresAt = sess.cookie?.expires
        ? new Date(sess.cookie.expires).getTime()
        : Date.now() + 24 * 60 * 60 * 1000;
      this.setStatement.run(sid, JSON.stringify(sess), expiresAt);
      callback(null);
    } catch (error) {
      callback(error);
    }
  }

  destroy(sid, callback = () => {}) {
    try {
      this.destroyStatement.run(sid);
      callback(null);
    } catch (error) {
      callback(error);
    }
  }

  touch(sid, sess, callback = () => {}) {
    try {
      const expiresAt = sess.cookie?.expires
        ? new Date(sess.cookie.expires).getTime()
        : Date.now() + 24 * 60 * 60 * 1000;
      this.touchStatement.run(expiresAt, sid);
      callback(null);
    } catch (error) {
      callback(error);
    }
  }
}

app.use(express.json({ limit: '1mb' }));
app.use(session({
  name: 'workiq.sid',
  secret: sessionSecret || 'development-only-change-this-secret',
  store: new SQLiteSessionStore(database),
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    maxAge: 24 * 60 * 60 * 1000
  }
}));

const defaultState = {
  tasks: [
    { id: '1', title: 'Set up secure accounts and server sessions', priority: 'Urgent', status: 'Completed', est: 45 },
    { id: '2', title: 'Design responsive productivity dashboard', priority: 'High', status: 'In Progress', est: 60 },
    { id: '3', title: 'Review weekly sprint analytics', priority: 'Medium', status: 'Todo', est: 30 }
  ],
  workSecondsToday: 5400,
  breakSecondsToday: 900,
  dailyGoalHours: 6,
  sessionLogs: [
    { task: 'Deep Work Sprint', duration: '45 mins', time: '09:30 AM' }
  ]
};

function requireUser(req, res, next) {
  if (!req.session.userId) {
    return res.status(401).json({ error: 'Please sign in to continue.' });
  }
  next();
}

function publicUser(user) {
  return { name: user.name, email: user.email };
}

function startUserSession(req, userId) {
  return new Promise((resolve, reject) => {
    req.session.regenerate(error => {
      if (error) return reject(error);
      req.session.userId = userId;
      resolve();
    });
  });
}

app.post('/api/auth/register', async (req, res, next) => {
  const name = typeof req.body.name === 'string' ? req.body.name.trim() : '';
  const email = typeof req.body.email === 'string' ? req.body.email.trim().toLowerCase() : '';
  const password = typeof req.body.password === 'string' ? req.body.password : '';

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ error: 'Enter a valid email address.' });
  }
  if (password.length < 8) {
    return res.status(400).json({ error: 'Password must be at least 8 characters.' });
  }
  if (name.length > 100) {
    return res.status(400).json({ error: 'Name must be 100 characters or fewer.' });
  }

  try {
    const passwordHash = await bcrypt.hash(password, 12);
    const result = database.prepare(
      'INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)'
    ).run(name || email.split('@')[0], email, passwordHash);
    await startUserSession(req, Number(result.lastInsertRowid));
    res.status(201).json({ user: { name: name || email.split('@')[0], email } });
  } catch (error) {
    if (error.code === 'SQLITE_CONSTRAINT_UNIQUE') {
      return res.status(409).json({ error: 'Account already exists. Please sign in.' });
    }
    next(error);
  }
});

app.post('/api/auth/login', async (req, res, next) => {
  const email = typeof req.body.email === 'string' ? req.body.email.trim().toLowerCase() : '';
  const password = typeof req.body.password === 'string' ? req.body.password : '';
  const user = database.prepare(
    'SELECT id, name, email, password_hash FROM users WHERE email = ?'
  ).get(email);

  try {
    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
      return res.status(401).json({ error: 'Invalid email or password.' });
    }
    await startUserSession(req, user.id);
    res.json({ user: publicUser(user) });
  } catch (error) {
    next(error);
  }
});

app.get('/api/auth/me', (req, res) => {
  if (!req.session.userId) {
    return res.status(401).json({ error: 'Not signed in.' });
  }
  const user = database.prepare('SELECT name, email FROM users WHERE id = ?')
    .get(req.session.userId);
  if (!user) {
    return req.session.destroy(() => res.status(401).json({ error: 'Session expired.' }));
  }
  res.json({ user: publicUser(user) });
});

app.post('/api/auth/logout', (req, res, next) => {
  req.session.destroy(error => {
    if (error) return next(error);
    res.clearCookie('workiq.sid', { httpOnly: true, sameSite: 'lax' });
    res.status(204).end();
  });
});

app.get('/api/state', requireUser, (req, res) => {
  const row = database.prepare('SELECT state FROM user_state WHERE user_id = ?')
    .get(req.session.userId);
  res.json({ state: row ? JSON.parse(row.state) : defaultState });
});

app.put('/api/state', requireUser, (req, res) => {
  const state = req.body?.state;
  if (!state || typeof state !== 'object' || Array.isArray(state)
      || !Array.isArray(state.tasks) || !Array.isArray(state.sessionLogs)
      || !Number.isFinite(state.workSecondsToday) || state.workSecondsToday < 0
      || !Number.isFinite(state.breakSecondsToday) || state.breakSecondsToday < 0
      || !Number.isInteger(state.dailyGoalHours)
      || state.dailyGoalHours < 1 || state.dailyGoalHours > 16) {
    return res.status(400).json({ error: 'Invalid app state.' });
  }
  if (state.tasks.length > 500 || state.sessionLogs.length > 1000) {
    return res.status(400).json({ error: 'App state exceeds the allowed size.' });
  }
  const validTasks = state.tasks.every(task =>
    task && typeof task.id === 'string' && /^[A-Za-z0-9_-]{1,80}$/.test(task.id)
    && typeof task.title === 'string' && task.title.trim().length > 0 && task.title.length <= 500
    && ['Urgent', 'High', 'Medium', 'Low'].includes(task.priority)
    && ['Todo', 'In Progress', 'Completed'].includes(task.status)
    && Number.isInteger(task.est) && task.est >= 1 && task.est <= 480
  );
  const validLogs = state.sessionLogs.every(log =>
    log && typeof log.task === 'string' && log.task.length <= 500
    && typeof log.duration === 'string' && log.duration.length <= 50
    && typeof log.time === 'string' && log.time.length <= 50
  );
  if (!validTasks || !validLogs) {
    return res.status(400).json({ error: 'Task or focus-session data is invalid.' });
  }

  const serializedState = JSON.stringify({
    tasks: state.tasks,
    workSecondsToday: state.workSecondsToday,
    breakSecondsToday: state.breakSecondsToday,
    dailyGoalHours: state.dailyGoalHours,
    sessionLogs: state.sessionLogs
  });
  database.prepare(`
    INSERT INTO user_state (user_id, state) VALUES (?, ?)
    ON CONFLICT(user_id) DO UPDATE SET state = excluded.state
  `).run(req.session.userId, serializedState);
  res.status(204).end();
});

app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'part3.html')));

app.use((error, req, res, next) => {
  console.error(error);
  if (res.headersSent) return next(error);
  res.status(500).json({ error: 'An unexpected server error occurred.' });
});

app.listen(port, () => {
  console.log(`Work IQ is running at http://localhost:${port}`);
});
