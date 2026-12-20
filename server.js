const express = require('express');
const { createClient } = require('@libsql/client');
const bcrypt = require('bcryptjs');
const session = require('express-session');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');

const app = express();
const PORT = process.env.PORT || 3000;
const ADMIN_SECRET = process.env.ADMIN_SECRET || 'Admin@123';

// Connect to permanent Turso Cloud SQLite Database
const db = createClient({
    url: process.env.TURSO_URL,
    authToken: process.env.TURSO_TOKEN
});

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json());
app.use(express.static('public'));

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 20 });

app.use(session({
    secret: 'krushi-sathi-permanent-secret-key',
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true, maxAge: 24 * 60 * 60 * 1000 }
}));

function requireLogin(req, res, next) {
    if (!req.session.user) {
        return res.status(401).json({ success: false, message: 'Please log in first.' });
    }
    next();
}

function requireAdmin(req, res, next) {
    if (!req.session.isAdmin) {
        return res.status(403).json({ success: false, message: 'Admin access denied!' });
    }
    next();
}

async function initTables() {
    await db.execute(`
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            phone TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        )
    `);
    await db.execute(`
        CREATE TABLE IF NOT EXISTS crops (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            farmer_name TEXT NOT NULL,
            phone TEXT NOT NULL,
            crop_name TEXT NOT NULL,
            quantity TEXT NOT NULL,
            price TEXT NOT NULL
        )
    `);
    await db.execute(`
        CREATE TABLE IF NOT EXISTS posts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            author TEXT NOT NULL,
            message TEXT NOT NULL
        )
    `);
}

// --- LIVE WEATHER PROXY (Bypasses Windows 8.1 SSL/CORS issues) ---
app.get('/api/weather', async (req, res) => {
    const { lat, lon } = req.query;

    if (!lat || !lon) {
        return res.status(400).json({ error: 'Missing lat or lon query parameters' });
    }

    try {
        const host = ['api', 'open-meteo', 'com'].join('.');
        const apiUrl = new URL(`https://${host}/v1/forecast`);
        apiUrl.searchParams.set('latitude', lat);
        apiUrl.searchParams.set('longitude', lon);
        apiUrl.searchParams.set('current', 'temperature_2m,relative_humidity_2m,wind_speed_10m');
        apiUrl.searchParams.set('daily', 'temperature_2m_max,temperature_2m_min,precipitation_probability_max');
        apiUrl.searchParams.set('timezone', 'auto');

        const response = await fetch(apiUrl.toString());
        if (!response.ok) {
            throw new Error(`Open-Meteo responded with HTTP ${response.status}`);
        }

        const data = await response.json();
        res.json(data);
    } catch (err) {
        console.error('Weather API Error:', err.message);
        res.status(500).json({ error: 'Weather fetch failed', details: err.message });
    }
});






// --- REGISTER ---
app.post('/api/register', authLimiter, async (req, res) => {
    const { name, phone, password } = req.body;
    if (!name || !phone || !password || password.length < 6) {
        return res.status(400).json({ success: false, message: 'Fill all fields (min 6 char password).' });
    }

    try {
        const hashed = await bcrypt.hash(password, 10);
        await db.execute({
            sql: 'INSERT INTO users (name, phone, password) VALUES (?, ?, ?)',
            args: [name.trim(), phone.trim(), hashed]
        });
        res.json({ success: true, message: 'Account created! You can now log in.' });
    } catch (err) {
        res.status(400).json({ success: false, message: 'Mobile number already registered.' });
    }
});

// --- LOGIN ---
app.post('/api/login', authLimiter, async (req, res) => {
    const { phone, password } = req.body;
    const result = await db.execute({
        sql: 'SELECT id, name, phone, password FROM users WHERE phone = ?',
        args: [phone.trim()]
    });

    if (result.rows.length === 0) {
        return res.status(401).json({ success: false, message: 'Invalid phone or password.' });
    }

    const user = result.rows[0];
    const isMatch = await bcrypt.compare(password, user.password);

    if (!isMatch) {
        return res.status(401).json({ success: false, message: 'Invalid phone or password.' });
    }

    req.session.user = { id: user.id, name: user.name, phone: user.phone };
    res.json({ success: true, message: `Welcome back, ${user.name}!`, user: req.session.user });
});

// --- LOGOUT ---
app.post('/api/logout', (req, res) => {
    req.session.destroy();
    res.json({ success: true });
});

// --- SELL CROPS ---
app.get('/api/crops', async (req, res) => {
    const result = await db.execute('SELECT * FROM crops ORDER BY id DESC');
    res.json(result.rows);
});

app.post('/api/crops', requireLogin, async (req, res) => {
    const { crop_name, quantity, price } = req.body;
    await db.execute({
        sql: 'INSERT INTO crops (farmer_name, phone, crop_name, quantity, price) VALUES (?, ?, ?, ?, ?)',
        args: [req.session.user.name, req.session.user.phone, crop_name, quantity, price]
    });
    res.json({ success: true, message: 'Crop listed for sale!' });
});

// --- COMMUNITY TALK ---
app.get('/api/posts', async (req, res) => {
    const result = await db.execute('SELECT * FROM posts ORDER BY id DESC');
    res.json(result.rows);
});

app.post('/api/posts', requireLogin, async (req, res) => {
    const { message } = req.body;
    await db.execute({
        sql: 'INSERT INTO posts (author, message) VALUES (?, ?)',
        args: [req.session.user.name, message]
    });
    res.json({ success: true });
});

// --- ADMIN LOGIN & CONTROLS ---
app.post('/api/admin/login', authLimiter, (req, res) => {
    const { password } = req.body;
    if (password !== ADMIN_SECRET) {
        return res.status(401).json({ success: false, message: 'Wrong Admin Password!' });
    }
    req.session.isAdmin = true;
    res.json({ success: true, message: 'Admin Mode Unlocked!' });
});

app.get('/api/admin/users', requireAdmin, async (req, res) => {
    const result = await db.execute('SELECT id, name, phone FROM users ORDER BY id DESC');
    res.json(result.rows);
});

app.delete('/api/admin/users/:id', requireAdmin, async (req, res) => {
    await db.execute({ sql: 'DELETE FROM users WHERE id = ?', args: [req.params.id] });
    res.json({ success: true });
});

app.delete('/api/admin/crops/:id', requireAdmin, async (req, res) => {
    await db.execute({ sql: 'DELETE FROM crops WHERE id = ?', args: [req.params.id] });
    res.json({ success: true });
});

app.delete('/api/admin/posts/:id', requireAdmin, async (req, res) => {
    await db.execute({ sql: 'DELETE FROM posts WHERE id = ?', args: [req.params.id] });
    res.json({ success: true });
});

initTables().then(() => {
    app.listen(PORT, () => {
        console.log(`Krushi Sathi connected to Turso Cloud DB on port ${PORT}`);
    });
});
