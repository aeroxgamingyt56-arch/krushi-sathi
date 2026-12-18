const express = require('express');
const fs = require('fs');
const initSqlJs = require('sql.js');
const bcrypt = require('bcryptjs');
const session = require('express-session');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');

const app = express();
const PORT = process.env.PORT || 3000;
const DB_FILE = 'krushi.db';

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json());
app.use(express.static(__dirname));



const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 20 });

app.use(session({
    secret: 'krushi-sathi-win81-secret-key',
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true, maxAge: 24 * 60 * 60 * 1000 }
}));

let db;

function saveDatabase() {
    const data = db.export();
    fs.writeFileSync(DB_FILE, Buffer.from(data));
}

function requireLogin(req, res, next) {
    if (!req.session.user) {
        return res.status(401).json({ success: false, message: 'Please log in first.' });
    }
    next();
}

async function startServer() {
    const SQL = await initSqlJs();
    
    if (fs.existsSync(DB_FILE)) {
        const fileBuffer = fs.readFileSync(DB_FILE);
        db = new SQL.Database(fileBuffer);
    } else {
        db = new SQL.Database();
    }

    db.run(`
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            phone TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS crops (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            farmer_name TEXT NOT NULL,
            phone TEXT NOT NULL,
            crop_name TEXT NOT NULL,
            quantity TEXT NOT NULL,
            price TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS posts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            author TEXT NOT NULL,
            message TEXT NOT NULL
        );
    `);
    saveDatabase();

    // --- REGISTER ---
    app.post('/api/register', authLimiter, async (req, res) => {
        const { name, phone, password } = req.body;
        if (!name || !phone || !password || password.length < 6) {
            return res.status(400).json({ success: false, message: 'Fill all fields (min 6 char password).' });
        }

        const existing = db.exec("SELECT id FROM users WHERE phone = ?", [phone.trim()]);
        if (existing.length > 0 && existing[0].values.length > 0) {
            return res.status(400).json({ success: false, message: 'Mobile number already registered.' });
        }

        const hashed = await bcrypt.hash(password, 10);
        db.run("INSERT INTO users (name, phone, password) VALUES (?, ?, ?)", [name.trim(), phone.trim(), hashed]);
        saveDatabase();
        res.json({ success: true, message: 'Account created! You can now log in.' });
    });

    // --- LOGIN ---
    app.post('/api/login', authLimiter, async (req, res) => {
        const { phone, password } = req.body;
        const result = db.exec("SELECT id, name, phone, password FROM users WHERE phone = ?", [phone]);

        if (result.length === 0 || result[0].values.length === 0) {
            return res.status(401).json({ success: false, message: 'Invalid phone or password.' });
        }

        const [id, name, userPhone, hashedPassword] = result[0].values[0];
        const isMatch = await bcrypt.compare(password, hashedPassword);

        if (!isMatch) {
            return res.status(401).json({ success: false, message: 'Invalid phone or password.' });
        }

        req.session.user = { id, name, phone: userPhone };
        res.json({ success: true, message: `Welcome back, ${name}!`, user: req.session.user });
    });

    // --- LOGOUT ---
    app.post('/api/logout', (req, res) => {
        req.session.destroy();
        res.json({ success: true });
    });

    // --- SELL CROPS ---
    app.get('/api/crops', (req, res) => {
        const result = db.exec("SELECT * FROM crops ORDER BY id DESC");
        if (result.length === 0) return res.json([]);
        const crops = result[0].values.map(row => ({
            id: row[0], farmer_name: row[1], phone: row[2], crop_name: row[3], quantity: row[4], price: row[5]
        }));
        res.json(crops);
    });

    app.post('/api/crops', requireLogin, (req, res) => {
        const { crop_name, quantity, price } = req.body;
        db.run("INSERT INTO crops (farmer_name, phone, crop_name, quantity, price) VALUES (?, ?, ?, ?, ?)",
            [req.session.user.name, req.session.user.phone, crop_name, quantity, price]);
        saveDatabase();
        res.json({ success: true, message: 'Crop listed for sale!' });
    });

    // --- COMMUNITY TALK ---
    app.get('/api/posts', (req, res) => {
        const result = db.exec("SELECT * FROM posts ORDER BY id DESC");
        if (result.length === 0) return res.json([]);
        const posts = result[0].values.map(row => ({ id: row[0], author: row[1], message: row[2] }));
        res.json(posts);
    });

    app.post('/api/posts', requireLogin, (req, res) => {
        const { message } = req.body;
        db.run("INSERT INTO posts (author, message) VALUES (?, ?)", [req.session.user.name, message]);
        saveDatabase();
        res.json({ success: true });
    });
	    // --- ADMIN LOGIN & CONTROL PANEL ---
    const ADMIN_SECRET = 'Admin@123'; // <-- Change this to your secret password!

    function requireAdmin(req, res, next) {
        if (!req.session.isAdmin) {
            return res.status(403).json({ success: false, message: 'Admin access denied!' });
        }
        next();
    }

    app.post('/api/admin/login', authLimiter, (req, res) => {
        const { password } = req.body;
        if (password !== ADMIN_SECRET) {
            return res.status(401).json({ success: false, message: 'Wrong Admin Password!' });
        }
        req.session.isAdmin = true;
        res.json({ success: true, message: 'Admin Mode Unlocked!' });
    });

    app.get('/api/admin/users', requireAdmin, (req, res) => {
        const result = db.exec("SELECT id, name, phone FROM users ORDER BY id DESC");
        if (result.length === 0) return res.json([]);
        res.json(result[0].values.map(r => ({ id: r[0], name: r[1], phone: r[2] })));
    });

    app.delete('/api/admin/users/:id', requireAdmin, (req, res) => {
        db.run("DELETE FROM users WHERE id = ?", [req.params.id]);
        saveDatabase();
        res.json({ success: true });
    });

    app.delete('/api/admin/crops/:id', requireAdmin, (req, res) => {
        db.run("DELETE FROM crops WHERE id = ?", [req.params.id]);
        saveDatabase();
        res.json({ success: true });
    });

    app.delete('/api/admin/posts/:id', requireAdmin, (req, res) => {
        db.run("DELETE FROM posts WHERE id = ?", [req.params.id]);
        saveDatabase();
        res.json({ success: true });
    });


    app.listen(PORT, () => {
        console.log(`Secure Krushi Sathi running at http://localhost:${PORT}`);
    });
}

startServer();
