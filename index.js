import express from 'express';
import cors from 'cors';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import dotenv from 'dotenv';
import { Low } from 'lowdb';
import { JSONFile } from 'lowdb/node';
import { nanoid } from 'nanoid';
import { signAccessToken, verifyAccessToken, generateRefreshToken, REFRESH_TOKEN_EXPIRES } from './tokenUtils.js';

dotenv.config();

//DB setup
const adapter = new JSONFile('./db.json');
const db = new Low(adapter, { users: [], companies: [], contacts: [] });
await db.read();

//express setup
const app = express();
app.use(cors());
app.use(express.json());

// middleware for verifying JWT
function authMiddleware(req, res, next) {
    const authHeader = req.headers.authorization;
    if (!authHeader) return res.status(401).json({ message: 'No token' });

    const token = authHeader.split(' ')[1];
    try {
        const payload = verifyAccessToken(token);
        req.user = payload;
        next();
    } catch (err) {
        return res.status(401).json({ message: 'Invalid or expired token' });
    }
}

//login
app.post('/login', async (req, res) => {
    const { email, password } = req.body;
    await db.read();

    const user = db.data.users.find((u) => u.email === email);
    if (!user) return res.status(401).json({ message: 'Invalid credentials' });

    const valid = await bcrypt.compare(password, user.password);
    if (!valid) return res.status(401).json({ message: 'Invalid credentials' });

    const accessToken = signAccessToken({ sub: user.id, email: user.email, role: user.role });
    const refreshToken = generateRefreshToken();

    user.refreshToken = refreshToken;
    user.refreshTokenExpiresAt =
        Date.now() + REFRESH_TOKEN_EXPIRES * 24 * 60 * 60 * 1000;
    await db.write();

    res.json({
        accessToken,
        refreshToken,
        user: {
            id: user.id,
            name: user.name,
            email: user.email,
            role: user.role,
        },
        expiresAt: Date.now() + 15 * 60 * 1000, //15 min
    });
});


//register
app.post('/register', async (req, res) => {
    const { name, email, password, role } = req.body;
    if (!name || !email || !password)
        return res.status(400).json({ message: 'Missing fields' });

    await db.read();
    const existing = db.data.users.find((u) => u.email === email);
    if (existing)
        return res.status(400).json({ message: 'User already exists' });

    const hashed = await bcrypt.hash(password, 10);

    const newUser = {
        id: nanoid(),
        name,
        email,
        password: hashed,
        role: role || 'user',
        refreshToken: null,
        refreshTokenExpiresAt: null,
    };

    db.data.users.push(newUser);
    await db.write();

    res.status(201).json({ message: 'User registered successfully' });
});



//refresh token
app.post('/refresh', async (req, res) => {
    const { refreshToken } = req.body;
    if (!refreshToken)
        return res.status(400).json({ message: 'Missing refresh token' });

    await db.read();
    const user = db.data.users.find((u) => u.refreshToken === refreshToken);
    if (!user) {
        return res.status(401).json({ message: 'Invalid refresh token' });
    }

    if (Date.now() > user.refreshTokenExpiresAt) {
        return res.status(401).json({ message: 'Refresh token expired' });
    }

    const newAccessToken = signAccessToken({ sub: user.id, email: user.email });
    const newRefreshToken = generateRefreshToken();
    user.refreshToken = newRefreshToken;
    user.refreshTokenExpiresAt =
        Date.now() + REFRESH_TOKEN_EXPIRES * 24 * 60 * 60 * 1000;
    await db.write();

    res.json({
        accessToken: newAccessToken,
        refreshToken: newRefreshToken,
        expiresAt: Date.now() + 15 * 60 * 1000,
    });
});

//users auth
app.get('/users', authMiddleware, async (req, res) => {
    await db.read();
    const user = db.data.users.find((u) => u.id === req.user.sub);
    if (!user) {
        return res.status(404).json({ message: 'User not found' });
    }

    const safeUser = {
        id: user.id,
        name: user.name,
        email: user.email,
        role: user.role,
    };
    res.json(safeUser);
});

//companies crud opps
app.get('/companies', authMiddleware, async (req, res) => {
    await db.read();
    res.json(db.data.companies);
});

app.post('/companies', authMiddleware, async (req, res) => {
    await db.read();
    const newItem = { id: nanoid(), ...req.body };
    db.data.companies.push(newItem);
    await db.write();
    res.status(201).json(newItem);
});

app.patch('/companies/:id', authMiddleware, async (req, res) => {
    await db.read();
    const item = db.data.companies.find((c) => c.id === req.params.id);
    if (!item) return res.status(404).json({ message: 'Not found' });
    Object.assign(item, req.body);
    await db.write();
    res.json(item);
});

app.delete('/companies/:id', authMiddleware, async (req, res) => {
    await db.read();
    db.data.companies = db.data.companies.filter((c) => c.id !== req.params.id);
    await db.write();
    res.json({ id: req.params.id });
});

//constacts crud opps
app.get('/contacts', authMiddleware, async (req, res) => {
    await db.read();

    const contactsWithCompanies = db.data.contacts.map(contact => {
        const company = db.data.companies.find(c => c.id === contact.companyId);
        return {
            ...contact,
            company: company ? { id: company.id, name: company.name } : null,
        };
    });

    res.json(contactsWithCompanies);
});


app.post('/contacts', authMiddleware, async (req, res) => {
    await db.read();
    const newItem = { id: nanoid(), tags: [], ...req.body };
    db.data.contacts.push(newItem);
    await db.write();

    const company = db.data.companies.find(c => c.id === newItem.companyId);
    const contactWithCompany = {
        ...newItem,
        company: company ? { id: company.id, name: company.name } : null,
    };

    res.status(201).json(contactWithCompany);
});

app.patch('/contacts/:id', authMiddleware, async (req, res) => {
    await db.read();
    const contact = db.data.contacts.find((c) => c.id === req.params.id);
    if (!contact) return res.status(404).json({ message: 'Not found' });

    //update contact fields
    Object.assign(contact, req.body);
    await db.write();

    const company = db.data.companies.find(c => c.id === contact.companyId);
    const contactWithCompany = {
        ...contact,
        company: company ? { id: company.id, name: company.name } : null,
    };

    res.json(contactWithCompany);
});


app.delete('/contacts/:id', authMiddleware, async (req, res) => {
    await db.read();
    db.data.contacts = db.data.contacts.filter((c) => c.id !== req.params.id);
    await db.write();
    res.json({ id: req.params.id });
});



const PORT = process.env.PORT || 4000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
