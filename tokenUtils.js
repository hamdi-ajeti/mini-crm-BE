import jwt from 'jsonwebtoken';
import { nanoid } from 'nanoid';

const ACCESS_TOKEN_SECRET = process.env.ACCESS_TOKEN_SECRET || 'access-token-secret';
const ACCESS_TOKEN_EXPIRES = process.env.ACCESS_TOKEN_EXPIRES || '15m'; // so it expires i 15 minutes
const REFRESH_TOKEN_EXPIRES = process.env.REFRESH_TOKEN_EXPIRES || 7; // so it expires in 7 days

export function signAccessToken(payload) {
    return jwt.sign(payload, ACCESS_TOKEN_SECRET, { expiresIn: ACCESS_TOKEN_EXPIRES });
}


export function verifyAccessToken(token) {
    return jwt.verify(token, ACCESS_TOKEN_SECRET);
}

export function generateRefreshToken() {
    return nanoid();
}

export { REFRESH_TOKEN_EXPIRES };