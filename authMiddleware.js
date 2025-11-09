import { verifyAccessToken } from "./tokenUtils";

export default function authMiddleware(req, res, next) {
    const authHeader = req.headers.authorization;

    if (!authHeader) return res.status(401).json({ message: 'Missing Authorization header' });

    const [scheme, token] = authHeader.split(' ');
    if (scheme !== 'Bearer' || !token) {
        return res.status(401).json({ message: 'Invalid Authorization scheme' });
    }
    // if (!authHeader || !authHeader.startsWith('Bearer ')) {
    //     return res.status(401).json({ message: 'Missing/Invalid Authorization header' });
    // };

    try {
        const payload = verifyAccessToken(token);
        req.user = payload;         //payload  contains{sub:userId, role}
        next();
    } catch (err) {
        return res.status(401).json({ message: 'Invalid or expired token' });
    }
}