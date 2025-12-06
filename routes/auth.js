const express = require('express');
const router = express.Router();
const { body, validationResult } = require('express-validator');
const bcrypt = require('bcrypt');
const User = require('../models/User');
const { signAccessToken, signRefreshToken, verifyRefreshToken, REFRESH_EXPIRES } = require('../utils/jwt');
const jwt = require('jsonwebtoken'); 


const COOKIE_NAME = 'jid';

// Signup
router.post('/signup',
  body('email').isEmail(),
  body('password').isLength({ min: 6 }),
  body('role').optional().isIn(['user', 'admin']),
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });

    const { email, password, role } = req.body;
    try {
      const existing = await User.findOne({ email });
      if (existing) return res.status(400).json({ message: 'Email already in use' });

      const saltRounds = 12;
      const passwordHash = await bcrypt.hash(password, saltRounds);

      const user = new User({
        email,
        passwordHash,
        role: role || 'user'
      });

      await user.save();

      // Return basic info
      res.status(201).json({ message: 'User created', userId: user._id, role: user.role });
    } catch (err) {
      console.error(err);
      res.status(500).json({ message: 'Server error' });
    }
  }
);

// Login -> returns access token and sets refresh token as httpOnly cookie
router.post('/login',
  body('email').isEmail(),
  body('password').exists(),
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });

    const { email, password } = req.body;
    try {
      const user = await User.findOne({ email });
      if (!user) return res.status(400).json({ message: 'Invalid credentials' });

      const ok = await bcrypt.compare(password, user.passwordHash);
      if (!ok) return res.status(400).json({ message: 'Invalid credentials' });

      const accessToken = signAccessToken({ id: user._id, role: user.role });
      const refreshToken = signRefreshToken({ id: user._id });

    
      const decoded = jwt.decode(refreshToken);
      const expiresAt = new Date(decoded.exp * 1000);

      user.refreshTokens.push({ token: refreshToken, expiresAt });
      await user.save();

      // Set refresh token cookie (httpOnly)
      const cookieOptions = {
        httpOnly: true,
        secure: process.env.COOKIE_SECURE === 'true', // set true on prod with https
        sameSite: 'lax',
        // domain: process.env.COOKIE_DOMAIN,
        maxAge: expiresAt - Date.now()
      };
      res.cookie(COOKIE_NAME, refreshToken, cookieOptions);

      res.json({ accessToken });
    } catch (err) {
      console.error(err);
      res.status(500).json({ message: 'Server error' });
    }
  }
);

// Refresh token endpoint: read refresh token from cookie, verify, issue new access token
router.post('/refresh-token', async (req, res) => {
  try {
    const token = req.cookies[COOKIE_NAME];
    if (!token) return res.status(401).json({ message: 'Missing refresh token' });

    let payload;
    try {
      payload = verifyRefreshToken(token); // will throw if invalid/expired
    } catch (err) {
      return res.status(401).json({ message: 'Invalid refresh token' });
    }

    const user = await User.findById(payload.id);
    if (!user) return res.status(401).json({ message: 'User not found' });

    // check if token exists in DB (revocation support)
    const stored = user.refreshTokens.find(rt => rt.token === token);
    if (!stored) return res.status(401).json({ message: 'Refresh token revoked' });

    // optional: check expiry in DB
    if (new Date() > stored.expiresAt) {
      // remove expired token
      user.refreshTokens = user.refreshTokens.filter(rt => rt.token !== token);
      await user.save();
      return res.status(401).json({ message: 'Refresh token expired' });
    }

    // issue new access token
    const newAccessToken = signAccessToken({ id: user._id, role: user.role });
    res.json({ accessToken: newAccessToken });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// Logout -> remove refresh token from DB and clear cookie
router.post('/logout', async (req, res) => {
  try {
    const token = req.cookies[COOKIE_NAME];
    if (token) {
      // try to decode to find user
      try {
        const payload = jwt.decode(token);
        if (payload && payload.id) {
          const user = await User.findById(payload.id);
          if (user) {
            user.refreshTokens = user.refreshTokens.filter(rt => rt.token !== token);
            await user.save();
          }
        }
      } catch (e) {
        // ignore decode errors
      }
    }
    // clear cookie
    res.clearCookie(COOKIE_NAME);
    res.json({ message: 'Logged out' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

module.exports = router;
