const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const asyncHandler = require('../middleware/asyncHandler');
const User = require('../models/User');
const sendEmail = require('../utils/sendEmail');
const dotenv = require("dotenv");

dotenv.config();


const ACCESS_EXPIRES = process.env.ACCESS_TOKEN_EXPIRES_IN || '15m';
const REFRESH_EXPIRES = process.env.REFRESH_TOKEN_EXPIRES_IN || '7d';
const ACCESS_SECRET = process.env.JWT_ACCESS_SECRET;
const REFRESH_SECRET = process.env.JWT_REFRESH_SECRET;
const COOKIE_NAME = 'refreshToken';
const COOKIE_OPTIONS = {
  httpOnly: true,
  secure: process.env.COOKIE_SECURE === 'true', // true in prod over https
  sameSite: 'lax',
  domain: process.env.COOKIE_DOMAIN || undefined,
  // maxAge set per-token below (ms)
};

/** Helpers **/
function signAccessToken(user) {
  return jwt.sign(
    {
      sub: user._id.toString(),
      role: user.role,
      email: user.email,
    },
    ACCESS_SECRET,
    { expiresIn: ACCESS_EXPIRES }
  );
}

function signRefreshToken(user) {
  // include a random jti so we can identify individual refresh token instances if needed
  return jwt.sign(
    {
      sub: user._id.toString(),
      jti: crypto.randomBytes(16).toString('hex'),
    },
    REFRESH_SECRET,
    { expiresIn: REFRESH_EXPIRES }
  );
}

/**
 * Register user
 * POST /api/auth/register
 * body: { name, email, password }
 */
exports.register = asyncHandler(async (req, res) => {
  const { name, email, password } = req.body;
  if (!name || !email || !password) {
    res.status(400);
    throw new Error('Please provide name, email and password');
  }

  const exists = await User.findOne({ email });
  if (exists) {
    res.status(400);
    throw new Error('User with that email already exists');
  }

  const user = await User.create({ name, email, password });

  // issue tokens
  const accessToken = signAccessToken(user);
  const refreshToken = signRefreshToken(user);

  // persist hashed refresh token on user (we have helper on model)
  await user.addRefreshToken(refreshToken, { userAgent: req.get('User-Agent') });

  // set cookie (refresh)
  const cookieOpts = {
    ...COOKIE_OPTIONS,
    maxAge: msToMs(REFRESH_EXPIRES),
  };
  res.cookie(COOKIE_NAME, refreshToken, cookieOpts);

  res.status(201).json({
    success: true,
    data: {
      user: {
        id: user._id,
        name: user.name,
        email: user.email,
        role: user.role,
      },
      accessToken,
    },
  });
});

/**
 * Login
 * POST /api/auth/login
 * body: { email, password }
 */
exports.login = asyncHandler(async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) {
    res.status(400);
    throw new Error('Please provide email and password');
  }

  const user = await User.findOne({ email }).select('+password');
  if (!user) {
    res.status(401);
    throw new Error('Invalid credentials');
  }

  const isMatch = await user.matchPassword(password);
  if (!isMatch) {
    res.status(401);
    throw new Error('Invalid credentials');
  }

  // issue tokens
  const accessToken = signAccessToken(user);
  const refreshToken = signRefreshToken(user);

  // store hashed refresh token
  await user.addRefreshToken(refreshToken, { userAgent: req.get('User-Agent') });

  // set cookie
  const cookieOpts = {
    ...COOKIE_OPTIONS,
    maxAge: msToMs(REFRESH_EXPIRES),
  };
  res.cookie(COOKIE_NAME, refreshToken, cookieOpts);

  res.json({
    success: true,
    data: {
      user: {
        id: user._id,
        name: user.name,
        email: user.email,
        role: user.role,
      },
      accessToken,
    },
  });
});

/**
 * Refresh token endpoint
 * POST /api/auth/refresh
 * reads refresh cookie, verifies, rotates tokens
 */
exports.refreshToken = asyncHandler(async (req, res) => {
  const token = req.cookies?.[COOKIE_NAME];
  if (!token) {
    res.status(401);
    throw new Error('No refresh token provided');
  }

  let payload;
  try {
    payload = jwt.verify(token, REFRESH_SECRET);
  } catch (err) {
    res.status(401);
    throw new Error('Invalid refresh token');
  }

  const userId = payload.sub;
  const user = await User.findById(userId);
  if (!user) {
    res.status(401);
    throw new Error('User not found');
  }

  // ensure this refresh token exists for the user (we store hashed version)
  if (!user.hasRefreshToken(token)) {
    // possible reuse / theft — clear all refresh tokens for security (optional)
    user.refreshTokens = [];
    await user.save();
    res.clearCookie(COOKIE_NAME);
    res.status(401);
    throw new Error('Refresh token invalidated. Please login again.');
  }

  // rotate: remove the used token and issue a new refresh token
  await user.removeRefreshToken(token);

  const newRefreshToken = signRefreshToken(user);
  await user.addRefreshToken(newRefreshToken, { userAgent: req.get('User-Agent') });

  // issue new access token
  const accessToken = signAccessToken(user);

  // set new refresh cookie
  const cookieOpts = {
    ...COOKIE_OPTIONS,
    maxAge: msToMs(REFRESH_EXPIRES),
  };
  res.cookie(COOKIE_NAME, newRefreshToken, cookieOpts);

  res.json({
    success: true,
    data: { accessToken },
  });
});

/**
 * Logout
 * POST /api/auth/logout
 * removes refresh token from DB and clears cookie
 */
exports.logout = asyncHandler(async (req, res) => {
  const token = req.cookies?.[COOKIE_NAME];
  if (token && req.user) {
    // if we have req.user (protected route), remove by token or remove all for user
    try {
      await req.user.removeRefreshToken(token);
    } catch (e) {
      // ignore
    }
  } else if (token) {
    // try lookup by token owner
    try {
      const decoded = jwt.verify(token, REFRESH_SECRET);
      const user = await User.findById(decoded.sub);
      if (user) {
        await user.removeRefreshToken(token);
      }
    } catch (e) {
      // ignore
    }
  }

  res.clearCookie(COOKIE_NAME, COOKIE_OPTIONS);
  res.json({ success: true, message: 'Logged out' });
});

/**
 * Forgot password
 * POST /api/auth/forgot
 * body: { email }
 */
exports.forgotPassword = asyncHandler(async (req, res) => {
  const { email } = req.body;
  if (!email) {
    res.status(400);
    throw new Error('Please provide an email');
  }

  const user = await User.findOne({ email });
  if (!user) {
    // don't reveal that email doesn't exist - respond OK for security
    return res.json({ success: true, message: 'Password reset email sent if that email is registered.' });
  }

  const resetTokenPlain = user.getResetPasswordToken();
  await user.save({ validateBeforeSave: false });

  const resetUrl = `${process.env.CLIENT_URL}/reset-password/${resetTokenPlain}`;

  const message = `
    You are receiving this email because you (or someone else) requested a password reset.
    Please make a POST request to: \n\n ${resetUrl}
    \nIf you did not request this, please ignore.
  `;

  try {
    await sendEmail({
      to: user.email,
      subject: 'Password reset token',
      text: message,
    });

    res.json({ success: true, message: 'Password reset email sent' });
  } catch (err) {
    // cleanup on failure
    user.resetPasswordToken = undefined;
    user.resetPasswordExpire = undefined;
    await user.save({ validateBeforeSave: false });

    res.status(500);
    throw new Error('Email could not be sent');
  }
});

/**
 * Reset password
 * PUT /api/auth/reset/:resetToken
 * body: { password }
 */
exports.resetPassword = asyncHandler(async (req, res) => {
  const { resetToken } = req.params;
  const { password } = req.body;

  if (!resetToken) {
    res.status(400);
    throw new Error('Invalid or missing reset token');
  }

  const hashed = crypto.createHash('sha256').update(resetToken).digest('hex');

  const user = await User.findOne({
    resetPasswordToken: hashed,
    resetPasswordExpire: { $gt: Date.now() },
  }).select('+password');

  if (!user) {
    res.status(400);
    throw new Error('Invalid or expired reset token');
  }

  user.password = password;
  user.resetPasswordToken = undefined;
  user.resetPasswordExpire = undefined;
  await user.save();

  // option: issue new tokens after password reset (auto-login)
  const accessToken = signAccessToken(user);
  const refreshToken = signRefreshToken(user);
  await user.addRefreshToken(refreshToken, { userAgent: req.get('User-Agent') });

  res.cookie(COOKIE_NAME, refreshToken, {
    ...COOKIE_OPTIONS,
    maxAge: msToMs(REFRESH_EXPIRES),
  });

  res.json({ success: true, data: { accessToken } });
});

/**
 * Get current user (protected)
 * GET /api/auth/me
 */
exports.getMe = asyncHandler(async (req, res) => {
  // assume auth middleware populates req.user
  if (!req.user) {
    res.status(401);
    throw new Error('Not authenticated');
  }
  res.json({ success: true, data: req.user });
});

/**
 * Google OAuth callback handler placeholder
 * If using passport, after passport authenticates you will get user info here.
 * Implement merging or creating user, issuing tokens, etc.
 */
exports.googleCallback = asyncHandler(async (req, res) => {
  // passport sets req.user (profile) or returns tokens; this depends on your passport config
  // Example basic flow:
  const profile = req.user;
  if (!profile) {
    res.status(400);
    throw new Error('Google auth failed');
  }

  // profile should include email, name
  let user = await User.findOne({ email: profile.emails?.[0]?.value });
  if (!user) {
    user = await User.create({
      name: profile.displayName || profile.emails?.[0]?.value,
      email: profile.emails?.[0]?.value,
      password: crypto.randomBytes(16).toString('hex'), // random password for oauth users
    });
  }

  // issue tokens and redirect to client with cookie set
  const accessToken = signAccessToken(user);
  const refreshToken = signRefreshToken(user);
  await user.addRefreshToken(refreshToken, { userAgent: req.get('User-Agent') });

  res.cookie(COOKIE_NAME, refreshToken, {
    ...COOKIE_OPTIONS,
    maxAge: msToMs(REFRESH_EXPIRES),
  });

  // redirect to client with access token as query param (or better: client will call /refresh)
  res.redirect(`${process.env.CLIENT_URL}/oauth-success?accessToken=${accessToken}`);
});

/** Utility: convert jwt expiration string like '7d' or '15m' to ms for cookie maxAge */
function msToMs(expStr) {
  // common formats: '15m', '7d', '3600' (seconds)
  if (!expStr) return undefined;
  // if numeric string, treat as seconds
  if (/^\d+$/.test(expStr)) return parseInt(expStr, 10) * 1000;
  const match = expStr.match(/^(\d+)([smhd])$/); // seconds, minutes, hours, days
  if (!match) return undefined;
  const num = parseInt(match[1], 10);
  const unit = match[2];
  switch (unit) {
    case 's':
      return num * 1000;
    case 'm':
      return num * 60 * 1000;
    case 'h':
      return num * 60 * 60 * 1000;
    case 'd':
      return num * 24 * 60 * 60 * 1000;
    default:
      return undefined;
  }
}
