const jwt = require('jsonwebtoken');
const asyncHandler = require('./asyncHandler'); // your existing async wrapper
const User = require('../models/User');

const ACCESS_SECRET = process.env.JWT_ACCESS_SECRET || process.env.JWT_SECRET;

/**
 * protect - verifies access token, attaches user to req.user
 * Looks for token in Authorization header: "Bearer <token>"
 */
exports.protect = asyncHandler(async (req, res, next) => {
  let token;

  // 1) Check Authorization header
  if (
    req.headers.authorization &&
    typeof req.headers.authorization === 'string' &&
    req.headers.authorization.startsWith('Bearer ')
  ) {
    token = req.headers.authorization.split(' ')[1];
  }

  // (optional) 2) Support access token in cookie (if you choose to store it there)
  if (!token && req.cookies && req.cookies.accessToken) {
    token = req.cookies.accessToken;
  }

  if (!token) {
    res.status(401);
    throw new Error('Not authorized — no token provided');
  }

  let payload;
  try {
    payload = jwt.verify(token, ACCESS_SECRET);
  } catch (err) {
    res.status(401);
    throw new Error('Not authorized — invalid or expired token');
  }

  // payload.sub expected to be user id (as used in controller)
  const userId = payload.sub;
  if (!userId) {
    res.status(401);
    throw new Error('Invalid token payload');
  }

  // attach user to request (without password)
  const user = await User.findById(userId).select('-password');
  if (!user) {
    res.status(401);
    throw new Error('The user belonging to this token no longer exists');
  }

  req.user = user;
  next();
});

/**
 * authorize - role-based access control
 * Usage: router.get('/admin', protect, authorize('admin'), handler)
 */
exports.authorize = (...allowedRoles) => {
  return (req, res, next) => {
    if (!req.user) {
      res.status(401);
      return next(new Error('Not authenticated'));
    }
    if (!allowedRoles.includes(req.user.role)) {
      res.status(403);
      return next(new Error('Forbidden - you do not have access to this resource'));
    }
    next();
  };
};
