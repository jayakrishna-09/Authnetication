const rateLimit = require("express-rate-limit");

// Global limiter (optional)
exports.global = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 300,
  message: "Too many requests from this IP. Try again later.",
});

// For login
exports.loginLimiter = rateLimit({
  windowMs: 10 * 60 * 1000,
  max: 10,
  message: "Too many login attempts. Try again later.",
});

// For forgot-password
exports.forgotPasswordLimiter = rateLimit({
  windowMs: 10 * 60 * 1000,
  max: 5,
  message: "Too many password reset attempts. Try again later.",
});
