const express = require("express");
const router = express.Router();
const passport = require("passport");
require("../config/passport");

const {
  register,
  login,
  logout,
  refreshToken,
  forgotPassword,
  resetPassword,
  getMe,
  googleCallback,
} = require("../controllers/authController");

const { protect } = require("../middleware/authMiddleware");
const { loginLimiter, forgotPasswordLimiter } = require("../middleware/rateLimiter");


// Auth Routes
router.post("/register", register);
router.post("/login",loginLimiter, login);
router.post("/refresh", refreshToken);
router.post("/logout", protect, logout);

// Forgot & Reset Password
router.post("/forgot-password",forgotPasswordLimiter, forgotPassword);
router.put("/reset-password/:resetToken", resetPassword);

// Current User (protected)
router.get("/me", protect, getMe);

// Google OAuth
router.get(
  "/google",
  passport.authenticate("google", { scope: ["profile", "email"] })
);

router.get(
  "/google/callback",
  passport.authenticate("google", { session: false, failureRedirect: `${process.env.CLIENT_URL}/login` }),
  googleCallback
);
module.exports = router;
