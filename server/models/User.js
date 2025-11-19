const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');

const SALT_ROUNDS = 12;

const userSchema = new mongoose.Schema(
    {
        name: {
            type: String,
            required: [true, 'Please add a name'],
            trim: true,
            maxlength: 100,
        },
        email: {
            type: String,
            required: [true, 'Please add an email'],
            unique: true,
            lowercase: true,
            trim: true,
            maxlength: 254,
        },
        password: {
            type: String,
            required: [true, 'Please add a password'],
            minlength: 6,
            select: false, // do not return by default
        },
        role: {
            type: String,
            enum: ['user', 'admin'],
            default: 'user',
        },
        // for forgot/reset password flow
        resetPasswordToken: String,
        resetPasswordExpire: Date,

        // store issued refresh tokens (hashed) to support rotation/invalidation
        refreshTokens: [
            {
                tokenHash: { type: String },
                createdAt: { type: Date, default: Date.now },
                userAgent: { type: String }, // optional: device info
            },
        ],
    },
    {
        timestamps: true,
    }
);

/**
 * Hash password before saving if it was modified.
 */
userSchema.pre('save', async function (next) {
    if (!this.isModified('password')) return next();

    try {
        const salt = await bcrypt.genSalt(SALT_ROUNDS);
        this.password = await bcrypt.hash(this.password, salt);
        return next();
    } catch (err) {
        return next(err);
    }
});

/**
 * Compare provided password with hashed password in DB.
 * @param {string} candidatePassword
 * @returns {Promise<boolean>}
 */
userSchema.methods.matchPassword = async function (candidatePassword) {
    return bcrypt.compare(candidatePassword, this.password);
};

/**
 * Create a password reset token (plain token returned, hashed stored).
 * Also sets resetPasswordExpire (e.g., 1 hour).
 * @returns {string} plainResetToken
 */
userSchema.methods.getResetPasswordToken = function () {
    // generate a random token (hex)
    const resetToken = crypto.randomBytes(32).toString('hex');

    // hash token and set to resetPasswordToken field
    this.resetPasswordToken = crypto
        .createHash('sha256')
        .update(resetToken)
        .digest('hex');

    // expire in 1 hour
    this.resetPasswordExpire = Date.now() + 60 * 60 * 1000; // 1 hour

    return resetToken;
};

/**
 * Add a refresh token record (store a hash).
 * This helps support refresh-token rotation and invalidation.
 * @param {string} tokenPlain
 * @param {object} meta optional metadata (userAgent)
 */
userSchema.methods.addRefreshToken = function (tokenPlain, meta = {}) {
    const tokenHash = crypto.createHash('sha256').update(tokenPlain).digest('hex');
    this.refreshTokens.push({
        tokenHash,
        userAgent: meta.userAgent || '',
    });
    // optionally prune old tokens here if you want
    return this.save();
};

/**
 * Remove a refresh token by its plain value (used to revoke on logout).
 * @param {string} tokenPlain
 */
userSchema.methods.removeRefreshToken = function (tokenPlain) {
    const tokenHash = crypto.createHash('sha256').update(tokenPlain).digest('hex');
    this.refreshTokens = this.refreshTokens.filter(rt => rt.tokenHash !== tokenHash);
    return this.save();
};

/**
 * Check if a given refresh token exists for the user (by plain token).
 * @param {string} tokenPlain
 * @returns {boolean}
 */
userSchema.methods.hasRefreshToken = function (tokenPlain) {
    const tokenHash = crypto.createHash('sha256').update(tokenPlain).digest('hex');
    return this.refreshTokens.some(rt => rt.tokenHash === tokenHash);
};

module.exports = mongoose.model('User', userSchema);
