const { validationResult } = require("express-validator");
const bcrypt = require("bcryptjs");

const User = require("../models/user");
const {
  assertAuthConfig,
  issueAuthCookie,
  clearAuthCookie,
  requireAuth,
} = require("../middleware/auth");

/**
 * Keep cookie-only auth responses minimal to avoid exposing tokens to JS.
 * Cookie strategy: access token only, 7d expiry.
 */

// PUBLIC_INTERFACE
const login = async (req, res, next) => {
  /** Log in a user and issue an auth cookie.
   *
   * Body:
   * - email: string
   * - password: string
   *
   * Returns:
   * - 200 with { message, user: { id, email } } on success
   * - 4xx with { message, errCode } on failure
   */
  try {
    assertAuthConfig();

    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      const err = new Error("Input validation failed.");
      err.statusCode = 422;
      err.data = errors.array();
      throw err;
    }

    const email = String(req.body.email || "").toLowerCase().trim();
    const password = String(req.body.password || "");

    const user = await User.findOne({ email: email });
    if (!user) {
      const err = new Error("Invalid email or password.");
      err.statusCode = 401;
      throw err;
    }

    // Existing schema uses `active` (boolean). Treat inactive as blocked.
    if (user.active === false) {
      const err = new Error("Account is not active. Please activate via email.");
      err.statusCode = 403;
      throw err;
    }

    const isEqual = await bcrypt.compare(password, user.password);
    if (!isEqual) {
      const err = new Error("Invalid email or password.");
      err.statusCode = 401;
      throw err;
    }

    issueAuthCookie(res, { userId: user._id.toString() });

    res.status(200).json({
      message: "User successfully logged in.",
      user: { id: user._id.toString(), email: user.email },
    });
  } catch (err) {
    next(err);
  }
};

// PUBLIC_INTERFACE
const me = async (req, res, next) => {
  /** Return the current user's profile if authenticated, else 401. */
  try {
    assertAuthConfig();

    // Use strict auth for /me
    await new Promise((resolve, reject) => {
      requireAuth(req, res, (err) => {
        if (err) return reject(err);
        resolve();
      });
    });

    const user = await User.findById(req.user.id);
    if (!user) {
      const err = new Error("User not found.");
      err.statusCode = 401;
      throw err;
    }

    res.status(200).json({
      user: {
        id: user._id.toString(),
        email: user.email,
        name: user.name,
      },
    });
  } catch (err) {
    next(err);
  }
};

// PUBLIC_INTERFACE
const logout = async (req, res, next) => {
  /** Clear the auth cookie. Always succeeds (idempotent). */
  try {
    assertAuthConfig();
    clearAuthCookie(res);
    res.status(200).json({ message: "Logged out." });
  } catch (err) {
    next(err);
  }
};

exports.login = login;
exports.me = me;
exports.logout = logout;
