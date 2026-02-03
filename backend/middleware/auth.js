const jwt = require("jsonwebtoken");

const DEFAULT_COOKIE_NAME = "token";
const SEVEN_DAYS_MS = 1000 * 60 * 60 * 24 * 7;

// PUBLIC_INTERFACE
function assertAuthConfig() {
  /** Fail fast if required auth env vars are missing. */
  // Backward compatible: accept existing JWT_KEY but prefer JWT_SECRET.
  const secret = process.env.JWT_SECRET || process.env.JWT_KEY;
  if (!secret) {
    const err = new Error(
      "Missing JWT secret. Set JWT_SECRET (preferred) or JWT_KEY in backend environment."
    );
    err.statusCode = 500;
    throw err;
  }
}

// PUBLIC_INTERFACE
function getJwtSecret() {
  /** Get the JWT signing secret, preferring JWT_SECRET. */
  return process.env.JWT_SECRET || process.env.JWT_KEY;
}

// PUBLIC_INTERFACE
function getCookieName() {
  /** Get cookie name used for auth. */
  return process.env.COOKIE_NAME || DEFAULT_COOKIE_NAME;
}

// PUBLIC_INTERFACE
function getCookieOptions() {
  /** Cookie options aligned with secure defaults. */
  const isProduction = process.env.NODE_ENV === "production";

  // Note: SameSite=Strict can break cross-site flows. This repo typically uses
  // subdomains on the same registrable domain; Strict is acceptable per request.
  return {
    httpOnly: true,
    secure: isProduction, // Secure only in production to allow local http dev
    sameSite: "strict",
    maxAge: SEVEN_DAYS_MS,
    domain: process.env.DOMAIN, // optional; if undefined, cookie becomes host-only
    path: "/",
  };
}

// PUBLIC_INTERFACE
function issueAuthCookie(res, payload) {
  /** Sign and set auth cookie on the response. */
  assertAuthConfig();
  const secret = getJwtSecret();
  const cookieName = getCookieName();

  const token = jwt.sign(payload, secret, { expiresIn: "7d" });
  res.cookie(cookieName, token, getCookieOptions());
}

// PUBLIC_INTERFACE
function clearAuthCookie(res) {
  /** Clear the auth cookie. */
  const cookieName = getCookieName();
  res.clearCookie(cookieName, {
    domain: process.env.DOMAIN,
    path: "/",
  });
}

// PUBLIC_INTERFACE
function authFromCookie(req, res, next) {
  /** Attach req.user if a valid JWT cookie exists; otherwise continue without user. */
  try {
    const cookieName = getCookieName();
    const token = req.cookies ? req.cookies[cookieName] : null;
    if (!token) return next();

    // If misconfigured, treat as unauthenticated rather than crashing public routes.
    const secret = getJwtSecret();
    if (!secret) return next();

    const decoded = jwt.verify(token, secret);
    if (decoded && decoded.userId) {
      req.user = { id: decoded.userId };
      req.userId = decoded.userId; // compatibility with existing code
    }
    return next();
  } catch (err) {
    // Invalid/expired token => treat as not authenticated
    return next();
  }
}

// PUBLIC_INTERFACE
function requireAuth(req, res, next) {
  /** Require an authenticated user (JWT cookie). Respond with 401 if missing/invalid. */
  try {
    assertAuthConfig();
    const cookieName = getCookieName();
    const token = req.cookies ? req.cookies[cookieName] : null;
    if (!token) {
      const err = new Error("User is not authenticated.");
      err.statusCode = 401;
      throw err;
    }
    const decoded = jwt.verify(token, getJwtSecret());
    if (!decoded || !decoded.userId) {
      const err = new Error("User is not authenticated.");
      err.statusCode = 401;
      throw err;
    }
    req.user = { id: decoded.userId };
    req.userId = decoded.userId; // compatibility
    return next();
  } catch (err) {
    if (!err.statusCode) err.statusCode = 401;
    return next(err);
  }
}

exports.assertAuthConfig = assertAuthConfig;
exports.issueAuthCookie = issueAuthCookie;
exports.clearAuthCookie = clearAuthCookie;
exports.authFromCookie = authFromCookie;
exports.requireAuth = requireAuth;
