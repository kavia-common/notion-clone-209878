const jwt = require("jsonwebtoken");

// Since public pages can be retrieved by anybody, we don't throw any errors
// in the authentication middleware. We have further authorization checks when
// we load the page from the database.

module.exports = (req, res, next) => {
  try {
    const { token } = req.cookies || {};
    if (token) {
      const secret = process.env.JWT_SECRET || process.env.JWT_KEY;
      if (!secret) return next();
      const { userId } = jwt.verify(token, secret);
      req.userId = userId;
    }
    return next();
  } catch (err) {
    // Keep middleware permissive for public pages: ignore invalid/expired tokens.
    return next();
  }
};
