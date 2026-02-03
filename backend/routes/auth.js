const express = require("express");
const { body } = require("express-validator");

const authController = require("../controllers/auth");

const router = express.Router();

const emailValidator = body("email")
  .isEmail()
  .normalizeEmail()
  .withMessage("Email Address is not valid.");

const passwordValidator = body("password")
  .trim()
  .isLength({ min: 6 })
  .withMessage("Password has to be 6 chars or more.");

// POST /api/auth/login
router.post("/login", [emailValidator, passwordValidator], authController.login);

// GET /api/auth/me
router.get("/me", authController.me);

// POST /api/auth/logout
router.post("/logout", authController.logout);

module.exports = router;
