const mongoose = require("mongoose");
const Schema = mongoose.Schema;

const userSchema = new Schema(
  {
    email: {
      type: String,
      required: true,
      lowercase: true,
      trim: true,
      unique: true,
      index: true,
    },

    // Existing code expects `password` to store the bcrypt hash.
    // Keep it for compatibility.
    password: {
      type: String,
      required: true,
    },

    // Added for the requested shape; we keep it optional and mirror password
    // via middleware for backwards compatibility.
    passwordHash: {
      type: String,
      required: false,
    },

    name: {
      type: String,
      required: true,
    },

    // Existing code uses `active`.
    active: {
      type: Boolean,
      required: true,
      default: false,
    },

    activationToken: {
      type: String,
    },
    resetToken: {
      type: String,
    },
    resetTokenExpiry: {
      type: Number,
    },
    pages: [
      {
        type: Schema.Types.ObjectId,
        ref: "Page",
      },
    ],
  },
  { timestamps: true }
);

// Keep passwordHash in sync for new auth code / future migrations.
userSchema.pre("save", function (next) {
  if (this.isModified("password")) {
    this.passwordHash = this.password;
  }
  next();
});

// Requested field name compatibility for "isActive"
userSchema.virtual("isActive").get(function () {
  return this.active;
});

module.exports = mongoose.model("User", userSchema);
