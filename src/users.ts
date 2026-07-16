import { Router } from "express";
import { db, hashPassword, generateSalt } from "./db";

export const usersRouter = Router();

usersRouter.post("/register", (req, res) => {
  const { email, password } = req.body || {};

  if (typeof email !== "string" || !email || typeof password !== "string" || password.length < 6) {
    return res.status(400).json({
      error: "email and password of at least 6 characters are required",
    });
  }

  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  if (!emailRegex.test(email)) {
    return res.status(400).json({ error: "invalid email format" });
  }

  const existing = db
    .prepare("SELECT * FROM users WHERE email = ?")
    .get(email);
  if (existing) {
    return res.status(409).json({ error: "email taken" });
  }

  const salt = generateSalt();
  db.prepare("INSERT INTO users (email, password, salt) VALUES (?, ?, ?)").run(
    email,
    hashPassword(password, salt),
    salt
  );
  res.json({ ok: true });
});
