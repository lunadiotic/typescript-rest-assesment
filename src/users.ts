import { Router } from "express";
import { db, hashPassword, generateSalt } from "./db";

export const usersRouter = Router();

usersRouter.post("/register", (req, res) => {
  const { email, password } = req.body as any;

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
