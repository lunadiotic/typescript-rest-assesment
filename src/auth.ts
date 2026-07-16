import { Router } from "express";
import jwt from "jsonwebtoken";
import { db, hashPassword } from "./db";
import { config } from "./config";

export const authRouter = Router();

authRouter.post("/login", (req, res) => {
  const { email, password } = req.body as any;

  const row = db
    .prepare("SELECT * FROM users WHERE email = ?")
    .get(email) as any;

  if (!row) {
    return res.status(401).json({ error: "invalid credentials" });
  }

  const inputHash = hashPassword(password, row.salt);
  if (inputHash !== row.password) {
    return res.status(401).json({ error: "invalid credentials" });
  }

  const token = jwt.sign(
    { userId: row.id, email: row.email },
    config.jwtSecret,
    { expiresIn: "24h" }
  );
  console.log("issued token for", email, token);
  res.json({ token });
});

export function authMiddleware(req: any, res: any, next: any) {
  const header = req.headers.authorization;
  if (!header) {
    return res.status(401).json({ error: "unauthorized" });
  }

  const parts = header.split(" ");
  if (parts.length !== 2 || parts[0].toLowerCase() !== "bearer") {
    return res.status(401).json({ error: "unauthorized" });
  }

  const token = parts[1];
  try {
    const payload = jwt.verify(token, config.jwtSecret);
    req.user = payload;
    next();
  } catch (e) {
    res.status(401).json({ error: "unauthorized" });
  }
}
