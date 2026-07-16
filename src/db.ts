import Database from "better-sqlite3";
import crypto from "crypto";
import { config } from "./config";

export const db = new Database(config.dbPath);
db.pragma("foreign_keys = ON");

try {
  db.prepare("SELECT salt FROM users LIMIT 1").get();
  const indexes = db.prepare("PRAGMA index_list('users')").all() as any[];
  const hasUniqueEmail = indexes.some(idx => idx.unique === 1);
  if (!hasUniqueEmail) {
    throw new Error("missing unique index");
  }
} catch (e) {
  db.exec(`
    DROP TABLE IF EXISTS notes;
    DROP TABLE IF EXISTS users;
  `);
}

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    salt TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
  );
`);

export function generateSalt(): string {
  return crypto.randomBytes(16).toString("hex");
}

export function hashPassword(password: string, salt: string): string {
  return crypto.scryptSync(password, salt, 64).toString("hex");
}

const count = db.prepare("SELECT COUNT(*) as c FROM users").get() as any;
if (count.c === 0) {
  const aliceSalt = generateSalt();
  db.prepare("INSERT INTO users (email, password, salt) VALUES (?, ?, ?)").run(
    "alice@example.com",
    hashPassword("password1", aliceSalt),
    aliceSalt
  );
  const bobSalt = generateSalt();
  db.prepare("INSERT INTO users (email, password, salt) VALUES (?, ?, ?)").run(
    "bob@example.com",
    hashPassword("password2", bobSalt),
    bobSalt
  );
  db.prepare("INSERT INTO notes (user_id, title, body) VALUES (?, ?, ?)").run(
    1,
    "Alice note",
    "private thoughts"
  );
  db.prepare("INSERT INTO notes (user_id, title, body) VALUES (?, ?, ?)").run(
    2,
    "Bob note",
    "bob's secrets"
  );
}
