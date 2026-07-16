import { Router } from "express";
import { db } from "./db";
import { authMiddleware } from "./auth";

export const notesRouter = Router();

notesRouter.get("/", authMiddleware, (req: any, res) => {
  const notes = db
    .prepare(
      `SELECT n.id, n.user_id, n.title, n.body, u.email as author 
       FROM notes n 
       JOIN users u ON n.user_id = u.id 
       WHERE n.user_id = ?`
    )
    .all(req.user.userId) as any[];

  res.json(notes);
});

notesRouter.get("/:id", authMiddleware, (req: any, res) => {
  const note = db
    .prepare("SELECT * FROM notes WHERE id = ? AND user_id = ?")
    .get(req.params.id, req.user.userId);

  if (!note) {
    return res.status(404).json({ error: "note not found" });
  }
  res.json(note);
});

notesRouter.post("/", authMiddleware, (req: any, res) => {
  const { title, body } = req.body || {};

  if (typeof title !== "string" || !title || typeof body !== "string" || !body) {
    return res.status(400).json({ error: "title and body are required" });
  }

  const info = db
    .prepare("INSERT INTO notes (user_id, title, body) VALUES (?, ?, ?)")
    .run(req.user.userId, title, body);
  res.json({ id: info.lastInsertRowid });
});
