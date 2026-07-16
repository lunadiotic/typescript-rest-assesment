import { describe, it, expect, beforeAll } from "vitest";

beforeAll(async () => {
  process.env.PORT = "3000";
  await import("../src/index");
  // Wait a short duration for the socket to bind
  await new Promise((resolve) => setTimeout(resolve, 500));
});

describe("Login Endpoint Security Tests", () => {
  it("should log in successfully with valid credentials and return a token with expiration", async () => {
    const res = await fetch("http://localhost:3000/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "alice@example.com",
        password: "password1",
      }),
    });

    const data = await res.json() as any;
    expect(res.status).toBe(200);
    expect(data.token).toBeDefined();

    const jwt = await import("jsonwebtoken");
    const decoded = jwt.decode(data.token) as any;
    expect(decoded.exp).toBeDefined();
    expect(typeof decoded.exp).toBe("number");
  });

  it("should reject SQL injection payload on email", async () => {
    const res = await fetch("http://localhost:3000/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "alice@example.com' OR '1'='1",
        password: "password1",
      }),
    });

    expect(res.status).toBe(401);
  });
});

describe("Registration Endpoint Security & Logic Tests", () => {
  it("should register a user successfully with valid credentials", async () => {
    const email = `newuser_${Date.now()}_${Math.floor(Math.random() * 1000)}@example.com`;
    const res = await fetch("http://localhost:3000/users/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email,
        password: "password123",
      }),
    });

    const data = await res.json() as any;
    expect(res.status).toBe(200);
    expect(data.ok).toBe(true);
  });

  it("should fail to register a user with a duplicate email", async () => {
    const res = await fetch("http://localhost:3000/users/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "alice@example.com",
        password: "password123",
      }),
    });

    const data = await res.json() as any;
    expect(res.status).toBe(409);
    expect(data.error).toBe("email taken");
  });

  it("should reject short passwords", async () => {
    const res = await fetch("http://localhost:3000/users/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "shortpass@example.com",
        password: "123",
      }),
    });

    expect(res.status).toBe(400);
  });

  it("should reject invalid email formats", async () => {
    const res = await fetch("http://localhost:3000/users/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "invalid-email-format",
        password: "password123",
      }),
    });

    expect(res.status).toBe(400);
  });
});

describe("Notes Endpoint Retrieval & Security Tests", () => {
  let aliceToken: string;
  let bobToken: string;

  beforeAll(async () => {
    // Alice Token
    const aliceRes = await fetch("http://localhost:3000/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "alice@example.com",
        password: "password1",
      }),
    });
    const aliceData = await aliceRes.json() as any;
    aliceToken = aliceData.token;

    // Bob Token
    const bobRes = await fetch("http://localhost:3000/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "bob@example.com",
        password: "password2",
      }),
    });
    const bobData = await bobRes.json() as any;
    bobToken = bobData.token;
  });

  it("should retrieve a note successfully by ID with auth", async () => {
    const res = await fetch("http://localhost:3000/notes/1", {
      method: "GET",
      headers: { Authorization: `Bearer ${aliceToken}` },
    });

    const data = await res.json() as any;
    expect(res.status).toBe(200);
    expect(data).toBeDefined();
    expect(data.title).toBe("Alice note");
  });

  it("should prevent User A (Bob) from retrieving User B's (Alice) note (IDOR)", async () => {
    const res = await fetch("http://localhost:3000/notes/1", {
      method: "GET",
      headers: { Authorization: `Bearer ${bobToken}` },
    });

    expect(res.status).toBe(404);
  });

  it("should prevent User B (Alice) from retrieving User A's (Bob) note (IDOR)", async () => {
    const res = await fetch("http://localhost:3000/notes/2", {
      method: "GET",
      headers: { Authorization: `Bearer ${aliceToken}` },
    });

    expect(res.status).toBe(404);
  });

  it("should return only owned notes in notes list with author details", async () => {
    const res = await fetch("http://localhost:3000/notes", {
      method: "GET",
      headers: { Authorization: `Bearer ${aliceToken}` },
    });

    const data = await res.json() as any[];
    expect(res.status).toBe(200);
    expect(Array.isArray(data)).toBe(true);
    // Ensure all returned notes belong to Alice (user_id = 1) and have author email mapped
    data.forEach((note) => {
      expect(note.user_id).toBe(1);
      expect(note.author).toBe("alice@example.com");
    });
  });

  it("should handle SQL injection in parameter safely without SQL execution", async () => {
    const res = await fetch("http://localhost:3000/notes/1 OR 1=1", {
      method: "GET",
      headers: { Authorization: `Bearer ${aliceToken}` },
    });

    expect(res.status).toBe(404);
  });

  it("should block note creation with a non-existent user ID due to foreign key constraints", async () => {
    const jwt = await import("jsonwebtoken");
    const fakeToken = jwt.sign({ userId: 99999, email: "fake@example.com" }, "supersecret");
    
    const res = await fetch("http://localhost:3000/notes", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Authorization": `Bearer ${fakeToken}`,
      },
      body: JSON.stringify({
        title: "Foreign Key Test",
        body: "Should fail",
      }),
    });

    expect(res.status).toBe(500);
  });

  it("should omit stack trace and return generic error message in production", async () => {
    process.env.NODE_ENV = "production";
    const jwt = await import("jsonwebtoken");
    const fakeToken = jwt.sign({ userId: 99999, email: "fake@example.com" }, "supersecret");
    
    try {
      const res = await fetch("http://localhost:3000/notes", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Authorization": `Bearer ${fakeToken}`,
        },
        body: JSON.stringify({
          title: "Production Error Test",
          body: "Should fail",
        }),
      });

      const data = await res.json() as any;
      expect(res.status).toBe(500);
      expect(data.error).toBe("Internal Server Error");
      expect(data.stack).toBeUndefined();
    } finally {
      delete process.env.NODE_ENV;
    }
  });

  it("should successfully authenticate with a lowercase bearer header prefix", async () => {
    const res = await fetch("http://localhost:3000/notes", {
      method: "GET",
      headers: { Authorization: `bearer ${aliceToken}` },
    });

    expect(res.status).toBe(200);
  });

  it("should reject malformed authorization header formats", async () => {
    const res1 = await fetch("http://localhost:3000/notes", {
      method: "GET",
      headers: { Authorization: `Bearer` },
    });
    expect(res1.status).toBe(401);

    const res2 = await fetch("http://localhost:3000/notes", {
      method: "GET",
      headers: { Authorization: `Bearer token1 token2` },
    });
    expect(res2.status).toBe(401);
  });

  it("should dynamically mirror Origin in CORS headers and allow credentials", async () => {
    const res = await fetch("http://localhost:3000/notes", {
      method: "GET",
      headers: { Origin: "http://example.com" },
    });

    expect(res.headers.get("access-control-allow-origin")).toBe("http://example.com");
    expect(res.headers.get("access-control-allow-credentials")).toBe("true");
  });

  it("should reject note creation with missing title or body", async () => {
    const res = await fetch("http://localhost:3000/notes", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Authorization": `Bearer ${aliceToken}`,
      },
      body: JSON.stringify({
        title: "",
        body: "Valid body",
      }),
    });

    expect(res.status).toBe(400);
  });
});
