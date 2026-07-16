import { describe, it, expect, beforeAll } from "vitest";

beforeAll(async () => {
  process.env.PORT = "3000";
  await import("../src/index");
  // Wait a short duration for the socket to bind
  await new Promise((resolve) => setTimeout(resolve, 500));
});

describe("Login Endpoint Security Tests", () => {
  it("should log in successfully with valid credentials", async () => {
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
});

describe("Notes Endpoint Retrieval & Security Tests", () => {
  let token: string;

  beforeAll(async () => {
    const res = await fetch("http://localhost:3000/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "alice@example.com",
        password: "password1",
      }),
    });
    const data = await res.json() as any;
    token = data.token;
  });

  it("should retrieve a note successfully by ID with auth", async () => {
    const res = await fetch("http://localhost:3000/notes/1", {
      method: "GET",
      headers: { Authorization: `Bearer ${token}` },
    });

    const data = await res.json() as any;
    expect(res.status).toBe(200);
    expect(data).toBeDefined();
    expect(data.title).toBe("Alice note");
  });

  it("should handle SQL injection in parameter safely without SQL execution", async () => {
    const res = await fetch("http://localhost:3000/notes/1 OR 1=1", {
      method: "GET",
      headers: { Authorization: `Bearer ${token}` },
    });

    const data = await res.json().catch(() => null);
    // Since it's parameterized, it should search for ID '1 OR 1=1', which doesn't exist, returning null or 200 with empty body/null
    expect(data).toBeNull();
  });
});
