# Code Review & Assessment Notes

Here is a summary of the issues identified in the repository, categorized by priority, followed by the changes implemented and production recommendations.

---

## Priority Issues & Technical Analysis

### 1. Critical Security Vulnerabilities (Blockers)

* **SQL Injection across multiple endpoints**:
  The application was concatenating user input directly into SQL strings in `src/auth.ts` (`/login`), `src/users.ts` (`/register`), and `src/notes.ts` (`/notes/:id`). This allowed arbitrary SQL execution or authentication bypass (e.g., using `' OR '1'='1`).
  
  * *Fix*: Replaced all string interpolations with parameterized prepared statement queries (e.g., using `?` placeholders).

* **Insecure Direct Object Reference (IDOR) & Multi-Tenant Data Leak**:
  The `GET /notes` route returned all notes in the database to any authenticated user. Additionally, `GET /notes/:id` returned the requested note without checking if the authenticated user owned it.
  
  * *Fix*: Modified notes queries to filter results explicitly by the authenticated user's ID (`req.user.userId`). If a note is not found or does not belong to the user, the API now returns a 404.

* **Weak Password Hashing (Unsalted MD5)**:
  Passwords were saved as simple MD5 hashes. MD5 is highly vulnerable to collisions and brute-forcing, and the lack of salting meant identical passwords shared identical hashes.
  
  * *Fix*: Upgraded password hashing to use Node's native `crypto.scryptSync` with a unique cryptographically secure random salt generated for each user.

* **Infinite JWT Tokens**:
  Tokens generated at login did not have an expiration time, allowing leaked tokens to be used indefinitely.
  
  * *Fix*: Configured JWT signatures to expire in 24 hours (`{ expiresIn: '24h' }`).

* **Information Disclosure in Error Handling**:
  The global error middleware sent the raw database stack trace (`err.stack`) directly in the HTTP response.
  
  * *Fix*: Modified the handler to only expose the error stack in development environments, returning a generic error message in production.

---

### 2. Performance and Design Issues (Should-Fix)

* **N+1 Query Issue in Notes Listing**:
  The `GET /notes` route fetched all notes and then looped through them to execute an individual query to fetch the user's email for each note. This is extremely inefficient.
  
  * *Fix*: Refactored the database query to use a single SQL `JOIN` on the `users` and `notes` tables.

* **Missing Database constraints**:
  The `users` table didn't have a `UNIQUE` constraint on the `email` column, and the tables lacked foreign keys or `NOT NULL` constraints.
  
  * *Fix*: Rebuilt the table definitions to include proper SQL-level validation rules (`UNIQUE`, `NOT NULL`, `FOREIGN KEY` references, and enabling `foreign_keys = ON` in SQLite).

* **CORS configuration conflict**:
  `cors({ origin: "*", credentials: true })` was configured, which browsers reject because wildcard origins cannot be used alongside cookies/credentials.
  
  * *Fix*: Updated the configuration to dynamically echo the request origin when credentials are used.

* **Missing Route Input Validation**:
  Endpoints accepted empty strings or missing fields without validation, leading to garbage entries in the database.
  
  * *Fix*: Added validations to check email patterns, password lengths, and non-empty title/body parameters.

---

## Production Readiness: Top 3 Insistences

If this API were to go live in production tomorrow, I would insist on:

1. **Scrubbing Committed Secrets from Git**:
   The `.env` file containing the `JWT_SECRET` was checked into the Git history. I would exclude `.env` via `.gitignore` and scrub the Git history to revoke the exposed credential, replacing it with environment variable injections in production.
2. **Comprehensive Request Schema Validation**:
   While we added basic validation checks, I would advocate for integrating a validation library like Zod to ensure type-safe, strict request payload parsing.
3. **API Rate Limiting and Security Headers**:
   I would configure security middlewares like `helmet` to manage HTTP headers, and set up a rate limiter (like `express-rate-limit`) on `/login` and `/register` endpoints to block automated brute-force attacks.

---
