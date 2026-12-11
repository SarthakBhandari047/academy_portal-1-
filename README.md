# Academic Portal (Java + SQL + HTML/CSS)

Multi-school portal with SuperAdmin / Admin / Teacher / Student roles, scoped AI guide, notifications and persistent Light/Dark theme.

## Requirements (Ubuntu, Windows, macOS)
- JDK 17+ and Maven 3.8+ (`java -version`, `mvn -version`). No OS-specific paths or shell scripts are used; the DB file is created relative to the working directory.

## Run
```
mvn spring-boot:run
```
Open http://localhost:8080 (change with env `PORT`). Set env vars with your shell's syntax
(`export X=…` on Linux/macOS, `$env:X="…"` in PowerShell, `set X=…` in cmd).

## Database
- **Default:** embedded H2 file DB (`./data/portal`) in PostgreSQL mode. `schema.sql` runs on start; the SuperAdmin is seeded by `App.java`.
- **External DB:** set `DB_URL`, `DB_USER`, `DB_PASSWORD` (e.g. `jdbc:postgresql://localhost:5432/portal`) and create the empty DB first.
  Note: the schema is standard SQL, but a few upserts in `Api.java` use H2's `MERGE ... KEY(...)`; on PostgreSQL/MySQL, rewrite them as `INSERT ... ON CONFLICT` / `ON DUPLICATE KEY UPDATE`.

## Default SuperAdmin (change immediately)
| Username | Password |
|---|---|
| `superadmin` | `ChangeMe!2026` |

Override the seed password with `SUPERADMIN_PASSWORD` before first start. Self-registration is disabled; SuperAdmin creates schools and one Admin per school, Admins create teachers/students.

## Passwords: plain vs hashed
- Forms/seed accept **plain text** (hashed with PBKDF2-HMAC-SHA256, salted) **or** an already-hashed `pbkdf2$<saltB64>$<hashB64>` value, stored as-is.
- Login requires the plain password. Presenting the hash itself is rejected unless `ALLOW_HASH_LOGIN=true` (testing only; never in production).
- Because Admin/SuperAdmin must *view* credentials they manage, a reversible AES-GCM copy is kept (key from `PORTAL_SECRET`). **Set a strong `PORTAL_SECRET` in production**, and consider dropping the viewable copy and using password resets instead. Users created with a pre-hashed password have no viewable copy.

## Security model
Server-rendered Thymeleaf pages (`PageController`) keep the login in the HTTP session and dispatch every action through `Api`'s methods, so all role/scope checks apply identically; the JSON endpoints under `/api` remain available with Bearer tokens (in-memory). Every endpoint checks role, then scope: school id (Admin), `teacher_assignments` (Teacher marks/attendance/assignments), own student id (Student). One Admin per school is enforced by a `UNIQUE admin_of` column. Admins can view marks but have no mark-write endpoint. Submissions are rejected after the deadline. The AI guide (`/api/ai`) only queries data bound to the caller's id/school/assignments, refuses passwords and cross-user requests, and logs to `audit_log`.

## Theme
`localStorage.theme` + CSS variables (`--bg`, `--surface`, `--text`, `--accent`…). Toggling changes one attribute on `<html>` via a one-line inline handler — the only client-side JavaScript in the project. Drawers (notifications, AI guide) use CSS `:target`. Pages are plain HTML forms posting to Java; session cookies are HttpOnly + SameSite=Lax.
