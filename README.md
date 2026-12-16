# MERN JWT Authentication Lesson

A teaching repo for building JWT authentication on the MERN stack. It contains the finished app, a scaffolded version for students to complete, and an instructor guide for running the session.

## What's inside

| Path | What it is |
| --- | --- |
| `server/` | Finished Express + MongoDB API: registration with bcrypt hashing, JWT login, and protected routes |
| `client/` | Finished React client that signs up, logs in, and calls the protected API |
| `student/` | Scaffolded `server/` and `client/` for students to complete, plus `student.md`, the build-along guide |
| `instructor.md` | Session plan, learning outcomes, and teaching notes for each milestone |

## Stack

- **Server:** Node.js, Express 4, Mongoose 6, bcryptjs, jsonwebtoken
- **Client:** React 18, React Router 6, Axios, Bootstrap 5

## Run it

Requires Node.js 16+ and a local MongoDB instance.

```bash
# API (listens on PORT from .env, default 4545)
cd server
cp .env.example .env        # then set MONGO_URI, JWT_SECRET, CLIENT_ORIGIN
npm install
npm run dev

# Client (http://localhost:3000)
cd ../client
npm install
npm start
```

If you change the API port, point the client at it with `REACT_APP_API_BASE_URL`, and keep `CLIENT_ORIGIN` in `server/.env` matched to the client's URL.

To teach with it, have students work in `student/server` and `student/client` (same steps), and follow `instructor.md`.

## License

MIT
