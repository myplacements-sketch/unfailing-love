# Unfailing Love Events — Render Deployment

## Render Web Service settings
- Language: Node
- Branch: main
- Root Directory: leave blank
- Build Command: `npm install`
- Start Command: `npm start`
- Health Check Path: `/health`

## Required environment variables
Add these in Render, never commit their real values to GitHub:
- `APP_PIN`
- `SESSION_SECRET` (long random value; Render can generate it)
- `TURSO_URL`
- `TURSO_TOKEN`
- `NODE_ENV=production`

The server creates the Turso state table automatically at startup.
