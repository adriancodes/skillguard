# SkillGuard Web Dashboard

Next.js web dashboard for browsing, searching, and managing SkillGuard scan results. Supports scanning GitHub repositories directly from the browser and receiving published results from the CLI.

## Tech Stack

- **Next.js 15** (App Router, Server Components)
- **HeroUI** + **Tailwind CSS 4** for UI components
- **Drizzle ORM** with **Turso** (edge SQLite via libsql)
- **skillguard** scanner package (workspace dependency)

## Setup

### 1. Install Dependencies

From the monorepo root:

```bash
npm install
```

### 2. Build the Scanner

The web app imports from `@adriancodes/skillguard` (the scanner package). Build it first:

```bash
npm run build -w apps/scanner
```

### 3. Configure the Database

Create a `.env.local` file in `apps/web/`:

**Option A — Local SQLite (quickest for development):**

```bash
# apps/web/.env.local
TURSO_DATABASE_URL=file:local.db
```

**Option B — Turso Cloud:**

```bash
# apps/web/.env.local
TURSO_DATABASE_URL=libsql://your-db-name.turso.io
TURSO_AUTH_TOKEN=eyJhbGciO...
```

### 4. Push the Database Schema

```bash
cd apps/web
npx drizzle-kit push
```

### 5. Start the Dev Server

```bash
npm run dev
# → http://localhost:3000
```

## Environment Variables

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `TURSO_DATABASE_URL` | Yes | — | Database URL. Use `file:local.db` for local dev or a Turso cloud URL for production |
| `TURSO_AUTH_TOKEN` | For Turso cloud | — | Auth token from `turso db tokens create` |
| `SKILLGUARD_PUBLISH_TOKEN` | No | — | When set, the `/api/publish` endpoint requires a matching Bearer token. When unset, the endpoint is open (dev mode) |

## Pages

| Route | Description |
|-------|-------------|
| `/` | Homepage with stats cards, recent scans, and the GitHub scan form |
| `/registry` | Searchable, sortable, paginated table of all scanned skills |
| `/skill/[id]` | Skill detail view with score gauge, findings list, and scan history |
| `/about` | Dynamically lists all 26 analyzers, grading system, and CLI usage |

## API Endpoints

### `POST /api/scan`

Scan a GitHub repository for security issues. Clones the repo, runs all analyzers, stores results, and returns a summary.

```bash
curl -X POST http://localhost:3000/api/scan \
  -H 'Content-Type: application/json' \
  -d '{"url": "https://github.com/owner/repo"}'
```

**Rate limit:** 10 requests per IP per minute.

### `POST /api/publish`

Publish pre-computed scan results from the CLI or CI pipelines.

```bash
curl -X POST http://localhost:3000/api/publish \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer your-token' \
  -d '{"repoUrl": "https://github.com/owner/repo", "result": { ... }}'
```

**Rate limit:** 5 requests per IP per minute. Requires Bearer token when `SKILLGUARD_PUBLISH_TOKEN` is set.

### `GET /api/lookup`

Look up a skill by repository URL and optional skill name.

## Feeding Data to the Dashboard

### From the Web UI

Paste a GitHub URL into the scan form on the homepage. The server clones the repo, runs all 26 analyzers, and redirects to the results page.

### From the CLI

```bash
# Publish a single scan
SKILLGUARD_DASHBOARD_URL=http://localhost:3000 \
  npx tsx apps/scanner/bin/skillguard.ts scan ./path/to/skill --publish

# Batch publish all test fixtures
for dir in apps/scanner/test/fixtures/*/; do
  SKILLGUARD_DASHBOARD_URL=http://localhost:3000 \
    npx tsx apps/scanner/bin/skillguard.ts scan "$dir" --publish
done
```

## Database

Three tables managed by Drizzle ORM:

| Table | Purpose |
|-------|---------|
| `skills` | Unique skills identified by repo URL + name + git SHA |
| `scans` | Individual scan runs with score, grade, and summary |
| `findings` | Security findings from each scan |

### Inspect the Database

```bash
npx drizzle-kit studio
```

Opens Drizzle Studio in the browser for direct table browsing.

## Scripts

```bash
npm run dev          # Start Next.js dev server
npm run build        # Production build
npm run start        # Start production server
npm run lint         # Run Next.js linting
npm run db:push      # Push schema to database
npm run db:studio    # Open Drizzle Studio
npm run db:generate  # Generate Drizzle migrations
```

## Deployment

The dashboard is designed for Vercel deployment with Turso as the database backend:

1. Connect your GitHub repo to Vercel
2. Set the root directory to `apps/web`
3. Add environment variables (`TURSO_DATABASE_URL`, `TURSO_AUTH_TOKEN`, `SKILLGUARD_PUBLISH_TOKEN`)
4. Deploy

Note: Vercel hobby tier has a 10-second function timeout. Scanning large repos may exceed this limit. Consider upgrading to Pro (60s timeout) or using the CLI with `--publish` for large scans.
