# nvd-scrape-trigger

Cloudflare Worker whose crons (UTC) call GitHub's `workflow_dispatch` API:

| Cron | Starts |
|---|---|
| `8,38 * * * *` | `.github/workflows/scrape.yml` |
| `28,58 * * * *` | `.github/workflows/monitor.yml` |

It is the half-hourly trigger for both; GitHub's own crons are only fallbacks.
The crons are set in `wrangler.toml` and mapped to workflows in `src/index.ts`.
Nothing deploys the Worker automatically, so run `npx wrangler deploy` after
changing either.

## Token

Fine-grained PAT, resource owner `jgamblin`, repository access **only
`jgamblin/nvd-scrapper`**, repository permissions:

- **Actions: Read and write** (the dispatch endpoint needs this)
- Metadata: Read-only (added automatically)

Nothing else.

## Setup

    npm install
    npx wrangler secret put GITHUB_TOKEN   # paste the PAT
    npx wrangler deploy

## Test

Locally, against the real GitHub API (put `GITHUB_TOKEN=...` in `.dev.vars`,
which is gitignored):

    npx wrangler dev --test-scheduled
    curl "http://localhost:8787/__scheduled?cron=8,38+*+*+*+*"    # scrape
    curl "http://localhost:8787/__scheduled?cron=28,58+*+*+*+*"   # monitor

The `cron` value has to be one of the two expressions above.

After deploy, `npx wrangler tail` shows each invocation. A non-204 from
GitHub throws, so it shows up as a failed invocation in the Worker logs.
