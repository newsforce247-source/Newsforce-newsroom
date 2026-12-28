# NewsForce Publishing Worker

This repository contains the NewsForce247 WordPress publishing worker.

## Safety state

- OAuth tokens are encrypted with AES-256-GCM and stored in a private Vercel Blob object at a versioned path.
- The previous token object is not overwritten.
- Worker endpoints require a bearer secret.
- The only publishing test endpoint creates a **WordPress draft**, never a public post.
- No scheduler or automatic publishing is enabled by this application.

## Required Vercel environment variables

- `WORDPRESS_CLIENT_ID`
- `WORDPRESS_CLIENT_SECRET`
- `WORDPRESS_TOKEN_ENCRYPTION_KEY` (base64-encoded 32-byte key)
- `BLOB_READ_WRITE_TOKEN`
- `WORKER_TRIGGER_SECRET`

Optional:
- `WORDPRESS_SITE` (defaults to `newsforce247.com`)
- `WORDPRESS_REDIRECT_URI` (defaults to `https://publish.newsforce247.com/api/wordpress/callback`)

## Routes

- `GET /api/health` — reports configuration presence only.
- `GET /api/wordpress/connect` — begins WordPress OAuth.
- `GET /api/wordpress/callback` — validates OAuth state, encrypts and stores the token.
- `POST /api/worker/wordpress-test` — authenticated; creates one clearly labeled private test draft.

Do not configure a cron schedule until OAuth, token decryption, WordPress identity, author mapping, editorial validation, image handling, and draft verification have all passed.
