# NewsForce Publishing Worker

NewsForce247 WordPress publishing worker. The current preview build is intentionally draft-only.

## Safety and editorial controls

- OAuth access tokens are encrypted with AES-256-GCM and stored in private Vercel Blob storage.
- All worker endpoints require a bearer secret.
- The research-draft endpoint always creates a WordPress **draft**; it has no public-publish mode.
- Every candidate requires two to five retrievable source URLs on at least two distinct hosts.
- The worker fetches and extracts source text before asking the OpenAI Responses API to write an original article.
- The worker validates the selected WordPress author against the live site's author list.
- Region categories are checked against the live site; multi-county stories also receive the Statewide category.
- A NewsForce county hub URL and a captioned/alt-described image URL are mandatory.
- The post includes source links and a county-hub link.
- A deterministic source-set slug check helps prevent duplicate drafts.
- No cron, automatic topic discovery, or public publishing is enabled.

## Required Vercel environment variables

- `WORDPRESS_CLIENT_ID`
- `WORDPRESS_CLIENT_SECRET`
- `WORDPRESS_TOKEN_ENCRYPTION_KEY` (base64-encoded 32-byte key)
- `BLOB_READ_WRITE_TOKEN`
- `WORKER_TRIGGER_SECRET`
- `OPENAI_API_KEY`

Optional:
- `OPENAI_MODEL` (defaults to `gpt-6.3-astra`)
- `WORDPRESS_SITE` (defaults to `newsforce247.com`)
- `WORDPRESS_REDIRECT_URI`

## Routes

- `GET /api/health` — reports configuration presence only.
- `GET /api/wordpress/connect` — begins WordPress OAuth.
- `GET /api/wordpress/callback` — validates OAuth state, encrypts and stores the token.
- `POST /api/worker/wordpress-test` — authenticated; creates a clearly labeled private test draft.
- `POST /api/worker/research-draft` — authenticated; fetches supplied sources, generates an article, validates author/categories, sideloads the image, and creates a private draft.

## Research-draft request

Send JSON to `/api/worker/research-draft` with a bearer token:

```json
{
  "topic": "A concise description of the story assignment",
  "city": "Columbus",
  "county": "Franklin",
  "region": "central",
  "multiCounty": false,
  "countyHubUrl": "https://newsforce247.com/county/franklin/",
  "authorId": 287657197,
  "sourceUrls": [
    "https://example-news-source-one.com/story",
    "https://example-news-source-two.com/story"
  ],
  "imageUrl": "https://example.com/story-photo.jpg",
  "imageAlt": "Descriptive text identifying what the photograph shows",
  "imageCaption": "Accurate caption and photo credit"
}
```

Allowed region values: `central`, `northeast`, `northwest`, `southeast`, `southwest`.

The sample URLs above are placeholders, not approved sources. The `authorId` must be a real author/editor/administrator ID on the NewsForce site. The image must be editorially relevant and rights-cleared; the worker checks file type but cannot independently establish relevance or licensing.

Do not configure a cron schedule until source quality, article accuracy, county-hub routing, image rights/relevance, author assignment, featured-image attachment, duplicate prevention, and draft verification have passed real newsroom tests.
