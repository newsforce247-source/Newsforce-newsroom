import express from "express";
import { randomBytes, createCipheriv, createDecipheriv, timingSafeEqual } from "node:crypto";
import { put, list, get } from "@vercel/blob";

const app = express();
app.disable("x-powered-by");
app.use(express.json({ limit: "32kb" }));

const SITE = process.env.WORDPRESS_SITE || "newsforce247.com";
const CALLBACK_URL = process.env.WORDPRESS_REDIRECT_URI || "https://publish.newsforce247.com/api/wordpress/callback";
const TOKEN_PATH = "wordpress/newsforce-account-v2.enc";

function cookieValue(header, name) {
  const part = (header || "").split(";").map(x => x.trim()).find(x => x.startsWith(name + "="));
  return part ? decodeURIComponent(part.slice(name.length + 1)) : "";
}
function setStateCookie(res, value) {
  res.setHeader("Set-Cookie", `nf_oauth_state=${encodeURIComponent(value)}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=600`);
}
function clearStateCookie(res) {
  res.setHeader("Set-Cookie", "nf_oauth_state=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0");
}
function encryptionKey() {
  const raw = process.env.WORDPRESS_TOKEN_ENCRYPTION_KEY;
  if (!raw) throw new Error("WordPress token encryption key is not configured");
  const key = Buffer.from(raw.trim(), "base64");
  if (key.length !== 32) throw new Error("WordPress token encryption key must decode to 32 bytes");
  return key;
}
function encryptToken(payload) {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", encryptionKey(), iv);
  const ciphertext = Buffer.concat([cipher.update(JSON.stringify(payload), "utf8"), cipher.final()]);
  return JSON.stringify({
    version: 2,
    iv: iv.toString("base64"),
    tag: cipher.getAuthTag().toString("base64"),
    ciphertext: ciphertext.toString("base64")
  });
}
function decryptToken(serialized) {
  const envelope = JSON.parse(serialized);
  if (envelope.version !== 2) throw new Error("Unsupported token vault format");
  const decipher = createDecipheriv("aes-256-gcm", encryptionKey(), Buffer.from(envelope.iv, "base64"));
  decipher.setAuthTag(Buffer.from(envelope.tag, "base64"));
  const plaintext = Buffer.concat([
    decipher.update(Buffer.from(envelope.ciphertext, "base64")),
    decipher.final()
  ]).toString("utf8");
  return JSON.parse(plaintext);
}
async function saveToken(payload) {
  await put(TOKEN_PATH, encryptToken(payload), {
    access: "private",
    addRandomSuffix: false,
    allowOverwrite: true,
    contentType: "application/json"
  });
}
async function loadToken() {
  const result = await list({ prefix: TOKEN_PATH, limit: 10 });
  const blob = (result.blobs || []).find(item => item.pathname === TOKEN_PATH);
  if (!blob) throw new Error("No WordPress authorization is stored yet");
  const resultObject = await get(blob.url, { access: "private" });
  if (!resultObject || !resultObject.stream) throw new Error("Unable to read the private WordPress token vault");
  const serialized = await new Response(resultObject.stream).text();
  return decryptToken(serialized);
}
function safeEqual(a, b) {
  const left = Buffer.from(String(a || ""));
  const right = Buffer.from(String(b || ""));
  return left.length === right.length && timingSafeEqual(left, right);
}
function requireWorkerSecret(req, res, next) {
  const expected = process.env.WORKER_TRIGGER_SECRET;
  const supplied = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
  if (!expected || !safeEqual(supplied, expected)) return res.status(401).json({ error: "Unauthorized" });
  next();
}

app.get("/api/health", (_req, res) => {
  res.json({
    service: "NewsForce publishing worker",
    status: "online",
    oauthConfigured: Boolean(process.env.WORDPRESS_CLIENT_ID && process.env.WORDPRESS_CLIENT_SECRET),
    storageConfigured: Boolean(process.env.BLOB_READ_WRITE_TOKEN),
    encryptionConfigured: Boolean(process.env.WORDPRESS_TOKEN_ENCRYPTION_KEY),
    workerTriggerConfigured: Boolean(process.env.WORKER_TRIGGER_SECRET)
  });
});

app.get("/api/wordpress/connect", (_req, res) => {
  const clientId = process.env.WORDPRESS_CLIENT_ID;
  if (!clientId) return res.status(503).send("WordPress OAuth is not configured.");
  const state = randomBytes(32).toString("hex");
  setStateCookie(res, state);
  const url = new URL("https://public-api.wordpress.com/oauth2/authorize");
  url.searchParams.set("client_id", clientId.trim());
  url.searchParams.set("redirect_uri", CALLBACK_URL);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("scope", "posts media taxonomy sites");
  url.searchParams.set("blog", SITE);
  url.searchParams.set("state", state);
  res.redirect(302, url.toString());
});

app.get("/api/wordpress/callback", async (req, res) => {
  const { code, state, error } = req.query;
  const expectedState = cookieValue(req.headers.cookie, "nf_oauth_state");
  clearStateCookie(res);
  if (error) return res.status(400).send("WordPress authorization was declined. You can close this window.");
  if (typeof code !== "string" || typeof state !== "string" || !expectedState || !safeEqual(state, expectedState)) {
    return res.status(400).send("Authorization could not be verified. Please restart the connection.");
  }
  try {
    const form = new URLSearchParams({
      client_id: process.env.WORDPRESS_CLIENT_ID.trim(),
      client_secret: process.env.WORDPRESS_CLIENT_SECRET,
      redirect_uri: CALLBACK_URL,
      code,
      grant_type: "authorization_code"
    });
    const response = await fetch("https://public-api.wordpress.com/oauth2/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: form
    });
    const tokenData = await response.json();
    if (!response.ok || !tokenData.access_token) {
      console.error("WordPress OAuth exchange failed:", response.status);
      return res.status(502).send("WordPress authorization could not be completed. Please contact the administrator.");
    }
    await saveToken({
      access_token: tokenData.access_token,
      token_type: tokenData.token_type || "bearer",
      site: SITE,
      saved_at: new Date().toISOString()
    });
    res.status(200).send("NewsForce WordPress authorization was saved securely. You may close this window and return to the setup conversation.");
  } catch (err) {
    console.error("WordPress OAuth callback failed:", err?.message || "unknown error");
    res.status(500).send("The authorization was received, but secure storage failed. Please contact the administrator.");
  }
});

app.post("/api/worker/wordpress-test", requireWorkerSecret, async (_req, res) => {
  try {
    const stored = await loadToken();
    const response = await fetch(`https://public-api.wordpress.com/rest/v1.1/sites/${encodeURIComponent(stored.site || SITE)}/posts/new`, {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${stored.access_token}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        title: "NewsForce Worker Connection Test — DO NOT PUBLISH",
        content: "<p>This is a private system test confirming that the NewsForce publishing worker can authenticate with WordPress.com. This is not a news article.</p>",
        status: "draft",
        slug: "newsforce-worker-connection-test"
      })
    });
    const data = await response.json();
    if (!response.ok || data.error) {
      console.error("WordPress draft test failed:", response.status, data.error || "unknown");
      return res.status(502).json({ ok: false, step: "wordpress-draft", status: response.status, error: "WordPress did not accept the test draft." });
    }
    return res.status(200).json({
      ok: true,
      step: "wordpress-draft",
      status: "draft",
      postId: data.ID || data.id || null,
      message: "A private connection-test draft was created. No public article was published."
    });
  } catch (err) {
    console.error("WordPress worker test failed:", err?.message || "unknown error");
    return res.status(500).json({ ok: false, error: "The stored WordPress authorization could not be used. Check server configuration and logs." });
  }
});


app.get("/api/wordpress/verify-once/:key", async (req, res) => {
  const expected = process.env.WORDPRESS_TEST_ONCE_KEY;
  if (!expected || !safeEqual(req.params.key, expected)) return res.status(404).send("Not found");
  try {
    const stored = await loadToken();
    const response = await fetch(`https://public-api.wordpress.com/rest/v1.1/sites/${encodeURIComponent(stored.site || SITE)}/posts/new`, {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${stored.access_token}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        title: "NewsForce Worker Connection Test — DO NOT PUBLISH",
        content: "<p>This is a private system test confirming that the NewsForce publishing worker can retrieve its encrypted WordPress authorization and authenticate with WordPress.com. This is not a news article.</p>",
        status: "draft",
        slug: "newsforce-worker-connection-test"
      })
    });
    const data = await response.json();
    if (!response.ok || data.error) {
      console.error("WordPress draft verification failed:", response.status, data.error || "unknown");
      return res.status(502).json({ ok: false, step: "wordpress-draft", error: "WordPress did not accept the private test draft." });
    }
    return res.status(200).json({
      ok: true,
      step: "wordpress-draft",
      status: "draft",
      postId: data.ID || data.id || null,
      message: "Encrypted token read and decrypted; WordPress accepted a private draft. No public article was published."
    });
  } catch (err) {
    console.error("WordPress token verification failed:", err?.message || "unknown error");
    return res.status(500).json({ ok: false, error: "The encrypted WordPress authorization could not be read or used. Check preview runtime logs." });
  }
});

app.get("/", (_req, res) => res.status(200).send("NewsForce publishing worker"));
export default app;
