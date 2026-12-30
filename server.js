import express from "express";
import { randomBytes, createCipheriv, createDecipheriv, timingSafeEqual, createHash } from "node:crypto";
import { put, list, get } from "@vercel/blob";
import * as fontkit from "fontkit";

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

app.get("/api/health", async (_req, res) => {
  let sharpConfigured = false;
  let frameConfigured = false;
  let postizApiReachable = false;
  let requiredPostizChannelsReady = false;
  try {
    const sharp = (await import("sharp")).default;
    sharpConfigured = true;
    const frameBytes = await fetchSocialImage(SOCIAL_FRAME_URL, 5000000);
    const frameMeta = await sharp(frameBytes).metadata();
    frameConfigured = frameMeta.width === 895 && frameMeta.height === 1120 && frameMeta.hasAlpha === true;
  } catch (err) { console.error("Social graphics health check failed:", err?.message || "unknown error"); }
  if (process.env.POSTIZ_API_KEY) {
    try {
      const response = await fetch("https://api.postiz.com/public/v1/integrations", {
        headers: { Authorization: process.env.POSTIZ_API_KEY },
        signal: AbortSignal.timeout(12000)
      });
      const data = await response.json().catch(() => []);
      postizApiReachable = response.ok;
      const integrations = Array.isArray(data) ? data : (data.integrations || data.data || []);
      requiredPostizChannelsReady = ["facebook", "instagram", "threads"].every(platform =>
        integrations.filter(item => item.identifier === platform && item.disabled !== true).length === 1
      );
    } catch (err) { console.error("Postiz health check failed:", err?.message || "unknown error"); }
  }
  res.json({
    service: "NewsForce publishing worker",
    status: "online",
    oauthConfigured: Boolean(process.env.WORDPRESS_CLIENT_ID && process.env.WORDPRESS_CLIENT_SECRET),
    storageConfigured: Boolean(process.env.BLOB_READ_WRITE_TOKEN),
    encryptionConfigured: Boolean(process.env.WORDPRESS_TOKEN_ENCRYPTION_KEY),
    workerTriggerConfigured: Boolean(process.env.WORKER_TRIGGER_SECRET),
    postizConfigured: Boolean(process.env.POSTIZ_API_KEY),
    postizApiReachable,
    requiredPostizChannelsReady,
    sharpConfigured,
    socialFrameConfigured: frameConfigured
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
  url.searchParams.set("scope", "posts media taxonomy sites users");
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


const REGION_CATEGORY_IDS = { central:794497585, northeast:1686387, northwest:2605500, southeast:794497587, southwest:794497586 };
const STATEWIDE_CATEGORY_ID = 433429;
function privateAddress(address) {
  if(address.includes(":")){const a=address.toLowerCase();return a==="::"||a==="::1"||a.startsWith("fc")||a.startsWith("fd")||a.startsWith("fe8")||a.startsWith("fe9")||a.startsWith("fea")||a.startsWith("feb")||a.startsWith("::ffff:127.")||a.startsWith("::ffff:10.")||a.startsWith("::ffff:192.168.");}
  const p=address.split(".").map(Number); if(p.length!==4||p.some(n=>!Number.isInteger(n)||n<0||n>255))return true;
  return p[0]===0||p[0]===10||p[0]===127||p[0]>=224||(p[0]===169&&p[1]===254)||(p[0]===172&&p[1]>=16&&p[1]<=31)||(p[0]===192&&p[1]===168)||(p[0]===100&&p[1]>=64&&p[1]<=127);
}
async function assertPublicHttps(value){
  const u=new URL(value); if(u.protocol!=="https:"||u.username||u.password||(u.port&&u.port!=="443"))throw new Error("Only public HTTPS URLs are accepted.");
  const host=u.hostname.toLowerCase(); if(!host||host==="localhost"||host.endsWith(".localhost")||host.endsWith(".local")||host==="newsforce247.com"||host.endsWith(".newsforce247.com")||/^[\d.]+$/.test(host)||host.includes(":"))throw new Error("The URL host is not an eligible external public host.");
  const dns=await import("node:dns/promises"), addresses=await dns.lookup(host,{all:true,verbatim:true});
  if(!addresses.length||addresses.some(x=>privateAddress(x.address)))throw new Error("The URL host does not resolve exclusively to public addresses."); return u;
}
async function assertImageHttps(value){
  const u=new URL(value),host=u.hostname.toLowerCase();
  if(u.protocol!=="https:"||u.username||u.password||(u.port&&u.port!=="443")||host.endsWith("."))throw new Error("Only secure public image URLs are accepted.");
  if(["newsforce247.com","www.newsforce247.com"].includes(host)){
    if(!u.pathname.startsWith("/wp-content/uploads/"))throw new Error("NewsForce-hosted images must come directly from the Media Library uploads directory.");
    const dns=await import("node:dns/promises"),addresses=await dns.lookup(host,{all:true,verbatim:true});
    if(!addresses.length||addresses.some(x=>privateAddress(x.address)))throw new Error("The NewsForce image host does not resolve exclusively to public addresses.");
    return u;
  }
  return assertPublicHttps(value);
}
async function fetchSourceViaReader(value,index,reason){
  const original=new URL(value),label="Source "+(index+1)+" ("+original.hostname+")";
  let response;
  try {
    response=await fetch("https://r.jina.ai/"+value,{redirect:"follow",signal:AbortSignal.timeout(20000),headers:{"Accept":"text/plain","X-Return-Format":"markdown","User-Agent":"NewsForceResearchBot/1.0 (+https://newsforce247.com)"}});
  } catch(err) {
    const code=err?.cause?.code||err?.name||"network error";
    throw new Error(label+": direct retrieval failed ("+reason+"); fallback reader also failed ("+String(code).slice(0,80)+").");
  }
  if(!response.ok){const status=response.status;await response.body?.cancel();throw new Error(label+": direct retrieval failed ("+reason+"); fallback reader returned HTTP "+status+".");}
  let markdown;
  try { markdown=(await response.text()).slice(0,1500000); }
  catch(err) { throw new Error(label+": fallback reader response could not be read ("+(err?.name||"read error")+")."); }
  const sourceLine=markdown.match(/^URL Source:\s*(https?:\/\/\S+)/im)?.[1];
  if(!sourceLine)throw new Error(label+": fallback reader did not provide source URL provenance.");
  let resolved;
  try { resolved=new URL(sourceLine); } catch { throw new Error(label+": fallback reader returned invalid source URL provenance."); }
  const normalizeHost=h=>h.toLowerCase().replace(/^www\./,"");
  if(resolved.protocol!=="https:"||normalizeHost(resolved.hostname)!==normalizeHost(original.hostname))throw new Error(label+": fallback reader provenance did not match the submitted publisher domain.");
  const title=markdown.match(/^Title:\s*(.+)$/im)?.[1]||markdown.match(/^#\s+(.+)$/m)?.[1]||"";
  const content=markdown.split(/^Markdown Content:\s*$/im).slice(1).join("\n").replace(/^URL Source:.*$/im,"").replace(/^Title:.*$/im,"").replace(/^Published Time:.*$/im,"").replace(/^Markdown Content:.*$/im,"").trim();
  const text=content.replace(/!\[[^\]]*\]\([^)]*\)/g," ").replace(/\[([^\]]+)\]\([^)]*\)/g,"$1").replace(/[#>*_~]/g," ").replace(/\s+/g," ").trim();
  if(text.length<350)throw new Error(label+": fallback reader returned only "+text.length+" readable characters.");
  return {url:resolved.toString(),host:original.hostname,title:title.trim().slice(0,240),description:"",text:text.slice(0,9000),retrieval:"reader-fallback"};
}
async function fetchSource(value,index=0){
  let current=value;
  const sourceLabel=()=>"Source "+(index+1)+" ("+new URL(current).hostname+")";
  for(let i=0;i<4;i++){
    await assertPublicHttps(current);
    let r;
    try {
      r=await fetch(current,{redirect:"manual",signal:AbortSignal.timeout(12000),headers:{"User-Agent":"NewsForceResearchBot/1.0 (+https://newsforce247.com)","Accept":"text/html,application/xhtml+xml,text/plain;q=0.9"}});
    } catch(err) {
      const code=err?.cause?.code||err?.name||"network error";
      const reason=err?.name==="TimeoutError"||err?.name==="AbortError"?"connection timeout":"network request failed ("+String(code).slice(0,80)+")";
      if(i===0)return await fetchSourceViaReader(current,index,reason);
      throw new Error(sourceLabel()+": "+reason+".");
    }
    if([301,302,303,307,308].includes(r.status)){
      const loc=r.headers.get("location");
      if(!loc||i===3){await r.body?.cancel();throw new Error(sourceLabel()+": redirect limit reached (HTTP "+r.status+").");}
      let next;
      try { next=new URL(loc,current).toString(); }
      catch { await r.body?.cancel();throw new Error(sourceLabel()+": server returned an invalid redirect location (HTTP "+r.status+")."); }
      await r.body?.cancel();
      current=next;
      continue;
    }
    if(!r.ok){
      const status=r.status,statusText=String(r.statusText||"").replace(/[^a-z0-9 ]/gi,"").slice(0,60);
      await r.body?.cancel();
      if([403,408,425,429,500,502,503,504].includes(status))return await fetchSourceViaReader(current,index,"HTTP "+status);
      throw new Error(sourceLabel()+": HTTP "+status+(statusText?" "+statusText:"")+".");
    }
    const type=r.headers.get("content-type")||"";
    if(!type.includes("text/html")&&!type.includes("text/plain")){await r.body?.cancel();throw new Error(sourceLabel()+": unsupported content type ("+(type.split(";")[0]||"missing")+").");}
    let html;
    try { html=(await r.text()).slice(0,1500000); }
    catch(err) { throw new Error(sourceLabel()+": response body could not be read ("+(err?.name||"read error")+")."); }
    const title=html.match(/<title[^>]*>([\s\S]*?)<\/title>/i)?.[1]||html.match(/property=["']og:title["'][^>]*content=["']([^"']+)/i)?.[1]||"",description=html.match(/name=["']description["'][^>]*content=["']([^"']+)/i)?.[1]||html.match(/property=["']og:description["'][^"']*content=["']([^"']+)/i)?.[1]||"";
    const text=html.replace(/<(script|style|noscript|svg|nav|footer|header)[^>]*>[\s\S]*?<\/\1>/gi," ").replace(/<[^>]+>/g," ").replace(/&nbsp;/gi," ").replace(/&amp;/gi,"&").replace(/&quot;/gi,'"').replace(/&#39;/gi,"'").replace(/&lt;/gi,"<").replace(/&gt;/gi,">").replace(/\s+/g," ").trim();
    if(text.length<350)throw new Error(sourceLabel()+": HTTP "+r.status+", but only "+text.length+" readable characters were returned.");
    return {url:current,host:new URL(current).hostname,title:title.replace(/<[^>]+>/g,"").trim().slice(0,240),description:description.slice(0,500),text:text.slice(0,9000),retrieval:"direct"};
  }
  throw new Error("Source "+(index+1)+": unable to retrieve after redirects.");
}
function escHtml(v){return String(v).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;").replace(/'/g,"&#39;");}
function safeSlug(v){return v.toLowerCase().normalize("NFKD").replace(/[\u0300-\u036f]/g,"").replace(/[^a-z0-9]+/g,"-").replace(/^-|-$/g,"").slice(0,65)||"newsforce-story";}
async function wpRequest(stored,path,options={}) {
  const r=await fetch("https://public-api.wordpress.com/rest/v1.1/sites/"+encodeURIComponent(stored.site||SITE)+path,{...options,headers:{Authorization:"Bearer "+stored.access_token,...(options.headers||{})},signal:AbortSignal.timeout(20000)});
  const data=await r.json().catch(()=>({}));if(!r.ok||data.error){console.error("WordPress API request failed:",r.status,data.error||"unknown");throw new Error("WordPress rejected a publishing workflow request.");}return data;
}
app.post("/api/worker/research-draft",requireWorkerSecret,async(req,res)=>{
 try{
  const b=req.body||{},topic=b.topic,city=b.city,county=b.county,region=b.region,authorId=Number(b.authorId),sourceUrls=b.sourceUrls,multiCounty=Boolean(b.multiCounty);
  if(typeof topic!=="string"||topic.trim().length<12||topic.length>500)return res.status(400).json({ok:false,error:"Provide a clear story topic between 12 and 500 characters."});
  if(typeof city!=="string"||!city.trim()||typeof county!=="string"||!county.trim())return res.status(400).json({ok:false,error:"A city and Ohio county are required."});
  if(!Object.hasOwn(REGION_CATEGORY_IDS,region))return res.status(400).json({ok:false,error:"A valid Ohio region is required."});
  if(!Number.isInteger(authorId)||authorId<=0)return res.status(400).json({ok:false,error:"A valid WordPress author ID is required."});
  if(!Array.isArray(sourceUrls)||sourceUrls.length<2||sourceUrls.length>5||sourceUrls.some(u=>typeof u!=="string"))return res.status(400).json({ok:false,error:"Provide two to five independent source URLs."});
  if(typeof b.countyHubUrl!=="string"||typeof b.imageUrl!=="string"||typeof b.imageAlt!=="string"||b.imageAlt.trim().length<8||typeof b.imageCaption!=="string"||b.imageCaption.trim().length<5)return res.status(400).json({ok:false,error:"A NewsForce county hub URL and a described, captioned story image are required."});
  const hub=new URL(b.countyHubUrl);if(hub.protocol!=="https:"||!["newsforce247.com","www.newsforce247.com"].includes(hub.hostname.toLowerCase()))return res.status(400).json({ok:false,error:"The county hub must be an HTTPS link on NewsForce247.com."});
  const sources=await Promise.all(sourceUrls.map((url,index)=>fetchSource(url,index))),domains=[...new Set(sources.map(s=>s.host.toLowerCase()))];
  if(domains.length<2)return res.status(422).json({ok:false,error:"Two independently hosted sources are required; duplicate publisher domains do not count twice."});
  if(sources.reduce((n,s)=>n+s.text.length,0)<1200)return res.status(422).json({ok:false,error:"Retrieved source material is too thin to support a responsible draft."});
  await assertImageHttps(b.imageUrl);
  const imageCheck=await fetch(b.imageUrl,{method:"GET",headers:{Range:"bytes=0-1023"},redirect:"manual",signal:AbortSignal.timeout(10000)}),imageType=(imageCheck.headers.get("content-type")||"").split(";")[0];
  if(!imageCheck.ok||!["image/jpeg","image/png","image/webp"].includes(imageType)){await imageCheck.body?.cancel();return res.status(422).json({ok:false,error:"The featured image URL must return a JPEG, PNG, or WebP image."});}await imageCheck.body?.cancel();
  const stored=await loadToken(),usersData=await wpRequest(stored,"/users?number=100&authors_only=true&fields=ID,display_name,roles",{method:"GET"}),users=usersData.users||[],selectedAuthor=users.find(u=>Number(u.ID)===authorId),authorRoles=Array.isArray(selectedAuthor?.roles)?selectedAuthor.roles:[selectedAuthor?.roles].filter(Boolean);
  if(!selectedAuthor||!authorRoles.some(role=>["author","editor","administrator"].includes(String(role).toLowerCase())))return res.status(422).json({ok:false,error:"The selected WordPress author was not verified as an authorized editorial account. Draft held."});
  const catsData=await wpRequest(stored,"/categories?number=100&fields=ID,slug,name",{method:"GET"}),cats=catsData.categories||[],regionId=REGION_CATEGORY_IDS[region];
  if(!cats.some(c=>Number(c.ID)===regionId)||(multiCounty&&!cats.some(c=>Number(c.ID)===STATEWIDE_CATEGORY_ID)))return res.status(422).json({ok:false,error:"Required NewsForce region or statewide category could not be verified. Draft held."});
  const ai=await fetch("https://api.openai.com/v1/responses",{method:"POST",headers:{Authorization:"Bearer "+process.env.OPENAI_API_KEY,"Content-Type":"application/json"},body:JSON.stringify({
   model:process.env.OPENAI_MODEL||"gpt-6.3-astra",store:false,reasoning:{effort:"low"},max_output_tokens:5000,
   instructions:"You are a careful Ohio newsroom reporter for NewsForce247.com. Write an original fact-led local news article using ONLY supplied source material. Do not copy source phrasing. Never invent facts, dates, names, quotes, statistics, official actions, motives or context. Do not create direct quotations. Attribute claims to sources. If facts conflict or are missing, include uncertainty in editorialFlags. Use a clean Title Case headline, accurate 1-2 sentence excerpt, and 6-9 concise paragraphs. First paragraph must begin exactly with dateline CITY, Ohio —. Return ONLY valid JSON with keys headline, excerpt, paragraphs (array of strings), editorialFlags (array of strings). No markdown fences.",
   input:JSON.stringify({assignment:{topic:topic.trim(),city:city.trim(),county:county.trim(),multiCounty},sources:sources.map(s=>({publisher:s.host,url:s.url,title:s.title,description:s.description,text:s.text})),outputRequirements:{minParagraphs:6,maxParagraphs:9,targetWords:"450-650",dateline:city.trim()+", Ohio —"}})
  }),signal:AbortSignal.timeout(90000)});
  const aiData=await ai.json().catch(()=>({}));if(!ai.ok){console.error("OpenAI Responses API failed:",ai.status,aiData.error?.code||"unknown");return res.status(502).json({ok:false,error:"Article generation did not complete. No WordPress draft was created."});}
  const outText=aiData.output_text||(aiData.output||[]).flatMap(x=>x.content||[]).find(x=>x.type==="output_text")?.text||"",article=JSON.parse(outText);
  if(typeof article.headline!=="string"||article.headline.length<12||typeof article.excerpt!=="string"||!Array.isArray(article.paragraphs)||article.paragraphs.length<6||article.paragraphs.some(p=>typeof p!=="string"||p.length<50))throw new Error("Generated article did not pass NewsForce minimum structure checks.");
  const dateline=city.trim()+", Ohio —";if(!article.paragraphs[0].startsWith(dateline))article.paragraphs[0]=dateline+" "+article.paragraphs[0];
  const body=article.paragraphs.map(p=>"<p>"+escHtml(p)+"</p>").join("\n"),sourcesHtml="<h2>Sources</h2><ul>"+sources.map(s=>"<li><a href=\""+escHtml(s.url)+"\" rel=\"nofollow noopener\">"+escHtml(s.title||s.host)+"</a></li>").join("")+"</ul>",hubHtml="<p><strong>More local coverage:</strong> <a href=\""+escHtml(hub.toString())+"\">"+escHtml(county.trim())+" County news</a>.</p>";
  const slug="nf-"+safeSlug(article.headline)+"-"+createHash("sha256").update([...sourceUrls].sort().join("\n")).digest("hex").slice(0,12),existing=await wpRequest(stored,"/posts/?slug="+encodeURIComponent(slug)+"&number=1&fields=ID,slug,status",{method:"GET"});
  if((existing.posts||[]).length)return res.status(409).json({ok:false,error:"A post for this exact source set already exists.",existingPostId:existing.posts[0].ID});
  const mediaForm=new URLSearchParams();mediaForm.set("media_urls",b.imageUrl);mediaForm.set("attrs[0][alt]",b.imageAlt.trim());mediaForm.set("attrs[0][caption]",b.imageCaption.trim());mediaForm.set("attrs[0][title]",article.headline);
  const mediaResult=await wpRequest(stored,"/media/new",{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:mediaForm});
  const mediaItem=(mediaResult.media||[])[0];const mediaId=Number(mediaItem?.ID||mediaItem?.id);
  if(!Number.isInteger(mediaId)||mediaId<=0)return res.status(422).json({ok:false,error:"WordPress did not confirm the image upload. No article draft was created."});
  const form=new URLSearchParams();form.set("title",article.headline);form.set("content",body+"\n"+hubHtml+"\n"+sourcesHtml);form.set("excerpt",article.excerpt);form.set("status","draft");form.set("author",String(authorId));form.set("slug",slug);form.set("format","standard");form.set("comment_status","closed");form.append("categories[]",String(regionId));if(multiCounty)form.append("categories[]",String(STATEWIDE_CATEGORY_ID));form.set("featured_image",String(mediaId));
  const created=await wpRequest(stored,"/posts/new",{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:form}),post=created.ID?created:(created.post||{});
  if(!post.ID||post.status!=="draft")return res.status(502).json({ok:false,error:"WordPress did not confirm the post as a draft. Check the editorial dashboard before retrying."});
  return res.status(201).json({ok:true,mode:"draft-only",postId:post.ID,status:post.status,title:article.headline,author:{id:authorId,name:selectedAuthor.display_name},categories:multiCounty?[regionId,STATEWIDE_CATEGORY_ID]:[regionId],sourceCount:sources.length,sourceDomains:domains,imageAttached:true,featuredMediaId:mediaId,editorialFlags:Array.isArray(article.editorialFlags)?article.editorialFlags.slice(0,8):[],message:"A NewsForce draft was created for human review. This endpoint cannot publish publicly."});
 }catch(err){console.error("NewsForce research-draft pipeline failed:",err?.message||"unknown error");return res.status(422).json({ok:false,error:err?.message||"Story failed editorial intake. No public post was published."});}
});

app.get("/", (_req, res) => res.status(200).send("NewsForce publishing worker"));


// NewsForce branded social graphics and Postiz draft delivery.
// This endpoint is intentionally draft-only: it never schedules or publishes.
const SOCIAL_FRAME_URL = process.env.NEWSFORCE_SOCIAL_FRAME_URL || "https://i0.wp.com/newsforce247.com/wp-content/uploads/2026/12/newsforce-social-frame.png?fit=895%2C1120&ssl=1";
const SOCIAL_STATE_PATH = "social/postiz-drafts-v1.json";
const SOCIAL_WIDTH = 895;
const SOCIAL_HEIGHT = 1120;
const SOCIAL_PHOTO_HEIGHT = 710;

function decodeSocialText(value) {
  return String(value || "")
    .replace(/&amp;/g, "&").replace(/&quot;/g, '"').replace(/&#39;|&apos;/g, "'")
    .replace(/&hellip;/g, "…").replace(/&mdash;/g, "—").replace(/&ndash;/g, "–")
    .replace(/&#(\d+);/g, (_m, n) => String.fromCodePoint(Number(n)))
    .replace(/&#x([0-9a-f]+);/gi, (_m, n) => String.fromCodePoint(parseInt(n, 16)))
    .replace(/&lt;/g, "<").replace(/&gt;/g, ">");
}
function wrapSocialHeadline(value, maxChars = 21) {
  const words = String(value || "").replace(/\s+/g, " ").trim().split(" ").filter(Boolean);
  const lines = [];
  let line = "";
  for (const word of words) {
    const candidate = line ? line + " " + word : word;
    if (line && candidate.length > maxChars) {
      lines.push(line);
      line = word;
    } else {
      line = candidate;
    }
  }
  if (line) lines.push(line);
  return lines;
}
async function shortenSocialHeadline(headline) {
  let candidate = String(headline || "").replace(/\s+/g, " ").trim();
  const substitutions = [
    [/\bpower[- ]tariff dispute\b/gi, "Tariff Case"],
    [/\bpower[- ]tariff\b/gi, "Tariff"],
    [/\bto hear arguments over\b/gi, "to hear"],
    [/\bwill hear arguments over\b/gi, "will hear"],
    [/\bwhat you need to know about\b/gi, ""],
    [/\bwhat to know about\b/gi, ""],
    [/\bhere's what to know\b/gi, ""],
    [/\ball you need to know\b/gi, ""],
    [/\bofficials say\b/gi, ""],
    [/\baccording to officials\b/gi, ""],
    [/\bin the city of\b/gi, "in"],
    [/\bthe state of Ohio\b/gi, "Ohio"],
    [/\bacross the state of Ohio\b/gi, "statewide"]
  ];
  for (const [pattern, replacement] of substitutions) {
    candidate = candidate.replace(pattern, replacement).replace(/\s+/g, " ").trim();
  }
  let lines = wrapSocialHeadline(candidate, 21);
  if (lines.length > 3) {
    lines = wrapSocialHeadline(candidate, 22);
  }
  if (lines.length > 3) {
    throw new Error("Headline needs editorial shortening to fit the three-line NewsForce frame; no social drafts were created.");
  }
  return { headline: candidate, lines };
}
function wordpressCdnImageUrl(value) {
  const url = new URL(value);
  if (["newsforce247.com", "www.newsforce247.com"].includes(url.hostname.toLowerCase()) && url.pathname.startsWith("/wp-content/uploads/")) {
    return "https://i0.wp.com/newsforce247.com" + url.pathname + "?ssl=1";
  }
  return value;
}
function escapeSvgText(value) {
  return String(value).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&apos;");
}
async function fetchSocialImage(url, maxBytes = 20000000) {
  let current = url;
  for (let hop = 0; hop < 4; hop++) {
    await assertImageHttps(current);
    const response = await fetch(current, {
      redirect: "manual",
      headers: { "User-Agent": "NewsForceSocialGraphics/1.0 (+https://newsforce247.com)", Accept: "image/jpeg,image/png,image/webp,image/avif" },
      signal: AbortSignal.timeout(20000)
    });
    if ([301, 302, 303, 307, 308].includes(response.status)) {
      const location = response.headers.get("location");
      await response.body?.cancel();
      if (!location || hop === 3) throw new Error("Image host returned too many redirects.");
      current = new URL(location, current).toString();
      continue;
    }
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error("An article image or the NewsForce frame could not be downloaded.");
    }
    const contentType = (response.headers.get("content-type") || "").split(";")[0].toLowerCase();
    if (!["image/jpeg", "image/png", "image/webp", "image/avif"].includes(contentType)) {
      await response.body?.cancel();
      throw new Error("An article image or the NewsForce frame returned an unsupported image type.");
    }
    const bytes = Buffer.from(await response.arrayBuffer());
    if (!bytes.length || bytes.length > maxBytes) throw new Error("An image is empty or exceeds the 20 MB safety limit.");
    return bytes;
  }
  throw new Error("Image download did not complete.");
}
async function renderNewsForceGraphic(photoUrl, originalHeadline) {
  const sharp = (await import("sharp")).default;
  const { headline, lines } = await shortenSocialHeadline(originalHeadline);
  const [photoBuffer, frameBuffer] = await Promise.all([
    fetchSocialImage(wordpressCdnImageUrl(photoUrl)),
    fetchSocialImage(SOCIAL_FRAME_URL, 5000000)
  ]);
  const frameMeta = await sharp(frameBuffer).metadata();
  if (frameMeta.width !== SOCIAL_WIDTH || frameMeta.height !== SOCIAL_HEIGHT || frameMeta.hasAlpha !== true) {
    throw new Error("The stored NewsForce frame is not the original 895 × 1120 transparent PNG.");
  }
  const photoLayer = await sharp(photoBuffer)
    .rotate()
    .resize(SOCIAL_WIDTH, SOCIAL_PHOTO_HEIGHT, { fit: "cover", position: "attention" })
    .png()
    .toBuffer();
  const base = await sharp({
    create: { width: SOCIAL_WIDTH, height: SOCIAL_HEIGHT, channels: 4, background: { r: 0, g: 48, b: 90, alpha: 0 } }
  }).composite([{ input: photoLayer, left: 0, top: 0 }]).png().toBuffer();

  // First flatten the photo and the exact transparent NewsForce frame.
  // Then rasterize the headline as its own PNG layer and composite it last.
  const framed = await sharp(base)
    .composite([{ input: frameBuffer, left: 0, top: 0 }])
    .flatten({ background: "#00305A" })
    .png()
    .toBuffer();
  // Convert each headline glyph to vector paths using a bundled font.
  // This avoids relying on fonts installed in the Vercel serverless runtime.
  const fontPath = new URL("./node_modules/@fontsource/roboto/files/roboto-latin-700-normal.woff2", import.meta.url).pathname;
  const font = fontkit.openSync(fontPath);
  const fontSize = Math.max(46, 60 - Math.max(0, ...lines.map(line => line.length - 20)) * 3);
  const scale = fontSize / font.unitsPerEm;
  const lineHeight = Math.round(fontSize * 1.12);
  const firstCenter = Math.round(850 - ((lines.length - 1) * lineHeight) / 2);
  const textNodes = lines.map((line, index) => {
    const run = font.layout(line);
    const lineWidth = run.advanceWidth * scale;
    let cursorX = (SOCIAL_WIDTH - lineWidth) / 2;
    const centerY = firstCenter + index * lineHeight;
    const baselineY = centerY + ((font.ascent + font.descent) / 2) * scale;
    const glyphNodes = run.glyphs.map((glyph, glyphIndex) => {
      const position = run.positions[glyphIndex];
      const x = cursorX + position.xOffset * scale;
      const y = baselineY - position.yOffset * scale;
      cursorX += position.xAdvance * scale;
      return '<path d="' + glyph.path.toSVG() + '" transform="translate(' + x.toFixed(2) + ' ' + y.toFixed(2) + ') scale(' + scale.toFixed(6) + ' ' + (-scale).toFixed(6) + ')"/>';
    }).join("");
    return glyphNodes;
  }).join("");
  const textSvg = Buffer.from(
    '<svg xmlns="http://www.w3.org/2000/svg" width="895" height="1120" viewBox="0 0 895 1120">' +
    '<g fill="#ffffff">' + textNodes + "</g></svg>"
  );
  const textLayer = await sharp(textSvg).png().toBuffer();
  const textLayerMeta = await sharp(textLayer).metadata();
  if (!textLayerMeta.width || !textLayerMeta.height) throw new Error("Headline text layer could not be rasterized.");
  const jpeg = await sharp(framed)
    .composite([{ input: textLayer, left: 0, top: 0 }])
    .jpeg({ quality: 92, mozjpeg: true })
    .toBuffer();
  return { jpeg, headline, lines, width: SOCIAL_WIDTH, height: SOCIAL_HEIGHT };
}
async function readSocialState() {
  const result = await list({ prefix: SOCIAL_STATE_PATH, limit: 10 });
  const blob = (result.blobs || []).find(item => item.pathname === SOCIAL_STATE_PATH);
  if (!blob) return { version: 1, posts: {} };
  const stored = await get(blob.url, { access: "private" });
  if (!stored || !stored.stream) throw new Error("The private social-draft state file could not be read.");
  const parsed = JSON.parse(await new Response(stored.stream).text());
  return parsed && parsed.posts ? parsed : { version: 1, posts: {} };
}
async function writeSocialState(state) {
  await put(SOCIAL_STATE_PATH, JSON.stringify(state), {
    access: "private",
    addRandomSuffix: false,
    allowOverwrite: true,
    contentType: "application/json"
  });
}
async function postizRequest(path, options = {}) {
  const key = process.env.POSTIZ_API_KEY;
  if (!key) throw new Error("Postiz API key is not configured for this deployment.");
  const response = await fetch("https://api.postiz.com/public/v1" + path, {
    ...options,
    headers: { Authorization: key, ...(options.headers || {}) },
    signal: AbortSignal.timeout(30000)
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    console.error("Postiz API request failed:", response.status);
    throw new Error("Postiz rejected the draft request (HTTP " + response.status + ").");
  }
  return data;
}
async function createPostizDrafts(graphic, post) {
  const integrationsData = await postizRequest("/integrations", { method: "GET" });
  const integrations = Array.isArray(integrationsData) ? integrationsData : (integrationsData.integrations || integrationsData.data || []);
  const selected = [];
  for (const platform of ["facebook", "instagram", "threads"]) {
    const matches = integrations.filter(item => item.identifier === platform && item.disabled !== true);
    if (matches.length !== 1) {
      throw new Error(matches.length === 0
        ? "Postiz does not have exactly one active " + platform + " connection."
        : "Postiz has multiple active " + platform + " connections; account selection is required before creating drafts.");
    }
    selected.push(matches[0]);
  }
  const form = new FormData();
  form.append("file", new Blob([graphic.jpeg], { type: "image/jpeg" }), "newsforce-" + post.ID + ".jpg");
  form.append("adjust", "false");
  const uploadResponse = await fetch("https://api.postiz.com/public/v1/upload", {
    method: "POST",
    headers: { Authorization: process.env.POSTIZ_API_KEY },
    body: form,
    signal: AbortSignal.timeout(45000)
  });
  const uploaded = await uploadResponse.json().catch(() => ({}));
  if (!uploadResponse.ok || !uploaded.id || !uploaded.path) {
    console.error("Postiz media upload failed:", uploadResponse.status);
    throw new Error("Postiz did not confirm the branded image upload.");
  }
  const caption = graphic.headline + "\n\nRead the full story: " + post.URL + "\n\nOne Ohio. Every Story.";
  const payload = {
    type: "draft",
    date: new Date().toISOString(),
    shortLink: false,
    tags: [],
    posts: selected.map(integration => ({
      integration: { id: integration.id },
      value: [{
        content: caption,
        image: [{ id: uploaded.id, path: uploaded.path, alt: "NewsForce branded graphic: " + graphic.headline }]
      }],
      settings: integration.identifier === "instagram"
        ? { __type: "instagram", post_type: "post", is_trial_reel: false, collaborators: [] }
        : { __type: integration.identifier }
    }))
  };
  const created = await postizRequest("/posts", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload)
  });
  const results = Array.isArray(created) ? created : (created.posts || created.data || []);
  if (!Array.isArray(results) || results.length !== selected.length) {
    throw new Error("Postiz did not confirm all three channel drafts.");
  }
  return { uploaded, results, channels: selected.map(item => ({ id: item.id, name: item.name, platform: item.identifier })) };
}

async function processSocialDraft(postId) {
  let state = null;
  const stateKey = String(postId);
  try {
    if (!process.env.POSTIZ_API_KEY) return { status: 503, body: { ok: false, error: "Postiz API key is not configured." } };
    const stored = await loadToken();
    const post = await wpRequest(stored, "/posts/" + postId + "?fields=ID,title,URL,featured_image,status", { method: "GET" });
    if (String(post.status || "").toLowerCase() !== "publish") {
      return { status: 422, body: { ok: false, error: "Only an already-published WordPress article can be sent to social drafts." } };
    }
    const title = decodeSocialText(typeof post.title === "string" ? post.title : post.title?.rendered);
    const url = post.URL || post.link;
    const photoUrl = post.featured_image || post.featured_image_url;
    if (!title || !url || !photoUrl) {
      return { status: 422, body: { ok: false, error: "The published article is missing its headline, URL, or featured image. No Postiz draft was created." } };
    }

    state = await readSocialState();
    if (state.posts[stateKey]) {
      const prior = state.posts[stateKey];
      const priorError = String(prior.error || "");
      const safeHeadlineRetry = prior.status === "failed" && (priorError.startsWith("Headline") || priorError.startsWith("Postiz rejected the draft request (HTTP 400)"));
      if (!safeHeadlineRetry) {
        return { status: 409, body: { ok: false, error: "This article already has a social workflow record; duplicate drafts are blocked.", existing: prior } };
      }
      delete state.posts[stateKey];
    }
    state.posts[stateKey] = { status: "processing", startedAt: new Date().toISOString(), wordpressUrl: url };
    await writeSocialState(state);

    const graphic = await renderNewsForceGraphic(photoUrl, title);
    const postiz = await createPostizDrafts(graphic, { ID: postId, URL: url });
    state.posts[stateKey] = {
      status: "draft_created",
      completedAt: new Date().toISOString(),
      wordpressUrl: url,
      originalHeadline: title,
      graphicHeadline: graphic.headline,
      imageUrl: postiz.uploaded.path,
      postizPostIds: postiz.results.map(item => item.postId).filter(Boolean),
      channels: postiz.channels
    };
    await writeSocialState(state);
    return {
      status: 201,
      body: {
        ok: true,
        mode: "draft-only",
        wordpressPostId: postId,
        wordpressUrl: url,
        originalHeadline: title,
        graphicHeadline: graphic.headline,
        graphicLines: graphic.lines,
        graphicWidth: graphic.width,
        graphicHeight: graphic.height,
        graphicUrl: postiz.uploaded.path,
        channels: postiz.channels,
        postizPostIds: state.posts[stateKey].postizPostIds,
        message: "Three Postiz drafts were created. Nothing was scheduled or published."
      }
    };
  } catch (err) {
    if (state && !state.posts[stateKey]?.status?.includes("draft_created")) {
      state.posts[stateKey] = {
        status: "failed",
        failedAt: new Date().toISOString(),
        error: String(err?.message || "Social draft workflow failed").slice(0, 240)
      };
      await writeSocialState(state).catch(() => {});
    }
    console.error("NewsForce social draft workflow failed:", err?.message || "unknown error");
    return { status: 422, body: { ok: false, error: err?.message || "The social draft workflow failed. No public post was published." } };
  }
}

app.post("/api/worker/replace-approved-social-image", requireWorkerSecret, async (req, res) => {
  if (process.env.VERCEL_ENV !== "preview") return res.status(404).json({ ok: false });
  const requestedPostId = Number(req.body?.wordpressPostId);
  if (requestedPostId !== 5266) return res.status(400).json({ ok: false, error: "Only the approved test article can be updated." });
  const approvedIds = [
    "cmyab7kkz00f5qn064fk5x2zp",
    "cmyab7klh00f6qn06ghvabr3f",
    "cmyab7klw00f7qn06vmtv53af"
  ];
  try {
    const stored = await loadToken();
    const article = await wpRequest(stored, "/posts/5266?fields=ID,title,URL,featured_image,status", { method: "GET" });
    if (String(article.status || "").toLowerCase() !== "publish") {
      return res.status(422).json({ ok: false, error: "The source WordPress article is no longer published." });
    }
    const title = decodeSocialText(typeof article.title === "string" ? article.title : article.title?.rendered);
    const photoUrl = article.featured_image || article.featured_image_url;
    if (!title || !photoUrl) return res.status(422).json({ ok: false, error: "The source article is missing its headline or featured image." });

    const startDate = new Date(Date.now() - 3 * 24 * 60 * 60 * 1000).toISOString();
    const endDate = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
    const listed = await postizRequest("/posts?startDate=" + encodeURIComponent(startDate) + "&endDate=" + encodeURIComponent(endDate) + "&includeAttachments=true", { method: "GET" });
    const rows = Array.isArray(listed) ? listed : (listed.posts || listed.data || []);
    const existing = approvedIds.map(id => rows.find(item => String(item.id || item.postId || item._id) === id));
    if (existing.some(item => !item)) {
      return res.status(409).json({ ok: false, error: "One or more approved drafts could not be found. No attachments were changed." });
    }
    if (existing.some(item => String(item.state || item.status || "").toUpperCase() !== "DRAFT")) {
      return res.status(409).json({ ok: false, error: "All three posts must still be drafts. No attachments were changed." });
    }

    const graphic = await renderNewsForceGraphic(photoUrl, title);
    const form = new FormData();
    form.append("file", new Blob([graphic.jpeg], { type: "image/jpeg" }), "newsforce-5266-approved.jpg");
    form.append("adjust", "false");
    const uploadResponse = await fetch("https://api.postiz.com/public/v1/upload", {
      method: "POST",
      headers: { Authorization: process.env.POSTIZ_API_KEY },
      body: form,
      signal: AbortSignal.timeout(45000)
    });
    const uploaded = await uploadResponse.json().catch(() => ({}));
    if (!uploadResponse.ok || !uploaded.id || !uploaded.path) {
      console.error("Postiz replacement media upload failed:", uploadResponse.status);
      return res.status(502).json({ ok: false, error: "Postiz did not confirm the corrected graphic upload. Existing drafts were not changed." });
    }

    const updated = [];
    for (let i = 0; i < approvedIds.length; i++) {
      const id = approvedIds[i];
      const response = await fetch("https://api.postiz.com/public/v1/posts/" + encodeURIComponent(id) + "/attachments", {
        method: "PUT",
        headers: { Authorization: process.env.POSTIZ_API_KEY, "Content-Type": "application/json" },
        body: JSON.stringify({ attachments: [{ id: uploaded.id, path: uploaded.path, alt: "NewsForce branded graphic: " + graphic.headline }] }),
        signal: AbortSignal.timeout(30000)
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        console.error("Postiz attachment replacement failed for approved draft:", response.status);
        return res.status(502).json({
          ok: false,
          partial: updated.length > 0,
          updatedChannels: updated,
          failedChannel: ["facebook", "instagram", "threads"][i],
          error: "Postiz rejected an attachment replacement. No posts were scheduled or published."
        });
      }
      updated.push(["facebook", "instagram", "threads"][i]);
    }
    return res.status(200).json({
      ok: true,
      mode: "draft-only",
      wordpressPostId: 5266,
      headline: graphic.headline,
      lines: graphic.lines,
      dimensions: [graphic.width, graphic.height],
      updatedChannels: updated,
      state: "DRAFT",
      message: "The corrected graphic replaced the previous attachment on all three existing drafts. Nothing was scheduled or published."
    });
  } catch (err) {
    console.error("Approved Postiz image replacement failed:", err?.message || "unknown error");
    return res.status(500).json({ ok: false, error: "The approved draft image replacement failed before confirmation." });
  }
});

app.get("/api/worker/approved-social-image-fix/G1pWYEu8WwZVDZ6RhjuEkAzRi5vP20Fzdo4rZZscIbs", async (_req, res) => {
  if (process.env.VERCEL_ENV !== "preview") return res.status(404).json({ ok: false });
  const markerPath = "social/approved-image-replacement-5266-v1.json";
  try {
    const prior = await list({ prefix: markerPath, limit: 5 });
    const priorBlob = (prior.blobs || []).find(item => item.pathname === markerPath);
    if (priorBlob) {
      const saved = await get(priorBlob.url, { access: "private" });
      const record = saved?.stream ? JSON.parse(await new Response(saved.stream).text()) : {};
      if (record.status === "complete") return res.status(409).json({ ok: false, error: "The approved image replacement has already been completed." });
    }
    const approvedIds = [
      "cmyab7kkz00f5qn064fk5x2zp",
      "cmyab7klh00f6qn06ghvabr3f",
      "cmyab7klw00f7qn06vmtv53af"
    ];
    const stored = await loadToken();
    const article = await wpRequest(stored, "/posts/5266?fields=ID,title,URL,featured_image,status", { method: "GET" });
    if (String(article.status || "").toLowerCase() !== "publish") {
      return res.status(422).json({ ok: false, error: "The source WordPress article is no longer published." });
    }
    const title = decodeSocialText(typeof article.title === "string" ? article.title : article.title?.rendered);
    const photoUrl = article.featured_image || article.featured_image_url;
    if (!title || !photoUrl) return res.status(422).json({ ok: false, error: "The source article is missing its headline or featured image." });

    const startDate = new Date(Date.now() - 3 * 24 * 60 * 60 * 1000).toISOString();
    const endDate = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
    const listed = await postizRequest("/posts?startDate=" + encodeURIComponent(startDate) + "&endDate=" + encodeURIComponent(endDate) + "&includeAttachments=true", { method: "GET" });
    const rows = Array.isArray(listed) ? listed : (listed.posts || listed.data || []);
    const existing = approvedIds.map(id => rows.find(item => String(item.id || item.postId || item._id) === id));
    if (existing.some(item => !item)) return res.status(409).json({ ok: false, error: "One or more approved drafts could not be found. No attachments were changed." });
    if (existing.some(item => String(item.state || item.status || "").toUpperCase() !== "DRAFT")) {
      return res.status(409).json({ ok: false, error: "All three posts must still be drafts. No attachments were changed." });
    }

    const graphic = await renderNewsForceGraphic(photoUrl, title);
    const form = new FormData();
    form.append("file", new Blob([graphic.jpeg], { type: "image/jpeg" }), "newsforce-5266-approved.jpg");
    form.append("adjust", "false");
    const uploadResponse = await fetch("https://api.postiz.com/public/v1/upload", {
      method: "POST",
      headers: { Authorization: process.env.POSTIZ_API_KEY },
      body: form,
      signal: AbortSignal.timeout(45000)
    });
    const uploaded = await uploadResponse.json().catch(() => ({}));
    if (!uploadResponse.ok || !uploaded.id || !uploaded.path) {
      console.error("Postiz replacement media upload failed:", uploadResponse.status);
      return res.status(502).json({ ok: false, error: "Postiz did not confirm the corrected graphic upload. Existing drafts were not changed." });
    }

    const updated = [];
    for (let i = 0; i < approvedIds.length; i++) {
      const id = approvedIds[i];
      const response = await fetch("https://api.postiz.com/public/v1/posts/" + encodeURIComponent(id) + "/attachments", {
        method: "PUT",
        headers: { Authorization: process.env.POSTIZ_API_KEY, "Content-Type": "application/json" },
        body: JSON.stringify({ attachments: [{ id: uploaded.id, path: uploaded.path, alt: "NewsForce branded graphic: " + graphic.headline }] }),
        signal: AbortSignal.timeout(30000)
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        console.error("Postiz attachment replacement failed:", response.status);
        return res.status(502).json({ ok: false, partial: updated.length > 0, updatedChannels: updated, failedChannel: ["facebook", "instagram", "threads"][i], error: "Postiz rejected an attachment replacement. Nothing was scheduled or published." });
      }
      updated.push(["facebook", "instagram", "threads"][i]);
    }
    await put(markerPath, JSON.stringify({ status: "complete", completedAt: new Date().toISOString(), channels: updated, uploadedPath: uploaded.path }), {
      access: "private", addRandomSuffix: false, allowOverwrite: true, contentType: "application/json"
    });
    return res.status(200).json({
      ok: true, mode: "draft-only", wordpressPostId: 5266,
      headline: graphic.headline, lines: graphic.lines,
      dimensions: [graphic.width, graphic.height], updatedChannels: updated,
      state: "DRAFT",
      message: "The corrected graphic replaced the previous attachment on all three existing drafts. Nothing was scheduled or published."
    });
  } catch (err) {
    console.error("Approved Postiz image replacement failed:", err?.message || "unknown error");
    return res.status(500).json({ ok: false, error: "The approved draft image replacement failed before confirmation." });
  }
});

app.get("/api/worker/verify-approved-social-image/G1pWYEu8WwZVDZ6RhjuEkAzRi5vP20Fzdo4rZZscIbs", async (_req, res) => {
  if (process.env.VERCEL_ENV !== "preview") return res.status(404).json({ ok: false });
  const markerPath = "social/approved-image-replacement-5266-v1.json";
  try {
    const prior = await list({ prefix: markerPath, limit: 5 });
    const blob = (prior.blobs || []).find(item => item.pathname === markerPath);
    if (!blob) return res.status(404).json({ ok: false, error: "No completed replacement record was found." });
    const saved = await get(blob.url, { access: "private" });
    const record = saved?.stream ? JSON.parse(await new Response(saved.stream).text()) : {};
    if (record.status !== "complete" || !record.uploadedPath) return res.status(409).json({ ok: false, error: "Replacement record is not complete." });
    const startDate = new Date(Date.now() - 3 * 24 * 60 * 60 * 1000).toISOString();
    const endDate = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
    const listed = await postizRequest("/posts?startDate=" + encodeURIComponent(startDate) + "&endDate=" + encodeURIComponent(endDate) + "&includeAttachments=true", { method: "GET" });
    const rows = Array.isArray(listed) ? listed : (listed.posts || listed.data || []);
    const ids = [
      "cmyab7kkz00f5qn064fk5x2zp",
      "cmyab7klh00f6qn06ghvabr3f",
      "cmyab7klw00f7qn06vmtv53af"
    ];
    const drafts = ids.map((id, index) => {
      const item = rows.find(row => String(row.id || row.postId || row._id) === id);
      const attachments = item?.attachments || [];
      return {
        channel: ["facebook", "instagram", "threads"][index],
        state: item?.state || item?.status || "NOT_FOUND",
        correctedImageAttached: attachments.some(media => media.path === record.uploadedPath),
        attachmentCount: attachments.length
      };
    });
    return res.status(200).json({
      ok: drafts.every(item => item.state === "DRAFT" && item.correctedImageAttached),
      mode: "read-only",
      verifiedAt: new Date().toISOString(),
      drafts
    });
  } catch (err) {
    console.error("Postiz image verification failed:", err?.message || "unknown error");
    return res.status(500).json({ ok: false, error: "Postiz image verification failed." });
  }
});

app.post("/api/worker/social-draft", requireWorkerSecret, async (req, res) => {
  const postId = Number(req.body?.postId);
  if (!Number.isSafeInteger(postId) || postId <= 0) return res.status(400).json({ ok: false, error: "A valid published WordPress postId is required." });
  const result = await processSocialDraft(postId);
  return res.status(result.status).json(result.body);
});

app.get("/api/worker/social-poll", async (req, res) => {
  if (process.env.VERCEL_ENV !== "preview") return res.status(404).json({ ok: false });
  const cronSecret = process.env.CRON_SECRET;
  if (!cronSecret || req.headers.authorization !== "Bearer " + cronSecret) {
    return res.status(401).json({ ok: false, error: "Unauthorized schedule request." });
  }
  try {
    const stored = await loadToken();
    let state = await readSocialState();
    const now = Date.now();
    if (!state.lastPollAt || !Number.isFinite(Date.parse(state.lastPollAt))) {
      state.lastPollAt = new Date(now - 15 * 60 * 1000).toISOString();
      state.initializedAt = new Date(now).toISOString();
      await writeSocialState(state);
    }
    const lowerBound = new Date(Date.parse(state.lastPollAt) - 60 * 1000).toISOString();
    const query = "/posts/?number=100&order_by=date&order=DESC&status=publish&after=" +
      encodeURIComponent(lowerBound) +
      "&fields=ID,title,URL,featured_image,status,date";
    const response = await wpRequest(stored, query, { method: "GET" });
    const published = Array.isArray(response) ? response : (response.posts || []);
    const candidates = published
      .filter(post => String(post.status || "").toLowerCase() === "publish" && Number(post.ID || post.id) > 0)
      .filter(post => !state.posts[String(post.ID || post.id)])
      .sort((a, b) => Date.parse(a.date || a.date_gmt || 0) - Date.parse(b.date || b.date_gmt || 0));

    const batch = candidates.slice(0, 5);
    let created = 0;
    let skipped = 0;
    const failures = [];
    for (const post of batch) {
      const id = Number(post.ID || post.id);
      const result = await processSocialDraft(id);
      if (result.status === 201) created++;
      else if (result.status === 409) skipped++;
      else {
        skipped++;
        failures.push({ postId: id, error: String(result.body?.error || "Draft creation failed").slice(0, 180) });
        const afterFailure = await readSocialState();
        if (!afterFailure.posts[String(id)]) {
          afterFailure.posts[String(id)] = {
            status: "skipped",
            skippedAt: new Date().toISOString(),
            error: String(result.body?.error || "Draft creation failed").slice(0, 180)
          };
        }
        state = afterFailure;
      }
      state = await readSocialState();
      const postDate = Date.parse(post.date || post.date_gmt || "");
      const currentCursor = Date.parse(state.lastPollAt || "");
      if (Number.isFinite(postDate) && (!Number.isFinite(currentCursor) || postDate > currentCursor)) {
        state.lastPollAt = new Date(postDate).toISOString();
      }
      await writeSocialState(state);
    }
    if (candidates.length <= batch.length) {
      state = await readSocialState();
      state.lastPollAt = new Date(Date.now()).toISOString();
      await writeSocialState(state);
    }
    return res.status(200).json({
      ok: true,
      mode: "draft-only",
      created,
      skipped,
      remaining: Math.max(0, candidates.length - batch.length),
      failures,
      checkedAt: new Date().toISOString(),
      message: "New published articles are staged as Postiz drafts only. Nothing is scheduled or published."
    });
  } catch (err) {
    console.error("NewsForce social poll failed:", err?.message || "unknown error");
    return res.status(500).json({ ok: false, error: err?.message || "Social poll failed." });
  }
});


export default app;
