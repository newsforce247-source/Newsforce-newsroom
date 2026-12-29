import express from "express";
import { randomBytes, createCipheriv, createDecipheriv, timingSafeEqual, createHash } from "node:crypto";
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
export default app;
