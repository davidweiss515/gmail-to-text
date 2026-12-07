// Gmail to Text - Cloudflare Worker version
// Texts new Gmail to your phone through Telnyx, and lets you run Gmail by text or voice note.
//
// Settings live in Cloudflare (Worker > Settings > Variables and Secrets):
//   GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET   from Google Cloud project "Mailbot-Project"
//   SESSION_SECRET                           any long random text
//   TELNYX_API_KEY, TELNYX_NUMBER            from the Telnyx portal (number like +15551234567)
//   TELNYX_PUBLIC_KEY                        optional, Telnyx portal > Keys & Credentials > Public Key
//   GEMINI_API_KEY                           optional, turns on AI summaries, plain-English commands and voice notes
// Database: D1 binding named DB (tables are created automatically).

const VERSION = "2026.12.06.1";
const SCOPES = "openid email https://www.googleapis.com/auth/gmail.modify";
const MAX_TEXT = 3000;           // longest text we send
const SMS_CHUNK = 1500;          // Telnyx part size
const PER_RUN_LIMIT = 10;        // most new emails texted per user per minute
const SUMMARY_MODEL = "gemini-flash-lite-latest"; // always points at Google's newest Flash-Lite
const COMMAND_MODEL = "gemini-flash-latest";      // always points at Google's newest Flash

// ---------------------------------------------------------------- entry points

export default {
  async fetch(req, env, ctx) {
    await ensureSchema(env);
    const url = new URL(req.url);
    const p = url.pathname;
    try {
      if (req.method === "POST" && p !== "/telnyx" && !sameOrigin(req, url)) return text("Blocked.", 403);
      if (p === "/" ) return html(landingPage(await currentUser(req, env)));
      if (p === "/login") return googleLogin(url, env);
      if (p === "/oauth") return googleCallback(req, url, env);
      if (p === "/settings" && req.method === "GET") return settingsPage(req, env);
      if (p === "/settings" && req.method === "POST") return saveSettings(req, env);
      if (p === "/verify" && req.method === "POST") return verifyPhone(req, env);
      if (p === "/test" && req.method === "POST") return sendTest(req, env);
      if (p === "/logout" && req.method === "POST") return redirect("/", clearCookie());
      if (p === "/disconnect" && req.method === "POST") return disconnect(req, env);
      if (p === "/privacy") return html(privacyPage());
      if (p === "/terms") return html(termsPage());
      if (p === "/telnyx" && req.method === "POST") return telnyxWebhook(req, env, ctx);
      if (p === "/health") return text("ok " + VERSION);
      return text("Not found", 404);
    } catch (e) {
      console.error(e && e.stack || e);
      return text("Something went wrong. Please try again.", 500);
    }
  },

  async scheduled(event, env, ctx) {
    await ensureSchema(env);
    const { results } = await env.DB.prepare(
      "SELECT * FROM users WHERE phone_verified = 1 AND paused = 0 AND refresh_token IS NOT NULL").all();
    for (const u of results) {
      ctx.waitUntil(checkMail(env, u).catch(e => console.error("checkMail", u.email, e && e.stack || e)));
    }
  },
};

// ---------------------------------------------------------------- database

let schemaReady = false;
async function ensureSchema(env) {
  if (schemaReady) return;
  await env.DB.batch([
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS users (
      email TEXT PRIMARY KEY, refresh_token TEXT, access_token TEXT, token_exp INTEGER DEFAULT 0,
      phone TEXT, phone_verified INTEGER DEFAULT 0, verify_code TEXT, verify_exp INTEGER DEFAULT 0,
      history_id TEXT, paused INTEGER DEFAULT 0, summaries INTEGER DEFAULT 1, blocked TEXT DEFAULT '',
      next_ref INTEGER DEFAULT 1, created INTEGER)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS refs (
      email TEXT, num INTEGER, msg_id TEXT, thread_id TEXT, from_addr TEXT, subject TEXT,
      PRIMARY KEY (email, num))`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS pending (email TEXT PRIMARY KEY, action TEXT, created INTEGER)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS seen (email TEXT, msg_id TEXT, PRIMARY KEY (email, msg_id))`),
  ]);
  schemaReady = true;
}

const getUser = (env, email) => env.DB.prepare("SELECT * FROM users WHERE email = ?").bind(email).first();
const userByPhone = (env, phone) =>
  env.DB.prepare("SELECT * FROM users WHERE phone = ? AND phone_verified = 1").bind(phone).first();

async function setUser(env, email, fields) {
  const keys = Object.keys(fields);
  if (!keys.length) return;
  await env.DB.prepare(`UPDATE users SET ${keys.map(k => k + " = ?").join(", ")} WHERE email = ?`)
    .bind(...keys.map(k => fields[k]), email).run();
}

// ---------------------------------------------------------------- Google sign-in

function googleLogin(url, env) {
  const state = randomId();
  const q = new URLSearchParams({
    client_id: env.GOOGLE_CLIENT_ID, redirect_uri: url.origin + "/oauth", response_type: "code",
    scope: SCOPES, access_type: "offline", prompt: "consent", include_granted_scopes: "true", state,
  });
  return redirect("https://accounts.google.com/o/oauth2/v2/auth?" + q,
    cookie("gt_state", state, 600));
}

async function googleCallback(req, url, env) {
  const state = getCookie(req, "gt_state");
  if (!state || state !== url.searchParams.get("state")) return html(page("Sign-in expired",
    `<p>That sign-in link expired. <a href="/login">Try again</a>.</p>`));
  if (url.searchParams.get("error")) return html(page("Not connected",
    `<p>Google sign-in was cancelled. <a href="/login">Try again</a>.</p>`));
  const tok = await postForm("https://oauth2.googleapis.com/token", {
    code: url.searchParams.get("code"), client_id: env.GOOGLE_CLIENT_ID,
    client_secret: env.GOOGLE_CLIENT_SECRET, redirect_uri: url.origin + "/oauth", grant_type: "authorization_code",
  });
  if (!tok.id_token) throw new Error("token exchange failed: " + JSON.stringify(tok));
  if (!String(tok.scope || "").includes("gmail.modify")) return html(page("Gmail access needed",
    `<p>Gmail to Text needs permission to read and send your email. Please <a href="/login">sign in again</a>
     and tick every box Google shows you.</p>`));
  const claims = JSON.parse(b64urlDecodeText(tok.id_token.split(".")[1]));
  const email = String(claims.email).toLowerCase();
  const existing = await getUser(env, email);
  if (!existing) {
    await env.DB.prepare("INSERT INTO users (email, created) VALUES (?, ?)").bind(email, Date.now()).run();
  }
  await setUser(env, email, {
    access_token: tok.access_token, token_exp: Date.now() + (tok.expires_in - 60) * 1000,
    ...(tok.refresh_token ? { refresh_token: tok.refresh_token } : {}),
  });
  const sess = await makeSession(env, email);
  return redirect("/settings", cookie("gt_session", sess, 60 * 60 * 24 * 30), cookie("gt_state", "", 0));
}

async function accessToken(env, u) {
  if (u.access_token && u.token_exp > Date.now()) return u.access_token;
  const tok = await postForm("https://oauth2.googleapis.com/token", {
    client_id: env.GOOGLE_CLIENT_ID, client_secret: env.GOOGLE_CLIENT_SECRET,
    refresh_token: u.refresh_token, grant_type: "refresh_token",
  });
  if (!tok.access_token) {
    if (tok.error === "invalid_grant") {
      await setUser(env, u.email, { refresh_token: null, access_token: null });
      if (u.phone_verified) await sendSms(env, u.phone,
        "Gmail to Text lost access to your Gmail. Sign in again to turn it back on.");
    }
    throw new Error("refresh failed: " + JSON.stringify(tok));
  }
  u.access_token = tok.access_token;
  u.token_exp = Date.now() + (tok.expires_in - 60) * 1000;
  await setUser(env, u.email, { access_token: u.access_token, token_exp: u.token_exp });
  return u.access_token;
}

async function gmail(env, u, path, opts = {}) {
  const token = await accessToken(env, u);
  const r = await fetch("https://gmail.googleapis.com/gmail/v1/users/me/" + path, {
    method: opts.method || "GET",
    headers: { authorization: "Bearer " + token, ...(opts.body ? { "content-type": "application/json" } : {}) },
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  });
  if (r.status === 204) return {};
  const data = await r.json().catch(() => ({}));
  if (!r.ok) { const e = new Error(`Gmail ${r.status}: ${JSON.stringify(data).slice(0, 300)}`); e.status = r.status; throw e; }
  return data;
}

// ---------------------------------------------------------------- checking for new mail

async function checkMail(env, u) {
  if (!u.history_id) {
    const prof = await gmail(env, u, "profile");
    await setUser(env, u.email, { history_id: prof.historyId });
    return;
  }
  let hist;
  try {
    hist = await gmail(env, u, `history?startHistoryId=${u.history_id}&historyTypes=messageAdded&labelId=INBOX&maxResults=100`);
  } catch (e) {
    if (e.status === 404) { // history too old, start fresh
      const prof = await gmail(env, u, "profile");
      await setUser(env, u.email, { history_id: prof.historyId });
      return;
    }
    throw e;
  }
  const ids = [];
  for (const h of hist.history || []) for (const m of h.messagesAdded || []) {
    if ((m.message.labelIds || []).includes("INBOX") && !ids.includes(m.message.id)) ids.push(m.message.id);
  }
  const blocked = (u.blocked || "").toLowerCase().split(/[\s,;]+/).filter(Boolean);
  let sent = 0;
  for (const id of ids) {
    if (sent >= PER_RUN_LIMIT) break;
    const already = await env.DB.prepare("INSERT OR IGNORE INTO seen (email, msg_id) VALUES (?, ?)").bind(u.email, id).run();
    if (!already.meta.changes) continue;
    let msg;
    try { msg = await gmail(env, u, `messages/${id}?format=full`); } catch (e) { if (e.status === 404) continue; throw e; }
    const info = parseMessage(msg);
    if (!(msg.labelIds || []).includes("INBOX")) continue;
    if ((msg.labelIds || []).includes("SENT")) continue;
    const from = info.fromAddr.toLowerCase();
    if (blocked.some(b => from === b || from.endsWith("@" + b.replace(/^@/, "")) || from.endsWith(b))) continue;
    const num = await saveRef(env, u, info);
    let bodyText = info.body;
    if (u.summaries && env.GEMINI_API_KEY) {
      bodyText = await summarize(env, info).catch(() => info.body);
    }
    await sendSms(env, u.phone, clip(`#${num} From ${info.fromName}: ${info.subject}\n${bodyText}\n(Text REPLY ${num} ..., READ ${num}, HELP)`));
    sent++;
  }
  if (hist.historyId) await setUser(env, u.email, { history_id: hist.historyId });
}

async function saveRef(env, u, info) {
  const fresh = await getUser(env, u.email);
  const num = fresh.next_ref || 1;
  await env.DB.prepare(`INSERT OR REPLACE INTO refs (email, num, msg_id, thread_id, from_addr, subject)
    VALUES (?, ?, ?, ?, ?, ?)`).bind(u.email, num, info.id, info.threadId, info.fromAddr, info.subject).run();
  await setUser(env, u.email, { next_ref: num >= 99 ? 1 : num + 1 });
  return num;
}

const getRef = (env, u, num) =>
  env.DB.prepare("SELECT * FROM refs WHERE email = ? AND num = ?").bind(u.email, num).first();

function parseMessage(msg) {
  const headers = {};
  for (const h of msg.payload.headers || []) headers[h.name.toLowerCase()] = h.value;
  const fromRaw = headers.from || "";
  const m = fromRaw.match(/^\s*"?([^"<]*?)"?\s*<([^>]+)>/);
  const fromAddr = (m ? m[2] : fromRaw).trim();
  const fromName = (m && m[1].trim()) || fromAddr;
  return {
    id: msg.id, threadId: msg.threadId, subject: headers.subject || "(no subject)", fromAddr, fromName,
    messageId: headers["message-id"] || "", references: headers.references || "",
    replyTo: headers["reply-to"] || "", to: headers.to || "", date: headers.date || "",
    body: cleanBody(extractBody(msg.payload)) || msg.snippet || "",
  };
}

function extractBody(part) {
  let plain = "", htmlPart = "";
  (function walk(p) {
    if (!p) return;
    if (p.mimeType === "text/plain" && p.body && p.body.data && !plain) plain = b64urlDecodeText(p.body.data);
    else if (p.mimeType === "text/html" && p.body && p.body.data && !htmlPart) htmlPart = b64urlDecodeText(p.body.data);
    (p.parts || []).forEach(walk);
  })(part);
  if (plain) return plain;
  return htmlPart.replace(/<(style|script)[\s\S]*?<\/\1>/gi, " ").replace(/<br\s*\/?>|<\/p>|<\/div>/gi, "\n")
    .replace(/<[^>]+>/g, " ").replace(/&nbsp;/g, " ").replace(/&amp;/g, "&").replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">").replace(/&#39;|&rsquo;/g, "'").replace(/&quot;/g, '"');
}

function cleanBody(t) {
  return t.split(/\r?\n/).filter(l => !/^\s*>/.test(l))            // quoted lines
    .join("\n").split(/\n\s*On .+wrote:\s*$/m)[0]                   // reply history
    .replace(/[ \t]+/g, " ").replace(/\n{3,}/g, "\n\n").trim();
}

// ---------------------------------------------------------------- texting (Telnyx)

async function sendSms(env, to, body) {
  const parts = [];
  let rest = clip(body);
  while (rest.length) {
    let cut = rest.length <= SMS_CHUNK ? rest.length : rest.lastIndexOf(" ", SMS_CHUNK);
    if (cut < SMS_CHUNK / 2) cut = Math.min(SMS_CHUNK, rest.length);
    parts.push(rest.slice(0, cut).trim());
    rest = rest.slice(cut).trim();
  }
  for (const part of parts) {
    const r = await fetch("https://api.telnyx.com/v2/messages", {
      method: "POST",
      headers: { authorization: "Bearer " + env.TELNYX_API_KEY, "content-type": "application/json" },
      body: JSON.stringify({ from: env.TELNYX_NUMBER, to, text: part }),
    });
    if (!r.ok) throw new Error("Telnyx send failed " + r.status + ": " + (await r.text()).slice(0, 300));
  }
}

async function telnyxWebhook(req, env, ctx) {
  const raw = await req.text();
  if (env.TELNYX_PUBLIC_KEY && !(await telnyxSignatureOk(req, raw, env.TELNYX_PUBLIC_KEY))) {
    return text("bad signature", 401);
  }
  let evt;
  try { evt = JSON.parse(raw); } catch { return text("bad json", 400); }
  const data = evt.data || {};
  if (data.event_type !== "message.received") return text("ok");
  const pl = data.payload || {};
  const from = normalizePhone(pl.from && pl.from.phone_number);
  ctx.waitUntil(handleIncoming(env, from, pl.text || "", pl.media || []).catch(e => console.error("incoming", e && e.stack || e)));
  return text("ok");
}

async function telnyxSignatureOk(req, raw, publicKeyB64) {
  try {
    const sig = req.headers.get("telnyx-signature-ed25519");
    const ts = req.headers.get("telnyx-timestamp");
    if (!sig || !ts || Math.abs(Date.now() / 1000 - Number(ts)) > 300) return false;
    const key = await crypto.subtle.importKey("raw", b64ToBytes(publicKeyB64), { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "Ed25519" }, key, b64ToBytes(sig), new TextEncoder().encode(ts + "|" + raw));
  } catch (e) { console.error("sig", e); return false; }
}

// ---------------------------------------------------------------- incoming texts

async function handleIncoming(env, from, body, media) {
  const u = await userByPhone(env, from);
  if (!u) return; // unknown number: say nothing
  let msg = body.trim();
  const audio = media.find(m => /^audio\//.test(m.content_type || ""));
  if (audio) {
    if (!env.GEMINI_API_KEY) return sendSms(env, u.phone, "Voice notes need the AI key turned on. Please type your command.");
    const heard = await transcribe(env, audio.url, audio.content_type).catch(() => "");
    if (!heard) return sendSms(env, u.phone, "Sorry, I couldn't understand that voice note. Please try again or type it.");
    await sendSms(env, u.phone, `Heard: "${heard}"`);
    msg = (msg + " " + heard).trim();
  }
  if (!msg) return;
  const reply = await runCommand(env, u, msg, true);
  if (reply) await sendSms(env, u.phone, reply);
}

const HELP = `Gmail to Text commands:
LATEST - last 5 emails
READ 3 - full email #3
REPLY 3 your message
FORWARD 3 name@mail.com
EMAIL name@mail.com subject / message
SEARCH words
ARCHIVE 3 | MARK 3 (mark read) | TRASH 3
BLOCK 3 - stop texting this sender
PAUSE | RESUME | SUMMARY ON/OFF
*your note - saves a note to Gmail
Anything that sends or deletes waits for your YES.`;

async function runCommand(env, u, msg, allowAi) {
  const [word0, ...restWords] = msg.split(/\s+/);
  const word = word0.toUpperCase().replace(/[^A-Z*]/g, "");
  const rest = restWords.join(" ").trim();
  const numArg = parseInt(restWords[0], 10);
  const afterNum = restWords.slice(1).join(" ").trim();

  if (msg.startsWith("*")) return saveNote(env, u, msg.slice(1).trim());

  switch (word) {
    case "HELP": case "COMMANDS": return HELP;
    case "YES": case "Y": return confirmPending(env, u);
    case "NO": case "N": case "CANCEL":
      await env.DB.prepare("DELETE FROM pending WHERE email = ?").bind(u.email).run();
      return "Cancelled.";
    case "PAUSE": await setUser(env, u.email, { paused: 1 }); return "Paused. Text RESUME to start again.";
    case "RESUME": case "START": await setUser(env, u.email, { paused: 0 }); return "Resumed.";
    case "SUMMARY": case "SUMMARIES": {
      const on = /on/i.test(rest);
      await setUser(env, u.email, { summaries: on ? 1 : 0 });
      return on ? (env.GEMINI_API_KEY ? "AI summaries on." : "Summaries need the AI key turned on.") : "Full emails on.";
    }
    case "LATEST": case "L": case "INBOX": return listEmails(env, u, "in:inbox", Math.min(numArg || 5, 10));
    case "SEARCH": case "FIND":
      if (!rest) return "What should I search for? Example: SEARCH invoice";
      return listEmails(env, u, rest, 5);
    case "READ": case "OPEN": case "SHOW": {
      const ref = await needRef(env, u, numArg); if (typeof ref === "string") return ref;
      const info = parseMessage(await gmail(env, u, `messages/${ref.msg_id}?format=full`));
      return clip(`#${numArg} From ${info.fromName} <${info.fromAddr}>\n${info.subject}\n\n${info.body}`);
    }
    case "REPLY": case "R": case "ANSWER": {
      const ref = await needRef(env, u, numArg); if (typeof ref === "string") return ref;
      if (!afterNum) return `What should the reply say? Example: REPLY ${numArg} Thanks, see you then.`;
      return askYes(env, u, { type: "reply", num: numArg, text: afterNum },
        `Reply to ${ref.from_addr}: "${afterNum}" Send it? Text YES`);
    }
    case "FORWARD": case "FWD": case "F": {
      const ref = await needRef(env, u, numArg); if (typeof ref === "string") return ref;
      const to = (afterNum.match(/[^\s<>]+@[^\s<>]+\.[^\s<>]+/) || [])[0];
      if (!to) return `Who should get it? Example: FORWARD ${numArg} name@mail.com`;
      const note = afterNum.replace(to, "").trim();
      return askYes(env, u, { type: "forward", num: numArg, to, note },
        `Forward "${ref.subject}" to ${to}${note ? ` with "${note}"` : ""}? Text YES`);
    }
    case "EMAIL": case "SEND": case "WRITE": case "NEW": {
      const to = (rest.match(/[^\s<>]+@[^\s<>]+\.[^\s<>]+/) || [])[0];
      if (!to) return "Example: EMAIL name@mail.com Lunch / Are you free Friday?";
      const after = rest.replace(to, "").trim();
      let subject, body;
      if (after.includes("/")) { [subject, body] = [after.split("/")[0].trim(), after.split("/").slice(1).join("/").trim()]; }
      else { body = after; subject = after.split(/\s+/).slice(0, 6).join(" "); }
      if (!body) return "What should the email say? Example: EMAIL name@mail.com Lunch / Are you free Friday?";
      return askYes(env, u, { type: "email", to, subject, body },
        `Email ${to}\nSubject: ${subject}\n"${body}"\nSend it? Text YES`);
    }
    case "ARCHIVE": case "A": case "DONE": {
      const ref = await needRef(env, u, numArg); if (typeof ref === "string") return ref;
      await gmail(env, u, `messages/${ref.msg_id}/modify`, { method: "POST", body: { removeLabelIds: ["INBOX", "UNREAD"] } });
      return `Archived #${numArg}.`;
    }
    case "MARK": case "MARKREAD": {
      const ref = await needRef(env, u, numArg); if (typeof ref === "string") return ref;
      await gmail(env, u, `messages/${ref.msg_id}/modify`, { method: "POST", body: { removeLabelIds: ["UNREAD"] } });
      return `Marked #${numArg} read.`;
    }
    case "TRASH": case "DELETE": {
      const ref = await needRef(env, u, numArg); if (typeof ref === "string") return ref;
      return askYes(env, u, { type: "trash", num: numArg }, `Move "${ref.subject}" to the trash? Text YES`);
    }
    case "BLOCK": {
      const ref = await needRef(env, u, numArg); if (typeof ref === "string") return ref;
      const list = (u.blocked || "").split(/[\s,;]+/).filter(Boolean);
      if (!list.includes(ref.from_addr.toLowerCase())) list.push(ref.from_addr.toLowerCase());
      await setUser(env, u.email, { blocked: list.join(", ") });
      return `You won't get texts from ${ref.from_addr} anymore. You can undo this on the settings page.`;
    }
  }

  if (allowAi && env.GEMINI_API_KEY) {
    const cmd = await aiToCommand(env, msg).catch(() => "");
    if (cmd && cmd.toUpperCase() !== "UNKNOWN") return runCommand(env, u, cmd, false);
  }
  return "Sorry, I didn't get that. Text HELP for the list of commands.";
}

async function needRef(env, u, num) {
  if (!num) return "Which email? Use its number, like READ 3. Text LATEST to see numbers.";
  const ref = await getRef(env, u, num);
  return ref || `I can't find email #${num}. Text LATEST to see current numbers.`;
}

async function askYes(env, u, action, question) {
  await env.DB.prepare("INSERT OR REPLACE INTO pending (email, action, created) VALUES (?, ?, ?)")
    .bind(u.email, JSON.stringify(action), Date.now()).run();
  return clip(question);
}

async function confirmPending(env, u) {
  const row = await env.DB.prepare("SELECT * FROM pending WHERE email = ?").bind(u.email).first();
  if (!row || Date.now() - row.created > 30 * 60 * 1000) return "There's nothing waiting for a YES.";
  await env.DB.prepare("DELETE FROM pending WHERE email = ?").bind(u.email).run();
  const a = JSON.parse(row.action);
  if (a.type === "email") {
    await sendEmail(env, u, { to: a.to, subject: a.subject, body: a.body });
    return "Sent.";
  }
  const ref = await getRef(env, u, a.num);
  if (!ref) return "That email isn't available anymore.";
  const info = parseMessage(await gmail(env, u, `messages/${ref.msg_id}?format=full`));
  if (a.type === "reply") {
    const subject = /^re:/i.test(info.subject) ? info.subject : "Re: " + info.subject;
    await sendEmail(env, u, {
      to: info.replyTo || `${info.fromName} <${info.fromAddr}>`, subject, body: a.text,
      threadId: info.threadId, inReplyTo: info.messageId,
      references: (info.references + " " + info.messageId).trim(),
    });
    return "Sent.";
  }
  if (a.type === "forward") {
    const body = (a.note ? a.note + "\n\n" : "") +
      `---------- Forwarded message ----------\nFrom: ${info.fromName} <${info.fromAddr}>\nDate: ${info.date}\nSubject: ${info.subject}\nTo: ${info.to}\n\n${info.body}`;
    await sendEmail(env, u, { to: a.to, subject: "Fwd: " + info.subject, body });
    return "Forwarded.";
  }
  if (a.type === "trash") {
    await gmail(env, u, `messages/${ref.msg_id}/trash`, { method: "POST" });
    return "Moved to trash.";
  }
  return "Done.";
}

async function listEmails(env, u, query, n) {
  const list = await gmail(env, u, `messages?maxResults=${n}&q=${encodeURIComponent(query)}`);
  if (!list.messages || !list.messages.length) return "No emails found.";
  const lines = [];
  for (const m of list.messages) {
    const full = await gmail(env, u, `messages/${m.id}?format=metadata&metadataHeaders=From&metadataHeaders=Subject&metadataHeaders=Message-ID`);
    const info = parseMessage(full);
    const num = await existingOrNewRef(env, u, info);
    lines.push(`#${num} ${info.fromName}: ${info.subject}`);
  }
  return clip(lines.join("\n") + "\nText READ and a number to open one.");
}

async function existingOrNewRef(env, u, info) {
  const row = await env.DB.prepare("SELECT num FROM refs WHERE email = ? AND msg_id = ?").bind(u.email, info.id).first();
  return row ? row.num : saveRef(env, u, info);
}

async function sendEmail(env, u, { to, subject, body, threadId, inReplyTo, references }) {
  const lines = [
    `To: ${to}`, `Subject: ${encodeHeader(subject)}`, "MIME-Version: 1.0",
    "Content-Type: text/plain; charset=UTF-8", "Content-Transfer-Encoding: base64",
  ];
  if (inReplyTo) lines.push(`In-Reply-To: ${inReplyTo}`, `References: ${references || inReplyTo}`);
  const raw = lines.join("\r\n") + "\r\n\r\n" + bytesToB64(new TextEncoder().encode(body)).replace(/.{76}/g, "$&\r\n");
  await gmail(env, u, "messages/send", { method: "POST", body: { raw: b64url(raw), ...(threadId ? { threadId } : {}) } });
}

async function saveNote(env, u, note) {
  if (!note) return "Type your note after the *, like: *call the bank";
  const label = await ensureLabel(env, u, "Gmail to Text/Notes");
  const raw = [`From: ${u.email}`, `To: ${u.email}`, `Subject: ${encodeHeader("Note: " + note.slice(0, 60))}`,
    `Date: ${new Date().toUTCString()}`, "MIME-Version: 1.0", "Content-Type: text/plain; charset=UTF-8",
    "Content-Transfer-Encoding: base64", "", bytesToB64(new TextEncoder().encode(note))].join("\r\n");
  await gmail(env, u, "messages?internalDateSource=dateHeader", { method: "POST", body: { raw: b64url(raw), labelIds: [label] } });
  return "Note saved.";
}

async function ensureLabel(env, u, name) {
  const { labels = [] } = await gmail(env, u, "labels");
  const found = labels.find(l => l.name === name);
  if (found) return found.id;
  return (await gmail(env, u, "labels", { method: "POST", body: { name } })).id;
}

// ---------------------------------------------------------------- AI (Gemini)

async function gemini(env, model, parts, maxTokens = 400) {
  const r = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-goog-api-key": env.GEMINI_API_KEY },
    body: JSON.stringify({ contents: [{ role: "user", parts }], generationConfig: { maxOutputTokens: maxTokens, temperature: 0.2 } }),
  });
  const d = await r.json();
  if (!r.ok) throw new Error("Gemini " + r.status + ": " + JSON.stringify(d).slice(0, 300));
  return ((d.candidates || [])[0]?.content?.parts || []).map(p => p.text || "").join("").trim();
}

const summarize = (env, info) => gemini(env, SUMMARY_MODEL, [{ text:
  `Summarize this email for a text message in 1-3 short plain sentences. Keep names, dates, times, amounts and any action needed. No preamble.\n\nFrom: ${info.fromName}\nSubject: ${info.subject}\n\n${info.body.slice(0, 12000)}` }]);

const aiToCommand = (env, msg) => gemini(env, COMMAND_MODEL, [{ text:
  `Turn the user's text into exactly one command from this list, or UNKNOWN. Output only the command.\n${HELP}\n\nUser text: ${msg}` }], 200);

async function transcribe(env, url, type) {
  const r = await fetch(url);
  if (!r.ok) throw new Error("media fetch " + r.status);
  const bytes = new Uint8Array(await r.arrayBuffer());
  return gemini(env, COMMAND_MODEL, [
    { inline_data: { mime_type: type.split(";")[0], data: bytesToB64(bytes) } },
    { text: "Write down exactly what is said in this voice note. Output only the words." },
  ], 400);
}

// ---------------------------------------------------------------- settings website

async function currentUser(req, env) {
  const email = await readSession(env, getCookie(req, "gt_session"));
  return email ? getUser(env, email) : null;
}

async function settingsPage(req, env, note = "") {
  const u = await currentUser(req, env);
  if (!u) return redirect("/login");
  const ok = u.refresh_token ? "Connected" : `Not connected - <a href="/login">sign in again</a>`;
  const phoneBlock = u.phone_verified
    ? `<p>Texts go to <b>${esc(u.phone)}</b>. Text <b>HELP</b> to <b>${esc(env.TELNYX_NUMBER || "")}</b> any time.</p>
       <form method="post" action="/test"><button>Send me a test text</button></form>`
    : u.phone && u.verify_code
      ? `<form method="post" action="/verify"><label>We texted a 6-digit code to ${esc(u.phone)}. Enter it here:
           <input name="code" inputmode="numeric" maxlength="6" required></label><button>Confirm</button></form>`
      : `<p>Add your phone number below to start getting texts.</p>`;
  return html(page("Your settings", `
    ${note ? `<p class="note">${esc(note)}</p>` : ""}
    <p>Gmail: <b>${esc(u.email)}</b> - ${ok}</p>
    ${phoneBlock}
    <form method="post" action="/settings" class="card">
      <label>Your mobile number <input name="phone" value="${esc(u.phone || "")}" placeholder="(555) 123-4567" required></label>
      <label><input type="checkbox" name="summaries" ${u.summaries ? "checked" : ""}> Send short AI summaries instead of full emails</label>
      <label><input type="checkbox" name="paused" ${u.paused ? "checked" : ""}> Pause texts for now</label>
      <label>Never text me emails from (one per line, addresses or domains)
        <textarea name="blocked" rows="4">${esc((u.blocked || "").split(/[\s,;]+/).filter(Boolean).join("\n"))}</textarea></label>
      <button>Save</button>
    </form>
    <details><summary>Text commands</summary><pre>${esc(HELP)}</pre></details>
    <form method="post" action="/logout"><button class="link">Sign out</button></form>
    <form method="post" action="/disconnect" onsubmit="return confirm('Remove Gmail to Text from your account and delete your settings?')">
      <button class="link danger">Disconnect and delete my data</button></form>`));
}

async function saveSettings(req, env) {
  const u = await currentUser(req, env);
  if (!u) return redirect("/login");
  const f = await req.formData();
  const phone = normalizePhone(f.get("phone"));
  if (!phone) return settingsPage(req, env, "That phone number doesn't look right. Use a 10-digit US number.");
  const fields = {
    summaries: f.get("summaries") ? 1 : 0, paused: f.get("paused") ? 1 : 0,
    blocked: String(f.get("blocked") || "").toLowerCase().split(/[\s,;]+/).filter(Boolean).join(", "),
  };
  let note = "Saved.";
  if (phone !== u.phone || !u.phone_verified) {
    const taken = await userByPhone(env, phone);
    if (taken && taken.email !== u.email) return settingsPage(req, env, "That number is already linked to another Gmail account.");
    const code = String(100000 + (crypto.getRandomValues(new Uint32Array(1))[0] % 900000));
    Object.assign(fields, { phone, phone_verified: 0, verify_code: code, verify_exp: Date.now() + 15 * 60 * 1000 });
    await setUser(env, u.email, fields);
    await sendSms(env, phone, `Your Gmail to Text code is ${code}`);
    note = "Saved. We texted you a code to confirm your number.";
  } else {
    await setUser(env, u.email, fields);
  }
  return settingsPage(req, env, note);
}

async function verifyPhone(req, env) {
  const u = await currentUser(req, env);
  if (!u) return redirect("/login");
  const code = String((await req.formData()).get("code") || "").trim();
  if (!u.verify_code || Date.now() > u.verify_exp) return settingsPage(req, env, "That code expired. Save your number again for a new one.");
  if (code !== u.verify_code) return settingsPage(req, env, "That code isn't right. Please try again.");
  const prof = await gmail(env, u, "profile");
  await setUser(env, u.email, { phone_verified: 1, verify_code: null, history_id: prof.historyId });
  await sendSms(env, u.phone, "Gmail to Text is on! New emails will be texted here. Text HELP for commands.");
  return settingsPage(req, env, "Your number is confirmed. You're all set.");
}

async function sendTest(req, env) {
  const u = await currentUser(req, env);
  if (!u || !u.phone_verified) return redirect("/settings");
  await sendSms(env, u.phone, "Test from Gmail to Text. Text HELP for commands.");
  return settingsPage(req, env, "Test text sent.");
}

async function disconnect(req, env) {
  const u = await currentUser(req, env);
  if (u) {
    if (u.refresh_token) await fetch("https://oauth2.googleapis.com/revoke?token=" + encodeURIComponent(u.refresh_token), { method: "POST" }).catch(() => {});
    await env.DB.batch(["users", "refs", "pending", "seen"].map(t =>
      env.DB.prepare(`DELETE FROM ${t} WHERE email = ?`).bind(u.email)));
  }
  return redirect("/", clearCookie());
}

// ---------------------------------------------------------------- pages

const STYLE = `body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:#1d2433;background:#f6f8fb;line-height:1.55}
.wrap{max-width:860px;margin:0 auto;padding:0 20px}header{background:linear-gradient(135deg,#1a73e8,#0b8f5a);color:#fff;padding:64px 0 72px;text-align:center}
h1{font-size:2.4rem;margin:0 0 12px}.sub{font-size:1.2rem;opacity:.95;max-width:620px;margin:0 auto 28px}
.btn{display:inline-block;background:#fff;color:#1a73e8;font-weight:700;padding:14px 28px;border-radius:999px;text-decoration:none;font-size:1.05rem;box-shadow:0 4px 14px rgba(0,0,0,.2)}
.btn.dark{background:#1a73e8;color:#fff}.free{margin-top:12px;font-size:.95rem;opacity:.9}section{padding:48px 0}h2{text-align:center;font-size:1.8rem;margin:0 0 28px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:18px}.card{background:#fff;border-radius:14px;padding:22px;box-shadow:0 2px 10px rgba(0,0,0,.06)}
.card b{display:block;font-size:1.1rem;margin-bottom:6px}.phone{max-width:340px;margin:0 auto;background:#fff;border-radius:24px;padding:18px;box-shadow:0 6px 24px rgba(0,0,0,.12)}
.msg{padding:10px 14px;border-radius:16px;margin:8px 0;max-width:85%;font-size:.95rem}.in{background:#e9edf3}.out{background:#1a73e8;color:#fff;margin-left:auto}
ol{max-width:560px;margin:0 auto;font-size:1.08rem}ol li{margin:10px 0}.cta{text-align:center;background:#fff}footer{text-align:center;padding:24px;color:#6b7280;font-size:.9rem}
footer a{color:#6b7280}.page{max-width:620px;margin:32px auto;padding:0 20px}.page h1{font-size:1.8rem}
form.card label{display:block;margin:12px 0}input:not([type=checkbox]),textarea{display:block;width:100%;box-sizing:border-box;padding:10px;font-size:1rem;border:1px solid #cbd2dc;border-radius:8px;margin-top:4px}
button{background:#1a73e8;color:#fff;border:0;border-radius:999px;padding:10px 22px;font-size:1rem;cursor:pointer;margin:8px 0}
button.link{background:none;color:#1a73e8;padding:4px 0}button.danger{color:#c5221f}.note{background:#e6f4ea;padding:10px 14px;border-radius:8px}pre{white-space:pre-wrap}`;

function page(title, body) {
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)} - Gmail to Text</title><style>${STYLE}</style></head><body><div class="page"><p><a href="/">Gmail to Text</a></p>
<h1>${esc(title)}</h1>${body}</div><footer><a href="/privacy">Privacy</a> · <a href="/terms">Terms</a></footer></body></html>`;
}

function landingPage(u) {
  const cta = u ? `<a class="btn" href="/settings">Open your settings</a>` : `<a class="btn" href="/login">Sign in with Google to start</a>`;
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Gmail to Text - your email, as text messages</title><style>${STYLE}</style></head><body>
<header><div class="wrap"><h1>Your Gmail, as text messages</h1>
<p class="sub">Gmail to Text sends every new email to your phone as a text. Text back, or send a voice note, to reply, forward, search or tidy your inbox. No app and no smartphone needed.</p>
${cta}<div class="free">Sign in with your Gmail account, add your phone number, and you're done.</div></div></header>
<section><div class="wrap"><h2>See how it works</h2><div class="phone">
<div class="msg in">#4 From Sarah: Thursday meeting. Can we move Thursday's meeting to 3pm?</div>
<div class="msg out">reply 4 sure, 3pm works</div><div class="msg in">Reply to sarah@mail.com: "sure, 3pm works" Send it? Text YES</div>
<div class="msg out">YES</div><div class="msg in">Sent.</div></div></div></section>
<section><div class="wrap"><h2>What you get</h2><div class="grid">
<div class="card"><b>Every email, by text</b>Read new emails as plain texts, or as short AI summaries.</div>
<div class="card"><b>Control Gmail by text</b>Reply, forward, write new emails, search, archive and mark read, just by texting.</div>
<div class="card"><b>Voice notes work too</b>Too busy to type? Send a voice note and it does what you said.</div>
<div class="card"><b>You stay in charge</b>Anything that sends an email is shown to you first and waits for your YES.</div>
<div class="card"><b>Your own rules</b>Block senders, pause texts and switch summaries on or off from your settings page.</div>
<div class="card"><b>Safe and private</b>Disconnect any time and your settings are deleted.</div></div></div></section>
<section><div class="wrap"><h2>Set up in minutes</h2><ol>
<li>Click <b>Sign in with Google</b> and allow Gmail access.</li><li>Enter your mobile number and the code we text you.</li>
<li>That's it. New emails start arriving as texts.</li></ol></div></section>
<section class="cta"><div class="wrap"><h2>Stay on top of your email from any phone</h2>${cta.replace('class="btn"', 'class="btn dark"')}</div></section>
<footer>Gmail to Text is an independent tool and is not made by Google. · <a href="/privacy">Privacy</a> · <a href="/terms">Terms</a></footer></body></html>`;
}

const privacyPage = () => page("Privacy policy", `
<p>Gmail to Text reads new emails in your Gmail inbox so it can text them to the phone number you give it, and it sends,
forwards, archives, labels or trashes emails only when you text a command (sending and trashing always wait for your YES).</p>
<p>We store your Gmail address, your phone number, a Google access token, your settings, and short references
(sender, subject and Gmail ID) to recent emails so text commands like "READ 3" work. We do not keep copies of your emails.</p>
<p>Email text may be passed to Google's Gemini AI to write summaries or understand voice notes, and to Telnyx to deliver texts.
We do not sell your data or use it for advertising. Gmail to Text's use of information received from Google APIs follows the
Google API Services User Data Policy, including the Limited Use requirements.</p>
<p>To remove everything, open your settings page and choose "Disconnect and delete my data". Text STOP to stop all texts.</p>`);

const termsPage = () => page("Terms", `<p>Gmail to Text is provided as is, without warranty. Message and data rates may apply.
Text STOP to stop texts and HELP for help. You are responsible for emails you choose to send with it.</p>`);

// ---------------------------------------------------------------- helpers

function html(body, status = 200) { return new Response(body, { status, headers: { "content-type": "text/html; charset=utf-8" } }); }
function text(body, status = 200) { return new Response(body, { status, headers: { "content-type": "text/plain; charset=utf-8" } }); }
function redirect(to, ...cookies) {
  const h = new Headers({ location: to });
  cookies.forEach(c => h.append("set-cookie", c));
  return new Response(null, { status: 302, headers: h });
}
function cookie(name, value, maxAge) { return `${name}=${value}; Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Lax`; }
const clearCookie = () => cookie("gt_session", "", 0);
function getCookie(req, name) {
  const m = (req.headers.get("cookie") || "").match(new RegExp("(?:^|; )" + name + "=([^;]*)"));
  return m ? m[1] : "";
}
function sameOrigin(req, url) {
  const o = req.headers.get("origin");
  return !o || o === url.origin;
}
function esc(s) { return String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])); }
function clip(s) { s = String(s); return s.length > MAX_TEXT ? s.slice(0, MAX_TEXT - 3) + "..." : s; }
function randomId() { return [...crypto.getRandomValues(new Uint8Array(16))].map(b => b.toString(16).padStart(2, "0")).join(""); }
function normalizePhone(p) {
  const d = String(p || "").replace(/\D/g, "");
  if (d.length === 10) return "+1" + d;
  if (d.length === 11 && d[0] === "1") return "+" + d;
  if (String(p || "").trim().startsWith("+") && d.length >= 11 && d.length <= 15) return "+" + d;
  return "";
}
function encodeHeader(s) { return /^[\x20-\x7e]*$/.test(s) ? s : "=?UTF-8?B?" + bytesToB64(new TextEncoder().encode(s)) + "?="; }
function bytesToB64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(bin);
}
function b64ToBytes(b64) { const bin = atob(b64.replace(/-/g, "+").replace(/_/g, "/")); return Uint8Array.from(bin, c => c.charCodeAt(0)); }
function b64url(str) { return bytesToB64(new TextEncoder().encode(str)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); }
function b64urlDecodeText(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  return new TextDecoder().decode(b64ToBytes(s));
}
async function postForm(url, data) {
  const r = await fetch(url, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams(data) });
  return r.json();
}
async function hmac(env, msg) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(env.SESSION_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(msg));
  return bytesToB64(new Uint8Array(sig)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
async function makeSession(env, email) {
  const body = b64url(JSON.stringify({ e: email, x: Date.now() + 30 * 86400000 }));
  return body + "." + await hmac(env, body);
}
async function readSession(env, val) {
  if (!val || !val.includes(".") || !env.SESSION_SECRET) return null;
  const [body, sig] = val.split(".");
  if (sig !== await hmac(env, body)) return null;
  const s = JSON.parse(b64urlDecodeText(body));
  return s.x > Date.now() ? s.e : null;
}

// exported for tests
export const _test = { normalizePhone, cleanBody, extractBody, parseMessage, runCommand, b64url, b64urlDecodeText, encodeHeader };
