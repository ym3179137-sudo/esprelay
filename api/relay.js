import crypto from "crypto";
import admin from "firebase-admin";

const KEYS = ["relay1", "relay2", "relay3", "relay4", "relay5", "relay6", "relay7", "relay8", "relay9"];
const CHANNELS = [1, 2, 3, 4, 5, 6, 7, 8, 9];
const MAX_FAILS = 5;
const LOCK_MS = 15 * 60 * 1000;
const SESSION_MS = 12 * 60 * 60 * 1000;

function env(name) {
    const v = process.env[name];
    if (!v) throw new Error(`${name} is not set in Vercel settings.`);
    return v;
}

// ---------- Firebase (service account) ----------
let firebaseApp = null;
function db() {
    if (!firebaseApp) {
        const sa = JSON.parse(env("FIREBASE_SERVICE_ACCOUNT"));
        firebaseApp = admin.apps.length
            ? admin.app()
            : admin.initializeApp({
                credential: admin.credential.cert(sa),
                databaseURL: env("FIREBASE_DB_URL"),
            });
    }
    return firebaseApp.database();
}
const permissions = user.role === "admin" ? Object.fromEntries(CHANNELS.map((c) => [c, true])) : user.permissions || defaultPerms();

async function fb(path, method = "GET", body) {
    const ref = db().ref(path);
    if (method === "GET") return (await ref.get()).val();
    if (method === "PUT") return ref.set(body);
    if (method === "PATCH") return ref.update(body);
    if (method === "DELETE") return ref.remove();
    if (method === "POST") return ref.push(body);
    throw new Error("Unknown method " + method);
}

async function recentLogs() {
    return (await db().ref("logs").limitToLast(50).get()).val() || {};
}

// ---------- Passwords, sessions, helpers ----------
function hashPassword(password, salt = crypto.randomBytes(16).toString("hex")) {
    const hash = crypto.pbkdf2Sync(password, salt, 100000, 32, "sha256").toString("hex");
    return { salt, hash };
}

function passwordMatches(password, salt, hash) {
    const test = Buffer.from(hashPassword(password, salt).hash, "hex");
    const stored = Buffer.from(hash, "hex");
    return test.length === stored.length && crypto.timingSafeEqual(test, stored);
}

function sign(data) {
    return crypto.createHmac("sha256", env("SESSION_SECRET")).update(data).digest("hex");
}

function makeToken(username) {
    const data = `${username}|${Date.now() + SESSION_MS}`;
    return Buffer.from(data).toString("base64url") + "." + sign(data);
}

function userFromToken(token) {
    if (!token || !token.includes(".")) return null;
    const [b64, sig] = token.split(".");
    const data = Buffer.from(b64, "base64url").toString();
    const expected = sign(data);
    if (sig.length !== expected.length) return null;
    if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
    const [username, exp] = data.split("|");
    if (Date.now() > Number(exp)) return null;
    return username;
}

async function currentUser(req) {
    const token = (req.headers.authorization || "").replace(/^Bearer /, "").trim();
    const name = userFromToken(token);
    if (!name) return null;
    const u = await fb(`users/${name}`);
    if (!u || !u.approved) return null;
    return { name, ...u };
}

function clientIp(req) {
    return (req.headers["x-forwarded-for"] || "").split(",")[0].trim() || "unknown";
}

async function audit(who, action, detail, req) {
    await fb("logs", "POST", {
        who,
        action,
        detail: detail || "",
        ip: clientIp(req),
        at: new Date().toISOString(),
    });
}

function defaultPerms() {
    const p = {};
    for (const c of CHANNELS) p[c] = false;
    return p;
}

function cleanPerms(input) {
    const p = {};
    for (const c of CHANNELS) p[c] = !!(input && input[c] === true);
    return p;
}

function publicUser(name, u) {
    return { username: name, role: u.role, approved: !!u.approved, permissions: u.permissions || defaultPerms() };
}

async function getStates() {
    const locked = (await fb("system/locked")) === true;
    const states = [];
    for (const k of KEYS) {
        const v = await fb(`relays/${k}`);
        states.push(locked ? "OFF" : v || "OFF");
    }
    return { locked, states };
}

// ---------- AI (advice only) ----------
async function askAI(prompt) {
    if (process.env.GEMINI_API_KEY) {
        const model = process.env.GEMINI_MODEL || "gemini-2.5-flash";
        const r = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent`, {
            method: "POST",
            headers: { "Content-Type": "application/json", "x-goog-api-key": process.env.GEMINI_API_KEY },
            body: JSON.stringify({ contents: [{ parts: [{ text: prompt }] }] }),
        });
        if (r.ok) {
            const d = await r.json();
            const text = d?.candidates?.[0]?.content?.parts?.[0]?.text;
            if (text) return { source: "Gemini", text };
        }
    }
    if (process.env.OPENROUTER_API_KEY) {
        const r = await fetch("https://openrouter.ai/api/v1/chat/completions", {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                Authorization: "Bearer " + process.env.OPENROUTER_API_KEY,
            },
            body: JSON.stringify({
                model: process.env.OPENROUTER_MODEL || "openrouter/auto",
                messages: [{ role: "user", content: prompt }],
            }),
        });
        if (r.ok) {
            const d = await r.json();
            const text = d?.choices?.[0]?.message?.content;
            if (text) return { source: "OpenRouter", text };
        }
    }
    throw new Error("No AI answered. Check GEMINI_API_KEY and OPENROUTER_API_KEY in Vercel.");
}

// ---------- Request handling ----------
export default async function handler(req, res) {
    try {
        if (req.method === "GET") return await handleGet(req, res);
        if (req.method === "POST") return await handlePost(req, res);
        return res.status(405).send("Method not allowed");
    } catch (err) {
        console.error("relay error:", err);
        return res.status(500).send(err.message);
    }
}

async function handleGet(req, res) {
    const q = req.query || {};

    if (q.check) {
        return res.status(200).json({
            firebase_url_set: !!process.env.FIREBASE_DB_URL,
            firebase_service_account_set: !!process.env.FIREBASE_SERVICE_ACCOUNT,
            relay_token_set: !!process.env.RELAY_TOKEN,
            session_secret_set: !!process.env.SESSION_SECRET,
            lockdown_password_set: !!process.env.LOCKDOWN_PASSWORD,
            gemini_key_set: !!process.env.GEMINI_API_KEY,
            openrouter_key_set: !!process.env.OPENROUTER_API_KEY,
        });
    }

    // ESP32 device: plain text "ON,OFF,ON,OFF"
    if (q.device) {
        if (!process.env.RELAY_TOKEN || (req.headers["x-device-token"] || "").trim() !== process.env.RELAY_TOKEN.trim()) {
            return res.status(401).send("Bad device token");
        }
        const { states } = await getStates();
        return res.status(200).send(states.join(","));
    }

    const user = await currentUser(req);
    if (!user) return res.status(401).send("Log in first");
    const { locked, states } = await getStates();
    const permissions = user.role === "admin" ? { 1: true, 2: true, 3: true, 4: true } : user.permissions || defaultPerms();
    return res.status(200).json({ username: user.name, role: user.role, locked, states, permissions });
}

async function handlePost(req, res) {
    const body = typeof req.body === "string" ? JSON.parse(req.body) : req.body || {};
    const action = body.action;

    if (action === "register") return register(body, req, res);
    if (action === "login") return login(body, req, res);

    const user = await currentUser(req);
    if (!user) return res.status(401).send("Log in first. New accounts need admin approval.");
    const isAdmin = user.role === "admin";

    if (action === "setRelay") return setRelay(user, isAdmin, body, req, res);

    if (!isAdmin) {
        await audit(user.name, "denied", action, req);
        return res.status(403).send("Admins only.");
    }

    switch (action) {
        case "lockdown": {
            await fb("system/locked", "PUT", true);
            for (const k of KEYS) await fb(`relays/${k}`, "PUT", "OFF");
            await audit(user.name, "lockdown", "all relays OFF", req);
            return res.status(200).send("LOCKED");
        }

        case "unlock": {
            if (body.password !== env("LOCKDOWN_PASSWORD")) {
                await audit(user.name, "unlock_failed", "wrong password", req);
                return res.status(403).send("Wrong unlock password");
            }
            await fb("system/locked", "PUT", false);
            await audit(user.name, "unlock", "relays still OFF", req);
            return res.status(200).send("UNLOCKED");
        }

        case "listUsers": {
            const all = (await fb("users")) || {};
            return res.status(200).json(Object.entries(all).map(([n, u]) => publicUser(n, u)));
        }

        case "approve":
        case "setPermissions": {
            const target = String(body.username || "");
            const t = target ? await fb(`users/${target}`) : null;
            if (!t) return res.status(404).send("User not found");
            if (t.role === "admin") return res.status(400).send("Admin always has full access");
            const patch = { permissions: cleanPerms(body.permissions) };
            if (action === "approve") patch.approved = true;
            await fb(`users/${target}`, "PATCH", patch);
            await audit(user.name, action, `${target} ${JSON.stringify(patch.permissions)}`, req);
            return res.status(200).send("Saved");
        }

        case "deny": {
            const target = String(body.username || "");
            const t = target ? await fb(`users/${target}`) : null;
            if (!t) return res.status(404).send("User not found");
            if (t.role === "admin") return res.status(400).send("Cannot delete the admin");
            await fb(`users/${target}`, "DELETE");
            await audit(user.name, "deny", target, req);
            return res.status(200).send("Removed");
        }

        case "logs": {
            const logs = await recentLogs();
            const lines = Object.values(logs).map((e) => `${e.at} | ${e.who} | ${e.action} | ${e.detail} | ${e.ip}`);
            return res.status(200).json(lines.reverse());
        }

        case "aiReview": {
            const logs = await recentLogs();
            const lines = Object.values(logs).map((e) => `${e.at} | ${e.who} | ${e.action} | ${e.detail} | ${e.ip}`).join("\n");
            const prompt =
                "You are a security advisor for a home relay control website. Read these logs and list suspicious " +
                "patterns such as repeated failed logins, unknown usernames, unusual IP addresses, or denied attempts. " +
                "Give short warnings only. Do not claim to take any action. The admin decides everything.\n\nLOGS:\n" +
                (lines || "(no logs yet)");
            const ai = await askAI(prompt);
            await fb("alerts", "POST", { at: new Date().toISOString(), source: ai.source, text: ai.text });
            await audit(user.name, "ai_review", ai.source, req);
            return res.status(200).json({ source: ai.source, text: ai.text });
        }

        default:
            return res.status(400).send("Unknown action");
    }
}

async function register(body, req, res) {
    const username = String(body.username || "").trim();
    const password = String(body.password || "");
    if (!/^[a-zA-Z0-9_]{3,20}$/.test(username)) {
        return res.status(400).send("Username: 3 to 20 letters, numbers, or _");
    }
    if (password.length < 8) return res.status(400).send("Password must be at least 8 characters");

    const existing = await fb(`users/${username}`);
    if (existing) return res.status(409).send("That username is taken");

    const users = await fb("users");
    const isFirst = !users || Object.keys(users).length === 0;
    const { salt, hash } = hashPassword(password);

    await fb(`users/${username}`, "PUT", {
        salt,
        hash,
        role: isFirst ? "admin" : "user",
        approved: isFirst,
        permissions: defaultPerms(),
        failCount: 0,
        lockUntil: 0,
        createdAt: new Date().toISOString(),
    });
    await audit(username, "register", isFirst ? "first account, admin" : "waiting for approval", req);
    return res.status(200).send(
        isFirst ? "Admin account created. You can log in now." : "Account requested. An admin must approve it."
    );
}

async function login(body, req, res) {
    const username = String(body.username || "").trim();
    const password = String(body.password || "");
    const u = username ? await fb(`users/${username}`) : null;
    if (!u) return res.status(401).send("Wrong username or password");

    if (u.lockUntil && Date.now() < u.lockUntil) {
        await audit(username, "login_blocked", "too many failures", req);
        return res.status(429).send("Too many failed tries. Wait 15 minutes.");
    }

    if (!passwordMatches(password, u.salt, u.hash)) {
        const fails = (u.failCount || 0) + 1;
        await fb(`users/${username}`, "PATCH", {
            failCount: fails,
            lockUntil: fails >= MAX_FAILS ? Date.now() + LOCK_MS : 0,
        });
        await audit(username, "login_failed", `attempt ${fails}`, req);
        return res.status(401).send("Wrong username or password");
    }

    if (!u.approved) return res.status(403).send("Waiting for admin approval");

    await fb(`users/${username}`, "PATCH", { failCount: 0, lockUntil: 0 });
    await audit(username, "login", u.role, req);
    return res.status(200).json({ token: makeToken(username), role: u.role });
}

async function setRelay(user, isAdmin, body, req, res) {
    const channel = Number(body.channel);
    const state = body.state;
    if (!CHANNELS.includes(channel) || !["ON", "OFF"].includes(state)) {
        return res.status(400).send("Bad channel or state");
    }
    const locked = (await fb("system/locked")) === true;
    if (locked) return res.status(423).send("Locked down. Only the admin can unlock.");

    const allowed = isAdmin || (user.permissions && user.permissions[channel] === true);
    if (!allowed) {
        await audit(user.name, "denied", `channel ${channel} ${state}`, req);
        return res.status(403).send("You do not have access to this channel.");
    }

    await fb(`relays/${KEYS[channel - 1]}`, "PUT", state);
    await audit(user.name, "set", `channel ${channel} ${state}`, req);
    return res.status(200).send("OK");
}