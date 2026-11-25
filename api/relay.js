import { Redis } from "@upstash/redis";

const KEYS = ["relay1", "relay2", "relay3", "relay4"];

function getDb() {
    const url = process.env.UPSTASH_REDIS_REST_URL || process.env.KV_REST_API_URL;
    const token = process.env.UPSTASH_REDIS_REST_TOKEN || process.env.KV_REST_API_TOKEN;
    if (!url || !token) {
        throw new Error("Database not connected. Add Upstash Redis in Vercel Storage, then redeploy.");
    }
    return new Redis({ url, token });
}

export default async function handler(req, res) {
    try {
        // Health check: open /api/relay?check=1 in your browser
        if (req.method === "GET" && req.query && req.query.check) {
            return res.status(200).json({
                database_url_set: !!(process.env.UPSTASH_REDIS_REST_URL || process.env.KV_REST_API_URL),
                database_token_set: !!(process.env.UPSTASH_REDIS_REST_TOKEN || process.env.KV_REST_API_TOKEN),
                relay_token_set: !!process.env.RELAY_TOKEN,
            });
        }

        const db = getDb();

        if (req.method === "POST") {
            if (!process.env.RELAY_TOKEN) {
                return res.status(500).send("RELAY_TOKEN is not set in Vercel settings.");
            }
            if ((req.headers.authorization || "").trim() !== process.env.RELAY_TOKEN) {
                return res.status(401).send("Wrong token");
            }
            const body = typeof req.body === "string" ? JSON.parse(req.body) : req.body || {};
            const channel = Number(body.channel);
            const state = body.state;
            if (![1, 2, 3, 4].includes(channel) || !["ON", "OFF"].includes(state)) {
                return res.status(400).send("Bad channel or state");
            }
            await db.set(KEYS[channel - 1], state);
        }

        const states = [];
        for (const key of KEYS) {
            states.push((await db.get(key)) || "OFF");
        }
        return res.status(200).send(states.join(","));
    } catch (err) {
        console.error("relay error:", err);
        return res.status(500).send(err.message);
    }
}