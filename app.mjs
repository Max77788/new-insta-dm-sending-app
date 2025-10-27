// server.js
import express from "express";
import helmet from "helmet";
import cors from "cors";
import dotenv from "dotenv";
import rateLimit from "express-rate-limit";
import { MongoClient } from "mongodb";
import {
  IgApiClient,
  IgCheckpointError,
  IgLoginTwoFactorRequiredError,
} from "instagram-private-api";

dotenv.config();

/* ============ Env / Config ============ */
const PORT = process.env.PORT || 3000;
const MONGO_URI = process.env.MONGO_URI; // e.g. mongodb+srv://user:pass@cluster/db?retryWrites=true&w=majority
if (!MONGO_URI) {
  console.error("Missing MONGO_URI in env.");
  process.exit(1);
}
const IG_PROXY_URL = process.env.IG_PROXY_URL || ""; // optional
const DEVICE_SEED = process.env.IG_DEVICE_SEED || "stable-device-seed";
const DB_NAME = process.env.MONGO_DB || "insta_sessions";
const COLLECTION = process.env.MONGO_COLLECTION || "sessions";

/* ============ Mongo Setup ============ */
const mongo = new MongoClient(MONGO_URI, { ignoreUndefined: true });
await mongo.connect();
const db = mongo.db(DB_NAME);
const sessionsCol = db.collection(COLLECTION);

// Ensure unique session per username
await sessionsCol.createIndex({ username: 1 }, { unique: true });

/* ============ Helpers ============ */
async function getSavedState(username) {
  const doc = await sessionsCol.findOne({ username });
  return doc?.state || null;
}

async function saveState(username, state) {
  // strip constants (instagram-private-api requirement)
  const copy = { ...state };
  delete copy.constants;

  await sessionsCol.updateOne(
    { username },
    { $set: { username, state: copy, updatedAt: new Date() } },
    { upsert: true }
  );
}

async function ensureIgClient({ fromUsername, password }) {
  const ig = new IgApiClient();
  ig.state.generateDevice(DEVICE_SEED || fromUsername);
  if (IG_PROXY_URL) ig.state.proxyUrl = IG_PROXY_URL;

  // Try restore first
  const saved = await getSavedState(fromUsername);
  if (saved) {
    try {
      await ig.state.deserialize(saved);
      await ig.account.currentUser(); // verify session
      return { ig, restored: true };
    } catch {
      // fall through to login with password
    }
  }

  // Need password to create fresh session
  if (!password) {
    const err = new Error(
      "No valid session found. Provide password in X-Insta-Acc-Account header."
    );
    err.code = "NO_PASSWORD";
    throw err;
  }

  // Fresh login
  try {
    await ig.simulate.preLoginFlow();
    const user = await ig.account.login(fromUsername, password);
    // Persist new state
    const state = await ig.state.serialize();
    await saveState(fromUsername, state);
    return { ig, restored: false, user };
  } catch (e) {
    if (e instanceof IgLoginTwoFactorRequiredError) {
      const err = new Error(
        "Two-factor required. This endpoint does not handle 2FA codes."
      );
      err.code = "NEEDS_2FA";
      throw err;
    }
    if (e instanceof IgCheckpointError) {
      const err = new Error(
        "Checkpoint required. Please resolve challenge on the account."
      );
      err.code = "CHECKPOINT";
      throw err;
    }
    e.code = e.code || "LOGIN_FAILED";
    throw e;
  }
}

async function resolveUserIdByUsername(ig, username) {
  const res = await ig.user.search(username);
  const users = res.users || res; // handle both API response shapes
  const exact = users.find(
    (u) => u.username?.toLowerCase() === username.toLowerCase()
  );
  if (!exact) return null;
  return exact.pk?.toString();
}

async function sendDm(ig, userId, text) {
  const thread = ig.entity.directThread([userId]);
  return thread.broadcastText(text);
}

/* ============ Express App ============ */
const app = express();
app.use(helmet());
app.use(cors({ origin: "*", methods: ["POST", "GET"] }));
app.use(express.json({ limit: "100kb" }));
app.use(rateLimit({ windowMs: 60_000, max: 60 }));

app.get("/health", (_req, res) =>
  res.json({ ok: true, time: new Date().toISOString() })
);

/**
 * POST /dm
 * Headers:
 *   X-Insta-Acc-Account: <password for from_username>
 * Body (JSON):
 *   {
 *     "from_username": "sender_username",
 *     "to_username": "recipient_username",
 *     "message": "text to send"
 *   }
 */
app.post("/dm", async (req, res) => {
  try {
    const { from_username, to_username, message } = req.body || {};
    const password = req.header("X-Insta-Acc-Account");

    // Basic validation
    if (
      !from_username ||
      !to_username ||
      typeof message !== "string" ||
      message.trim().length === 0
    ) {
      return res.status(400).json({
        ok: false,
        error:
          'Provide "from_username", "to_username", and non-empty "message".',
      });
    }

    // Get client (restore session or login with password if needed)
    let ig, restored;
    try {
      const out = await ensureIgClient({
        fromUsername: from_username,
        password,
      });
      ig = out.ig;
      restored = out.restored;
    } catch (e) {
      if (e.code === "NO_PASSWORD") {
        return res.status(401).json({
          ok: false,
          error:
            "No valid session and no password provided in X-Insta-Acc-Account.",
        });
      }
      if (e.code === "NEEDS_2FA" || e.code === "CHECKPOINT") {
        return res.status(403).json({ ok: false, error: e.message });
      }
      return res.status(400).json({ ok: false, error: e.message || String(e) });
    }

    // Resolve recipient
    const toId = await resolveUserIdByUsername(ig, to_username);
    if (!toId) {
      return res.status(404).json({
        ok: false,
        error: `User "${to_username}" not found.`,
      });
    }

    // Send DM
    await sendDm(ig, toId, message);

    // After any action, refresh and persist state (keeps cookies fresh)
    const state = await ig.state.serialize();
    await saveState(from_username, state);

    return res.json({
      ok: true,
      message: "DM sent",
      usedSession: restored ? "restored" : "new_login",
      to_username,
    });
  } catch (err) {
    return res
      .status(500)
      .json({ ok: false, error: err?.message || "Internal error" });
  }
});

const server = app.listen(PORT, () => {
  console.log(`API listening on http://localhost:${PORT}`);
});

/* ============ Graceful shutdown ============ */
function shutdown(sig) {
  console.log(`${sig} received. Closing...`);
  server.close(async () => {
    try {
      await mongo.close();
    } finally {
      process.exit(0);
    }
  });
}
process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));