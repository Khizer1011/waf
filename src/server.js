"use strict";
const path = require("path");
const express = require("express");
const { Detector } = require("./detector");
const cors = require("cors");

const PORT = process.env.PORT || 3000;
const THRESHOLD = parseFloat(process.env.THRESHOLD || "0.5");
const MAX_BATCH = 100;
const MAX_HISTORY = 500;

// In-memory store for the /results endpoint (newest first)
const history = [];
const totals = { requests: 0, malicious: 0, benign: 0 };

const corsOptions = {
  methods: ["POST", "GET"],
  origin: ["http://127.0.0.1:5500", "http://localhost:5500"],
  optionsSuccessStatus: 200,
};

// Adjust this to match whatever fields detector.detect() returns
function isMalicious(result) {
  return Boolean(
    result.malicious ?? result.is_malicious ?? result.label === "malicious",
  );
}

function record(payload, result) {
  history.unshift({ payload, ...result, time: new Date().toISOString() });
  if (history.length > MAX_HISTORY) history.pop();
  totals.requests++;
  if (isMalicious(result)) totals.malicious++;
  else totals.benign++;
}

async function main() {
  const detector = new Detector(
    path.join(__dirname, "..", "models"),
    THRESHOLD,
  );
  const loaded = await detector.load();
  console.log("Loaded models:", loaded.join(", "));

  const app = express();

  app.use(cors(corsOptions));
  app.use(express.json({ limit: "256kb" }));
  app.use(express.urlencoded({ extended: true }));
  app.use(express.text({ type: "text/plain", limit: "256kb" }));

  app.get("/health", (_req, res) =>
    res.json({ status: "ok", models: loaded, threshold: THRESHOLD }),
  );

  // POST /detect   {"payload": "<string>"}   (or raw text/plain body)
  app.post("/detect", async (req, res) => {
    const payload = typeof req.body === "string" ? req.body : req.body?.payload;
    if (typeof payload !== "string" || payload.length === 0)
      return res
        .status(400)
        .json({ error: 'Provide a non-empty string "payload".' });
    try {
      const result = await detector.detect(payload);
      record(payload, result);
      res.json({ payload, ...result });
    } catch (e) {
      console.error(e);
      res.status(500).json({ error: "Inference failed" });
    }
  });

  // POST /detect/batch   {"payloads": ["...", "..."]}
  app.post("/detect/batch", async (req, res) => {
    const payloads = req.body?.payloads;
    if (
      !Array.isArray(payloads) ||
      !payloads.length ||
      payloads.length > MAX_BATCH ||
      !payloads.every((p) => typeof p === "string")
    )
      return res.status(400).json({
        error: `"payloads" must be an array of 1-${MAX_BATCH} strings.`,
      });
    try {
      const results = [];
      for (const p of payloads) {
        const result = await detector.detect(p);
        record(p, result);
        results.push({ payload: p, ...result });
      }
      res.json({ results });
    } catch (e) {
      console.error(e);
      res.status(500).json({ error: "Inference failed" });
    }
  });

  // GET /results?limit=50
  app.get("/results", (req, res) => {
    const limit = Math.min(
      Math.max(parseInt(req.query.limit, 10) || 50, 1),
      MAX_HISTORY,
    );
    res.json({ totals, results: history.slice(0, limit) });
  });

  // Error handler: must be registered AFTER all routes, and only once
  app.use((err, _req, res, _next) => {
    console.error(err);
    if (err.type === "entity.parse.failed" || err.status === 400) {
      return res.status(400).json({ error: "Bad request body" });
    }
    res.status(500).json({ error: "Internal server error" });
  });

  app.listen(PORT, () =>
    console.log(`WAF detector listening on http://localhost:${PORT}`),
  );
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
