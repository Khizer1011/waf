"use strict";
/**
 * Evaluate the models on Morzeux/HttpParamsDataset.
 *
 *   1. Download a split from https://huggingface.co/datasets/Morzeux/HttpParamsDataset
 *      (e.g. payload_full.csv, payload_test.csv) into ./data/
 *   2. node scripts/evaluate.js data/payload_test.csv [maxRows]
 *
 * Expected CSV columns: payload, attack_type  (norm | mal)
 * `cmdi` has no matching class in the model, so it is only scored on the
 * binary benign-vs-malicious metric.
 */
const fs = require("fs");
const path = require("path");
const { Detector, LABELS } = require("../src/detector");

const TYPE_MAP = {
  norm: "benign",
  sqli: "malicious",
  xss: "malicious",
  "path-traversal": "malicious",
  cmdi: "malicious",
};

// Minimal RFC-4180 CSV parser (handles quoted fields, embedded commas/newlines).
function parseCSV(text) {
  const rows = [];
  let row = [],
    f = "",
    q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) {
      if (c === '"') {
        if (text[i + 1] === '"') {
          f += '"';
          i++;
        } else q = false;
      } else f += c;
    } else if (c === '"') q = true;
    else if (c === ",") {
      row.push(f);
      f = "";
    } else if (c === "\n") {
      row.push(f);
      rows.push(row);
      row = [];
      f = "";
    } else if (c !== "\r") f += c;
  }
  if (f || row.length) {
    row.push(f);
    rows.push(row);
  }
  return rows;
}

(async () => {
  const file = process.argv[2];
  const max = parseInt(process.argv[3] || "5000", 10);
  if (!file) {
    console.error("usage: node scripts/evaluate.js <csv> [maxRows]");
    process.exit(1);
  }

  const [header, ...rows] = parseCSV(fs.readFileSync(file, "utf8"));
  const iP = header.indexOf("payload"),
    iA = header.indexOf("attack_type");
  if (iP < 0 || iA < 0)
    throw new Error(
      `CSV needs "payload" and "attack_type" columns, found: ${header}`,
    );

  const detector = new Detector(path.join(__dirname, "..", "models"));
  await detector.load();

  const labels = LABELS;
  const conf = Object.fromEntries(
    labels.map((a) => [a, Object.fromEntries(LABELS.map((b) => [b, 0]))]),
  );
  let tp = 0,
    fp = 0,
    tn = 0,
    fn = 0,
    n = 0;

  for (const r of rows.slice(0, max)) {
    if (!r[iP] || !(r[iA] in TYPE_MAP)) continue;
    const truth = TYPE_MAP[r[iA]];
    const res = await detector.detect(r[iP]);
    conf[truth][res.label]++;
    const isAttack = truth !== "benign";
    if (isAttack && res.malicious) tp++;
    else if (isAttack) fn++;
    else if (res.malicious) fp++;
    else tn++;
    if (++n % 1000 === 0) console.log(`...${n}`);
  }

  const prec = tp / (tp + fp || 1),
    rec = tp / (tp + fn || 1);
  console.log(`\nSamples: ${n}`);
  console.log(
    `Binary  accuracy=${((tp + tn) / n).toFixed(4)} precision=${prec.toFixed(4)} recall=${rec.toFixed(4)} f1=${((2 * prec * rec) / (prec + rec || 1)).toFixed(4)}`,
  );
  console.log("\nConfusion (rows=truth, cols=predicted):");
  console.table(conf);
})();
