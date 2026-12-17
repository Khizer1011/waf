"use strict";
const fs = require("fs");
const path = require("path");
const ort = require("onnxruntime-node");
const { encode, windows, MAX_LEN } = require("./tokenizer");

const LABELS = ["benign", "malicious"];

class Detector {
  constructor(modelsDir, threshold = 0.6) {
    this.modelsDir = modelsDir;
    this.threshold = threshold;
    this.models = []; // { name, session }
  }

  async load() {
    const files = fs
      .readdirSync(this.modelsDir)
      .filter((f) => f.endsWith(".onnx"));
    console.log(files);
    if (!files.length)
      throw new Error(`No .onnx files found in ${this.modelsDir}`);
    for (const f of files) {
      const session = await ort.InferenceSession.create(
        path.join(this.modelsDir, f),
      );
      this.models.push({ name: f, session });
    }
    return this.models.map((m) => m.name);
  }

  /** Run one model on a list of strings -> array of 4-prob arrays. */
  async _run({ session }, texts) {
    const batch = texts.length;
    const data = new BigInt64Array(batch * MAX_LEN);
    texts.forEach((t, i) => data.set(encode(t), i * MAX_LEN));
    const out = await session.run({
      input_ids: new ort.Tensor("int64", data, [batch, MAX_LEN]),
    });
    const probs = out.probs.data;
    return texts.map((_, i) => Array.from(probs.slice(i * 4, i * 4 + 4)));
  }

  /**
   * Score one payload. Variants (raw + URL-decoded) and long-payload windows are
   * all scored; the variant/window with the highest attack probability wins.
   */
  async _scoreModel(model, payload) {
    const variants = new Set([payload]);
    try {
      const d = decodeURIComponent(payload.replace(/\+/g, " "));
      if (d !== payload) variants.add(d);
    } catch (_) {
      /* malformed % sequence: keep raw only */
    }

    const texts = [...variants].flatMap((v) => windows(v));
    const rows = await this._run(model, texts);
    let best = rows[0];
    for (const r of rows) if (1 - r[0] > 1 - best[0]) best = r;
    return best;
  }

  async detect(payload) {
    if (typeof payload !== "string")
      throw new TypeError("payload must be a string");
    const perModel = [];
    for (const m of this.models)
      perModel.push({
        model: m.name,
        probs: await this._scoreModel(m, payload),
      });

    // Ensemble = mean of probabilities across loaded models
    const avg = [0, 0, 0, 0].map(
      (_, k) => perModel.reduce((s, r) => s + r.probs[k], 0) / perModel.length,
    );

    // malicious = sqli + xss + lfi = 1 - benign
    const maliciousScore = avg[1] + avg[2] + avg[3];
    const malicious = maliciousScore >= this.threshold;

    const toBinary = (p) => ({
      benign: +p[0].toFixed(4),
      malicious: +(p[1] + p[2] + p[3]).toFixed(4),
    });

    return {
      malicious,
      label: malicious ? "malicious" : "benign",
      confidence: +(malicious ? maliciousScore : avg[0]).toFixed(4),
      probabilities: toBinary(avg),
      models: perModel.map((r) => ({
        model: r.model,
        probabilities: toBinary(r.probs),
      })),
    };
  }
}

module.exports = { Detector, LABELS };
