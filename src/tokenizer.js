'use strict';
/**
 * Character-level tokenizer matching the ONNX model's input contract.
 *
 *   input_ids : int64 [batch, 200]
 *   vocab     : 97  ->  0 = PAD, 1 = UNK, 2..96 = printable ASCII (chr 32..126)
 *
 * The *vector embedding* step (97 x 32 lookup table) is the first layer inside
 * the ONNX graph (`m.emb.weight` -> Gather), so the model converts these ids
 * into 32-dimensional embeddings itself. This module only produces the ids.
 */
const MAX_LEN = 200;
const PAD = 0;
const UNK = 1;
const OFFSET = 2 - 32; // chr(32) -> 2

function encode(text, maxLen = MAX_LEN) {
  const ids = new BigInt64Array(maxLen).fill(BigInt(PAD));
  const n = Math.min(text.length, maxLen);
  for (let i = 0; i < n; i++) {
    const c = text.charCodeAt(i);
    ids[i] = BigInt(c >= 32 && c <= 126 ? c + OFFSET : UNK);
  }
  return ids;
}

/** Split long payloads into overlapping windows so nothing past char 200 is ignored. */
function windows(text, maxLen = MAX_LEN, stride = 100) {
  if (text.length <= maxLen) return [text];
  const out = [];
  for (let s = 0; s < text.length; s += stride) {
    out.push(text.slice(s, s + maxLen));
    if (s + maxLen >= text.length) break;
  }
  return out;
}

module.exports = { encode, windows, MAX_LEN, PAD, UNK };
