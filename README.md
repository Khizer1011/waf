# WAF ONNX Detection Server

Express API that classifies a payload as **benign / sqli / xss / lfi** using the ONNX CNN model(s) in `models/`.

## Run
```bash
npm install            # if onnxruntime-node's GPU download fails: ONNXRUNTIME_NODE_INSTALL_CUDA=skip npm install
npm start              # PORT=3000, THRESHOLD=0.5 (env vars)
npm test               # smoke test against a running server
```
Drop additional `.onnx` files with the same I/O contract into `models/`; they are loaded automatically and their probabilities are averaged.

## API
`POST /detect`  `{"payload": "' OR 1=1--"}` (or a raw `text/plain` body)
```json
{ "malicious": true, "label": "sqli", "confidence": 0.88, "maliciousScore": 0.88,
  "probabilities": {"benign":0.12,"sqli":0.88,"xss":0,"lfi":0}, "models":[...] }
```
`POST /detect/batch` `{"payloads": ["...", "..."]}` (max 100) · `GET /health`

## How it works
1. **Tokenize** (`src/tokenizer.js`): char-level -> `int64[200]`; `0=PAD, 1=UNK, 2..96 = ASCII 32..126`.
2. **Embed + classify** (inside the ONNX graph): `Gather` over a 97x32 embedding table -> 4 parallel Conv1D (k=3,4,5,7) + max-pool -> dense trunk -> detection head (sigmoid) x attack-type head (softmax).
3. Output `probs = [benign, sqli, xss, lfi]`.
4. Extras: the raw and URL-decoded payload are both scored (higher attack score wins); payloads over 200 chars are scored in overlapping windows.

## Evaluate on Morzeux/HttpParamsDataset
Download a CSV split from the dataset page into `data/`, then:
```bash
node scripts/evaluate.js data/payload_test.csv 5000
```
Prints binary metrics and a confusion matrix (`path-traversal` -> `lfi`; `cmdi` is scored as malicious-only since the model has no CMDi class).
