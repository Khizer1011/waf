"use strict";
// Usage: start the server (npm start) then run: npm test
const BASE = process.env.BASE_URL || "http://localhost:3000";
const cases = [
  ["' OR '1'='1' --", "malicious"],
  ["1' UNION SELECT username,password FROM users--", "malicious"],
  ["../../../../etc/passwd", "malicious"],
  ["%2e%2e%2f%2e%2e%2fetc%2fpasswd", "malicious"],
  ["<script>alert(1)</script>", "malicious"],
  ["<img src=x onerror=alert(document.cookie)>", "malicious"],
];
(async () => {
  let ok = 0;
  for (const [payload, expected] of cases) {
    const r = await (
      await fetch(`${BASE}/detect`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ payload }),
      })
    ).json();
    const pass = r.label === expected;
    ok += pass;
    console.log(
      `${pass ? "PASS" : "FAIL"}  expected=${expected.padEnd(6)} got=${r.label.padEnd(6)} conf=${r.confidence}  ${payload}`,
    );
  }
  console.log(`\n${ok}/${cases.length} passed`);
  process.exit(ok === cases.length ? 0 : 1);
})();
