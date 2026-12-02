// Generates authora-backup.json (+ expected codes) with the VS Code Authora's own code, so the
// Python helper is tested against the real format. Run: see README in this folder (make fixtures).
import { writeFileSync } from "node:fs";
import { makeBackup } from "../../../../authora/src/core/backup";
import { FAST_KDF_FOR_TESTS } from "../../../../authora/src/core/envelope";
import { generateCode, newEntry } from "../../../../authora/src/core/otp";
import { base32Encode } from "../../../../authora/src/core/base32";

const seed = base32Encode(Buffer.from("12345678901234567890")).replace(/=/g, "");
const hex = Buffer.from("12345678901234567890").toString("hex");
const entries = [
  newEntry({ id: "e1", type: "totp", issuer: "GitHub", account: "me", secret: seed }),
  newEntry({ id: "e2", type: "hotp", issuer: "Bank", account: "card", secret: seed, counter: 3 }),
  newEntry({ id: "e3", type: "battle", issuer: "Battle.net", account: "hero", secret: seed }),
  newEntry({ id: "e4", type: "steam", issuer: "Steam", account: "gamer", secret: seed }),
  newEntry({ id: "e5", type: "hex", issuer: "HexCo", account: "x", secret: hex, algorithm: "SHA256", digits: 8, period: 60 }),
  newEntry({ id: "e6", type: "hhex", issuer: "HexCo", account: "y", secret: hex, counter: 1 }),
];
const out = await makeBackup(entries, "Fixture#1", FAST_KDF_FOR_TESTS);
writeFileSync(new URL("./authora-backup.json", import.meta.url), out + "\n");
const codes = Object.fromEntries(entries.map((e) => [`${e.issuer}/${e.account}`, generateCode(e, 59_000, 0)]));
writeFileSync(new URL("./authora-backup.codes.json", import.meta.url), JSON.stringify(codes, null, 2) + "\n");
console.log(codes);
