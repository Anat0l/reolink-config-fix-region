"use strict";
// AES IV: same as native vdt.node getAesIv() → "bcswebapp1234567" (16 chars).
// Usage: node decrypt_once.js [iv] [path-to-json] [keyMaterial]
//   keyMaterial defaults to com.reolink.app (keyStore); use inner UUID for per-store files.
const fs = require("fs");
const path = require("path");
const CryptoJS = require(path.join(__dirname, "crypto-js.min.js"));

const AES_IV = process.argv[2] || "bcswebapp1234567";
const storePath =
  process.argv[3] || path.join(__dirname, "data", "com.reolink.app.client");
const keyMaterial =
  process.argv[4] || "com.reolink.app";

const raw = JSON.parse(fs.readFileSync(storePath, "utf8"));
const b64 = raw.data;
const aesKey = CryptoJS.enc.Utf8.parse(
  CryptoJS.MD5(keyMaterial).toString().toUpperCase()
);
const iv = CryptoJS.enc.Utf8.parse(AES_IV);
const cfg = { iv, mode: CryptoJS.mode.CFB, padding: CryptoJS.pad.ZeroPadding };

let dec = "";
try {
  const words = CryptoJS.AES.decrypt(
    { ciphertext: CryptoJS.enc.Base64.parse(b64) },
    aesKey,
    cfg
  );
  dec = words.toString(CryptoJS.enc.Utf8);
} catch (e) {
  console.error("decrypt/utf8 error:", e.message);
  process.exit(1);
}

try {
  const o = JSON.parse(dec);
  console.log("OK", JSON.stringify(o, null, 2));
} catch {
  console.log("Not JSON. First 80 bytes (hex):");
  console.log(Buffer.from(dec, "binary").subarray(0, 80).toString("hex"));
}
