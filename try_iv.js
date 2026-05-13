"use strict";
// Раньше здесь был перебор IV — удалён. IV клиента: getAesIv() → "bcswebapp1234567".
// См. также decrypt_once.js (тот же алгоритм).
//
// Запуск: node try_iv.js [iv] [path-to-json] [keyMaterial]
//   iv по умолчанию: bcswebapp1234567
//   path по умолчанию: ./data/com.reolink.app.client
//   keyMaterial по умолчанию: com.reolink.app (keyStore); для per-store — UUID из keyStore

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
