
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(
  new URL("../", import.meta.url)
);

const dist = path.join(root, "dist");

const templatePath = path.join(
  root, "scripts", "sw.template.js"
);

const required = [
  "/index.html",
  "/offline-fallback.html",
  "/manifest.webmanifest"
];

function walk(directory) {
  if (!fs.existsSync(directory)) return [];

  return fs.readdirSync(directory, {
    withFileTypes: true
  }).flatMap(entry => {
    const target = path.join(directory, entry.name);

    return entry.isDirectory()
      ? walk(target)
      : entry.isFile() ? [target] : [];
  });
}

const assetFiles = [
  ...walk(path.join(dist, "assets")),
  ...walk(path.join(dist, "pwa-icons"))
];

const discovered = assetFiles
  .filter(file => !file.endsWith(".map"))
  .map(file =>
    "/" + path.relative(dist, file)
      .split(path.sep).join("/")
  );

const optional = [
  "/favicon.svg",
  "/icons.svg"
].filter(file =>
  fs.existsSync(path.join(dist, file.slice(1)))
);

const assets = [...new Set([
  ...required,
  ...discovered,
  ...optional
])].sort();

if (!assets.some(file => file.endsWith(".js"))) {
  throw new Error("Production JavaScript missing.");
}

if (!assets.some(file => file.endsWith(".css"))) {
  throw new Error("Production CSS missing.");
}

const template = fs.readFileSync(
  templatePath, "utf8"
);

const hash = crypto.createHash("sha256");

hash.update(template);

let totalBytes = 0;

for (const asset of assets) {
  const file = path.join(dist, asset.slice(1));

  if (!fs.existsSync(file)) {
    throw new Error("Missing cache asset: " + asset);
  }

  const content = fs.readFileSync(file);

  if (!content.length) {
    throw new Error("Empty cache asset: " + asset);
  }

  hash.update(asset);
  hash.update("\0");
  hash.update(content);
  hash.update("\0");

  totalBytes += content.length;
}

const version = hash.digest("hex").slice(0, 20);

const output = template
  .replace("__CACHE_VERSION__", "v4-" + version)
  .replace("__PUBLIC_ASSETS__", JSON.stringify(
    assets, null, 2
  ));

if (
  output.includes("__CACHE_VERSION__") ||
  output.includes("__PUBLIC_ASSETS__")
) {
  throw new Error("Unresolved service worker markers.");
}

fs.writeFileSync(
  path.join(dist, "sw.js"),
  output,
  "utf8"
);

console.log("\nCYBERTRACE PWA CACHE GENERATED");
console.log("Cache version:", version);
console.log("Cached assets:", assets.length);
console.log(
  "Cache size:",
  (totalBytes / 1024 / 1024).toFixed(2),
  "MB"
);
console.log("Asset validation: PASSED");
