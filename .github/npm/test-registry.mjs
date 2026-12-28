// A read-only npm registry of the packed suite, so that a test installs the
// packages by name before they are published and npm itself selects the
// platform package.
//
//   node test-registry.mjs <directory with packages.tsv> <port>
import { createServer } from "node:http";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const [dir, port] = process.argv.slice(2);
const base = `http://127.0.0.1:${port}`;

const packages = new Map();
for (const line of fs.readFileSync(path.join(dir, "packages.tsv"), "utf8").trim().split("\n")) {
  const [name, version, file] = line.split("\t");
  // The bare file name: some tars read the `C:` of a Windows path as a host.
  const manifest = JSON.parse(
    execFileSync("tar", ["-xzOf", file, "package/package.json"], { cwd: dir }),
  );
  const tgz = fs.readFileSync(path.join(dir, file));
  const integrity = `sha512-${createHash("sha512").update(tgz).digest("base64")}`;
  const dist = { tarball: `${base}/-/${file}`, integrity };
  packages.set(name, {
    name,
    "dist-tags": { latest: version },
    versions: { [version]: { ...manifest, dist } },
  });
}

createServer((req, res) => {
  const url = decodeURIComponent(new URL(req.url, base).pathname).slice(1);
  if (url.startsWith("-/")) {
    const file = path.join(dir, path.basename(url));
    if (fs.existsSync(file)) return fs.createReadStream(file).pipe(res);
  }
  const doc = packages.get(url);
  res.writeHead(doc ? 200 : 404, { "content-type": "application/json" });
  res.end(JSON.stringify(doc ?? { error: "Not found" }));
}).listen(Number(port), "127.0.0.1", () => console.log("ready"));
