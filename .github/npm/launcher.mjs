// Launcher for the mcpg npm suite. Every bin entry is a small file that calls
// `run` with the name of its binary; `run` execs that binary from the platform
// package that npm's os/cpu/libc filtering installed.
//
// The whole suite rides in ONE platform package because `mcpg` is a
// dispatcher: `mcpg config|cloud|plugin|control-plane` exec their mcpg-*
// siblings by PATH (and `mcpg --control-plane` supervises
// mcpg-control-plane), and the platform package's bin directory is on the
// child's PATH.
import { spawn } from "node:child_process";
import { createRequire } from "node:module";
import path from "node:path";
import fs from "node:fs";

const require = createRequire(import.meta.url);

const PLATFORMS = {
  "linux-x64": "@mcpg-dev/cli-linux-x64",
  "linux-x64-musl": "@mcpg-dev/cli-linux-x64-musl",
  "linux-arm64": "@mcpg-dev/cli-linux-arm64",
  "linux-arm64-musl": "@mcpg-dev/cli-linux-arm64-musl",
  "darwin-arm64": "@mcpg-dev/cli-darwin-arm64",
  "win32-x64": "@mcpg-dev/cli-win32-x64",
};

function isMusl() {
  // Node names the glibc version in its report header only when it runs on
  // glibc: on musl the key is absent.
  try {
    const header = process.report?.getReport()?.header;
    if (header) return !header.glibcVersionRuntime;
  } catch {
    /* no report: look for the loader */
  }
  try {
    return fs.readdirSync("/lib").some((f) => /^ld-musl-.*\.so\.1$/.test(f));
  } catch {
    return false;
  }
}

// The packages that can hold this machine's binaries, the detected libc first.
// npm has already selected by os, cpu and libc, so when only the other libc's
// package is installed, that one is the answer.
function candidates() {
  const base = `${process.platform}-${process.arch}`;
  const keys = process.platform === "linux" ? [base, `${base}-musl`] : [base];
  if (keys.length > 1 && isMusl()) keys.reverse();
  return keys.map((k) => PLATFORMS[k]).filter(Boolean);
}

function packageDir(pkg) {
  try {
    return path.dirname(require.resolve(`${pkg}/package.json`));
  } catch {
    return undefined;
  }
}

function fail(message) {
  console.error(`mcpg: ${message}`);
  process.exit(1);
}

export function run(command) {
  const pkgs = candidates();
  if (pkgs.length === 0) {
    fail(
      `unsupported platform ${process.platform}/${process.arch}. ` +
        `Prebuilt binaries cover: ${Object.keys(PLATFORMS).join(", ")}. ` +
        `Use the install script or a release tarball instead.`,
    );
  }

  const pkg = pkgs.find((p) => packageDir(p));
  if (!pkg) {
    fail(
      `platform package ${pkgs[0]} is not installed. ` +
        `npm skips optionalDependencies when --omit=optional (or --no-optional) ` +
        `is set — reinstall without it, or install ${pkgs[0]} explicitly.`,
    );
  }

  const exe = process.platform === "win32" ? `${command}.exe` : command;
  const binDir = path.join(packageDir(pkg), "bin");
  const binPath = path.join(binDir, exe);
  if (!fs.existsSync(binPath)) {
    fail(`${exe} missing from ${pkg} — corrupt install; reinstall.`);
  }

  const child = spawn(binPath, process.argv.slice(2), {
    stdio: "inherit",
    // The dispatcher resolves `mcpg <x>` to a sibling mcpg-<x> on PATH; make
    // sure the platform package's bin dir wins even outside npm-run contexts.
    env: {
      ...process.env,
      PATH: `${binDir}${path.delimiter}${process.env.PATH ?? ""}`,
    },
  });
  child.on("error", (error) => fail(`failed to exec ${binPath}: ${error.message}`));

  // A supervisor knows only the launcher, so the launcher hands its signals on
  // and stays until the binary ends. On Windows a kill is never a request, and
  // the console gives Ctrl-C to both processes itself.
  const signals = ["SIGINT", "SIGTERM", "SIGHUP"];
  for (const signal of signals) {
    process.on(signal, () => {
      if (process.platform !== "win32") child.kill(signal);
    });
  }
  child.on("exit", (code, signal) => {
    if (signal === null) process.exit(code);
    // Ends the launcher in the same way, so that the caller sees the signal.
    for (const name of signals) process.removeAllListeners(name);
    process.kill(process.pid, signal);
  });
}
