import { execFileSync } from "node:child_process";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

const root = process.cwd();
const distDir = resolve(root, "dist");

rmSync(distDir, { recursive: true, force: true });

const tscBin = resolve(
  root,
  "node_modules",
  ".bin",
  process.platform === "win32" ? "tsc.cmd" : "tsc",
);

execFileSync(tscBin, ["-p", "tsconfig.esm.json"], { stdio: "inherit" });
execFileSync(tscBin, ["-p", "tsconfig.cjs.json"], { stdio: "inherit" });

mkdirSync(resolve(distDir, "esm"), { recursive: true });
mkdirSync(resolve(distDir, "cjs"), { recursive: true });

writeFileSync(
  resolve(distDir, "esm", "package.json"),
  JSON.stringify({ type: "module" }, null, 2) + "\n",
);
writeFileSync(
  resolve(distDir, "cjs", "package.json"),
  JSON.stringify({ type: "commonjs" }, null, 2) + "\n",
);
