import fs from "node:fs/promises";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";

import { TOOL_VERSION, normalizeOrigin, parseQuoteTransportOption } from "../integrity.mjs";

const ACTION_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(ACTION_DIR, "..");
const ROUTE_PATTERN = /^\/[A-Za-z0-9._~!$&'()*+,;=:@%\/-]*$/;
const REQUIRED_PATH = /^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){0,7}$/;
const SAFE_OUT = /^[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)*$/;
const STRIP_EXACT = /^(GITHUB_TOKEN|GH_TOKEN|NPM_TOKEN|NODE_AUTH_TOKEN|NODE_OPTIONS|NODE_PATH|NODE_REPL_EXTERNAL_MODULE|ACTIONS_RUNTIME_TOKEN|ACTIONS_ID_TOKEN_REQUEST_TOKEN|ACTIONS_ID_TOKEN_REQUEST_URL|GITHUB_ENV|GITHUB_PATH|GITHUB_OUTPUT|GITHUB_STEP_SUMMARY)$/i;
const STRIP_PREFIX = /^(AWS_|PAYMENT|WALLET|PRIVATE_KEY|SECRET)/i;

export function parseBoolean(name, value, defaultValue) {
  if (value === undefined || value === null || value === "") return defaultValue;
  if (value === "true") return true;
  if (value === "false") return false;
  throw new Error(`${name} must be exactly true or false`);
}

export function parseOut(value, fallback = "audit-result.sarif") {
  const out = String(value ?? "").trim() || fallback;
  if (path.isAbsolute(out) || out.split(/[\\/]/).includes("..") || !SAFE_OUT.test(out)) {
    throw new Error("out must be a workspace-relative file without parent segments");
  }
  return out;
}

function escapesWorkspace(workspace, candidate) {
  const relative = path.relative(workspace, candidate);
  return relative === ".." || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative);
}

export async function assertWorkspaceOut(cwd, out, deps = {}) {
  const lstat = deps.lstat || fs.lstat;
  const mkdir = deps.mkdir || fs.mkdir;
  const realpath = deps.realpath || fs.realpath;
  const workspace = await realpath(cwd);
  const target = path.resolve(workspace, out);
  if (escapesWorkspace(workspace, target) || target === workspace || out.endsWith("/.")) {
    throw new Error("out must be a workspace-relative file without parent segments");
  }

  let cursor = path.dirname(target);
  while (cursor.startsWith(`${workspace}${path.sep}`) || cursor === workspace) {
    try {
      const st = await lstat(cursor);
      if (st.isSymbolicLink()) {
        const real = await realpath(cursor);
        if (escapesWorkspace(workspace, real)) {
          throw new Error("out must stay inside the workspace");
        }
      }
      break;
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
    }
    if (cursor === workspace) break;
    cursor = path.dirname(cursor);
  }

  await mkdir(path.dirname(target), { recursive: true });
  const realDir = await realpath(path.dirname(target));
  if (escapesWorkspace(workspace, realDir)) {
    throw new Error("out must stay inside the workspace");
  }
  try {
    const st = await lstat(target);
    if (st.isSymbolicLink()) throw new Error("out must not be a symlink");
    if (!st.isFile()) throw new Error("out must be a regular file");
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }
  return out;
}

export function parseInputs(env = process.env) {
  const originRaw = String(env.INPUT_ORIGIN || "").trim();
  if (!originRaw) throw new Error("origin is required");
  const origin = normalizeOrigin(originRaw).origin.replace(/\/$/, "");
  const method = String(env.INPUT_METHOD || "GET").trim().toUpperCase();
  if (!["GET", "POST"].includes(method)) throw new Error("method must be GET or POST");
  const format = String(env.INPUT_FORMAT || "sarif").trim().toLowerCase();
  if (!["sarif", "json", "text"].includes(format)) throw new Error("format must be json, text, or sarif");
  const maxRoutesRaw = String(env.INPUT_MAX_ROUTES || "64").trim();
  if (!/^[1-9][0-9]*$/.test(maxRoutesRaw)) throw new Error("max-routes must be an integer from 1 to 64");
  const maxRoutes = Number(maxRoutesRaw);
  if (maxRoutes < 1 || maxRoutes > 64) throw new Error("max-routes must be an integer from 1 to 64");
  const routeRaw = String(env.INPUT_ROUTE || "").trim();
  let route = null;
  if (routeRaw) {
    if (
      !ROUTE_PATTERN.test(routeRaw)
      || !routeRaw.startsWith("/")
      || routeRaw.startsWith("//")
      || routeRaw.includes("{")
      || routeRaw.includes("?")
      || routeRaw.includes("#")
    ) {
      throw new Error("route must be one exact absolute path without parameters, query, or fragment");
    }
    route = routeRaw;
  }
  const requiredPathsRaw = String(env.INPUT_REQUIRED_PATHS || "").trim();
  const requiredPaths = requiredPathsRaw
    ? requiredPathsRaw.split(",").map((item) => item.trim()).filter(Boolean)
    : [];
  if (requiredPaths.length > 16 || requiredPaths.some((item) => !REQUIRED_PATH.test(item))) {
    throw new Error("required-paths must contain at most 16 safe dotted JSON paths");
  }
  const quoteTransport = parseQuoteTransportOption(env.INPUT_QUOTE_TRANSPORT || null);
  return {
    origin,
    route,
    method,
    requiredPaths,
    maxRoutes,
    format,
    out: parseOut(env.INPUT_OUT),
    publicDns: parseBoolean("public-dns", env.INPUT_PUBLIC_DNS, false),
    requireBazaar: parseBoolean("require-bazaar", env.INPUT_REQUIRE_BAZAAR, false),
    requirePurchaseEvidence: parseBoolean("require-purchase-evidence", env.INPUT_REQUIRE_PURCHASE_EVIDENCE, false),
    ...(quoteTransport !== null && { quoteTransport }),
  };
}

export function buildCliArgs(inputs) {
  const args = [
    "audit",
    "--origin",
    inputs.origin,
    "--method",
    inputs.method,
    "--format",
    inputs.format,
    "--out",
    inputs.out,
    "--max-routes",
    String(inputs.maxRoutes),
  ];
  if (inputs.route) args.push("--route", inputs.route);
  if (inputs.requiredPaths.length) args.push("--required-paths", inputs.requiredPaths.join(","));
  if (inputs.publicDns) args.push("--public-dns");
  if (inputs.requireBazaar) args.push("--require-bazaar");
  if (inputs.requirePurchaseEvidence) args.push("--require-purchase-evidence");
  if (inputs.quoteTransport !== undefined) args.push("--quote-transport", String(inputs.quoteTransport));
  if (args[0] !== "audit" || args.includes("scaffold") || args.includes("--assert-read-only-post")) {
    throw new Error("action may only run a credential-free audit");
  }
  return args;
}

export function sanitizeEnv(env = process.env) {
  const next = { ...env };
  for (const key of Object.keys(next)) {
    if (STRIP_EXACT.test(key) || STRIP_PREFIX.test(key)) delete next[key];
  }
  return next;
}

export function inputErrorSarif(message, ruleId = "action_input_invalid") {
  return {
    version: "2.1.0",
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    runs: [{
      tool: { driver: { name: "agent-payment-integrity", version: TOOL_VERSION, rules: [] } },
      results: [{
        ruleId,
        level: "error",
        message: { text: String(message) },
      }],
    }],
  };
}

export function summaryText({ inputs, ok, findingCount }) {
  return [
    "## agent-payment-integrity",
    "",
    `- origin: ${inputs.origin}`,
    `- method: ${inputs.method}`,
    `- route: ${inputs.route || "(declared paid routes)"}`,
    `- result: ${ok ? "PASS" : "FAIL"}`,
    `- findings: ${findingCount}`,
    "",
    "No credentials used. No payment signed. No payment sent. No seller POST transmitted. No production mutation.",
    "",
  ].join("\n");
}

async function inspectReport(file, format) {
  const stat = await fs.lstat(file);
  if (!stat.isFile() || stat.nlink !== 1 || !stat.size) throw new Error("missing audit report");
  const raw = await fs.readFile(file, "utf8");
  if (format === "text") {
    if (!raw.trim()) throw new Error("empty text report");
    return 0;
  }
  const report = JSON.parse(raw);
  if (format === "json") {
    if (typeof report?.ok !== "boolean") throw new Error("invalid audit report");
    return 0;
  }
  if (!Array.isArray(report?.runs) || !report.runs.length) throw new Error("missing SARIF runs");
  let count = 0;
  for (const run of report.runs) {
    if (!Array.isArray(run?.results)
        || run.results.some((item) => !item || typeof item !== "object" || Array.isArray(item))) {
      throw new Error("invalid SARIF results");
    }
    count += run.results.length;
  }
  return count;
}

async function writeGithubFile(file, body, { appendFile }) {
  if (!file) return;
  await appendFile(file, body.endsWith("\n") ? body : `${body}\n`);
}

async function writeOutputs(env, outputs, deps) {
  const lines = Object.entries(outputs).map(([key, value]) => `${key}=${value}`);
  await writeGithubFile(env.GITHUB_OUTPUT, `${lines.join("\n")}\n`, deps);
}

export function defaultSpawn({ execPath, cliPath, args, cwd, env }) {
  return new Promise((resolve, reject) => {
    const child = spawn(execPath, [cliPath, ...args], {
      cwd,
      env: sanitizeEnv(env),
      stdio: ["ignore", "pipe", "pipe"],
    });
    const stdout = [];
    const stderr = [];
    child.stdout.on("data", (chunk) => stdout.push(chunk));
    child.stderr.on("data", (chunk) => stderr.push(chunk));
    child.on("error", reject);
    child.on("close", (status) => {
      resolve({
        status: status ?? 1,
        stdout: Buffer.concat(stdout).toString("utf8"),
        stderr: Buffer.concat(stderr).toString("utf8"),
      });
    });
  });
}

// Diagnostics may create a report, but must never overwrite an earlier one.
async function writeDiagnostic(cwd, out, message, ruleId, deps) {
  try {
    await assertWorkspaceOut(cwd, out, deps);
    const body = JSON.stringify(inputErrorSarif(message, ruleId), null, 2);
    const writeFile = deps.writeFile || fs.writeFile;
    await writeFile(path.resolve(cwd, out), `${body}\n`, { flag: "wx", mode: 0o600 });
    return out;
  } catch {
    return "";
  }
}

async function failClosed(env, deps, io, { out, format, error, ruleId = "action_input_invalid" }) {
  const cwd = env.GITHUB_WORKSPACE || process.cwd();
  const report = format === "sarif" ? await writeDiagnostic(cwd, out, error.message, ruleId, deps) : "";
  await writeOutputs(env, {
    "sarif-path": report,
    ok: "false",
    origin: "",
  }, io);
  await writeGithubFile(env.GITHUB_STEP_SUMMARY, summaryText({
    inputs: { origin: "(invalid)", method: "GET", route: null },
    ok: false,
    findingCount: 1,
  }), io);
}

export async function runAction(env = process.env, deps = {}) {
  const spawnImpl = deps.spawnImpl || defaultSpawn;
  const cwd = env.GITHUB_WORKSPACE || process.cwd();
  const actionRoot = env.GITHUB_ACTION_PATH || REPO_ROOT;
  const io = { appendFile: deps.appendFile || fs.appendFile };
  let inputs;
  try {
    inputs = parseInputs(env);
    await assertWorkspaceOut(cwd, inputs.out, deps);
  } catch (error) {
    let out;
    try {
      out = parseOut(env.INPUT_OUT);
    } catch {
      out = "audit-result.sarif";
    }
    const format = String(env.INPUT_FORMAT || "sarif").trim().toLowerCase() || "sarif";
    await failClosed(env, deps, io, { out, format, error });
    throw error;
  }

  const args = buildCliArgs(inputs);
  const cliPath = path.join(actionRoot, "cli.mjs");
  // Only inspect this invocation's output. A nonzero exit can still produce
  // valid findings, and identical reports can be written on successive runs.
  const target = path.resolve(cwd, inputs.out);
  const dir = await fs.mkdtemp(path.join(path.dirname(target), ".audit-"));
  const staged = path.join(dir, "report");
  let result;
  let ok = false;
  let report = "";
  let findingCount = "unavailable";
  try {
    args[args.indexOf("--out") + 1] = path.relative(cwd, staged);
    result = await spawnImpl({
      execPath: process.execPath,
      cliPath,
      args,
      cwd,
      env: sanitizeEnv(env),
    });
    if (result.stderr) process.stderr.write(result.stderr);
    if (result.stdout) process.stdout.write(result.stdout);

    try {
      const count = await inspectReport(staged, inputs.format);
      await assertWorkspaceOut(cwd, inputs.out, deps);
      await fs.rename(staged, target);
      ok = result.status === 0;
      report = inputs.out;
      findingCount = count;
    } catch {
      if (inputs.format === "sarif") {
        report = await writeDiagnostic(cwd, inputs.out, "seller contract audit failed", "action_audit_failed", deps);
        if (report) findingCount = 1;
      }
    }
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }

  await writeOutputs(env, {
    "sarif-path": report,
    ok: ok ? "true" : "false",
    origin: inputs.origin,
  }, io);
  await writeGithubFile(env.GITHUB_STEP_SUMMARY, summaryText({ inputs, ok, findingCount }), io);
  if (!ok) {
    const error = new Error(result.stderr.trim() || "seller contract audit failed");
    error.exitCode = result.status || 1;
    throw error;
  }
  return { inputs, args, result };
}

export async function main() {
  try {
    await runAction(process.env);
  } catch (error) {
    console.error(`agent-payment-integrity action failed: ${error.message}`);
    process.exitCode = Number(error.exitCode) || 1;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  await main();
}
