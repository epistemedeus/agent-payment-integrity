import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { auditOrigin } from "agent-payment-integrity";

const input = {
  origin: "https://seller.example", route: "/api/signals/catalog", method: "GET",
  requiredPaths: ["ok", "signals", "meta"], maxRoutes: 1,
};
const success = { description: "private-description" };
function primary(response = success) {
  const get = { responses: { 200: response, 402: { description: "Payment required" } } };
  return {
    openapi: "3.1.0", info: { title: "Synthetic", version: "3.0.0" },
    paths: { [input.route]: { get } },
  };
}

// Exercise the packaged requestPinned rejection, including DNS, without sockets.
function runCli(args, { firstStatus = 200, secondStatus = 307, address = "8.8.8.8" } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "companion-"));
  try {
    // Synthetic projection only. The exact route is one of 45 declarations.
    const document = primary();
    document.paths[input.route].get["x-payment-info"] = { protocols: [{ x402: {} }] };
    for (let i = 1; i < 45; i++) document.paths[`/other/${i}`] = document.paths[input.route];
    const preload = join(dir, "offline.mjs");
    writeFileSync(preload, `
      import dns from "node:dns/promises";
      import https from "node:https";
      import { EventEmitter } from "node:events";
      import { appendFileSync } from "node:fs";
      const address = { address: ${JSON.stringify(address)}, family: 4 };
      dns.lookup = async () => [address];
      https.request = ({ hostname, path, method }, receive) => {
        const req = new EventEmitter();
        req.setTimeout = () => {};
        req.end = () => {
          const doh = hostname === "dns.google";
          const first = path === "/openapi.json";
          appendFileSync("calls", method + " " + (doh ? "dns" : path) + "\\n");
          const res = new EventEmitter();
          res.statusCode = doh ? 200 : first ? ${firstStatus} : ${secondStatus};
          res.headers = first || doh ? {} : { location: "/unsafe?private-target" };
          receive(res);
          const body = doh ? { Status: 0, Answer: [{ type: 1, data: address.address }] }
            : first ? ${JSON.stringify(document)} : "private-body";
          res.emit("data", Buffer.from(JSON.stringify(body)));
          res.emit("end");
        };
        return req;
      };
    `);
    const cli = fileURLToPath(new URL("./cli.mjs", import.meta.url));
    const result = spawnSync(process.execPath, ["--import", preload, cli, ...args], {
      cwd: dir, env: {}, encoding: "utf8", timeout: 10000,
    });
    assert.equal(existsSync(join(dir, "report")), false);
    return { status: result.status, stdout: result.stdout, stderr: result.stderr,
      calls: existsSync(join(dir, "calls")) ? readFileSync(join(dir, "calls"), "utf8") : "" };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const options = ["--origin", input.origin, "--method", "GET", "--route", input.route,
  "--required-paths", input.requiredPaths.join(","), "--max-routes", "1"];
const refusal = "agent-payment-integrity failed: redirects are not allowed\n";
const blocked = "Blocked at /mpp-openapi.json after reading /openapi.json. No route probed.\n";
const advice = "The GET 200 declaration lacks a JSON response schema.\n"
  + "No guarantee for --required-paths entries 1, 2, 3 (1-based).\n"
  + "Publish a 200 application/json schema with the required fields.\n";
const paths = ["/openapi.json", "/mpp-openapi.json"];

test("CLI keeps redirect refusal on stderr with no report, follow, retry or probe", () => {
  for (const args of [
    ["audit", ...options, "--format", "json", "--public-dns"],
    ["audit", ...options, "--quote-transport", "measure"],
    ["audit", ...options, "--format", "sarif", "--out", "report"],
    ["scaffold", ...options, "--service-version", "1.0.0", "--out", "report"],
  ]) {
    const calls = paths.map((path) => (args.includes("--public-dns") ? "GET dns\nGET dns\n" : "") + `GET ${path}\n`).join("");
    assert.deepEqual(runCli(args), { status: 1, stdout: "", stderr: refusal + blocked + advice, calls });
  }
  assert.equal(runCli(["audit", "--origin", input.origin]).stderr, refusal + blocked);
});

test("CLI preserves earlier and unrelated refusals without attributing a declaration", () => {
  const args = ["audit", ...options, "--format", "json"];
  assert.deepEqual(runCli(args, { address: "127.0.0.1" }), {
    status: 1, stdout: "", stderr: "agent-payment-integrity failed: hostname resolved to a non-public address\n", calls: "",
  });
  assert.deepEqual(runCli(args, { firstStatus: 307 }), {
    status: 1, stdout: "", stderr: refusal, calls: "GET /openapi.json\n",
  });
  assert.deepEqual(runCli(args, { secondStatus: 503 }), {
    status: 1, stdout: "", stderr: "agent-payment-integrity failed: document returned HTTP 503\n",
    calls: "GET /openapi.json\nGET /mpp-openapi.json\n",
  });
});

const reply = (status, object) => ({ status, headers: {}, body: Buffer.from(JSON.stringify(object)) });
const redirect = () => Object.assign(new Error("redirects are not allowed"), { private: "private-error" });

async function refused(document, overrides = {}, second = redirect()) {
  const calls = [];
  let failure;
  await assert.rejects(auditOrigin({
    ...input, ...overrides,
    requestImpl: async (url) => {
      calls.push(url.pathname);
      if (calls.length === 1) return reply(200, document);
      if (second instanceof Error) throw second;
      return second;
    },
  }), (error) => {
    failure = error;
    return true;
  });
  assert.deepEqual(calls, paths);
  return failure;
}

const diagnostic = (declaration) => ({
  code: "companion_redirect", document: paths[1], primary: paths[0], declaration,
});
const absent = diagnostic({ decision: "absent", missingRequiredPathIndexes: [0, 1, 2] });
const json = (schema) => ({ ...success, content: { "application/json": { schema } } });
const valid = {
  type: "object", required: input.requiredPaths,
  properties: { ok: { type: "boolean" }, signals: { type: "array" }, meta: { type: "object" } },
};

test("thrown and returned redirects retain their refusal and only bounded declaration evidence", async () => {
  const error = await refused(primary(), { quoteTransport: "measure", requirePurchaseEvidence: true });
  assert.equal(error.message, "redirects are not allowed");
  assert.deepEqual({ ...error }, { diagnostic: absent });
  const returned = await refused(primary(), {}, reply(307, "private-body"));
  assert.equal(returned.message, "document returned HTTP 307");
  assert.equal(returned.status, 307);
  assert.equal(returned.code, "document_http_status");
  assert.deepEqual(returned.diagnostic, absent);
  assert.deepEqual((await refused(primary(json(valid)))).diagnostic,
    diagnostic({ decision: "admissible", missingRequiredPathIndexes: [] }));
  const partial = primary(json({ ...valid, required: ["meta"] }));
  partial.paths[input.route].get["x-payment-info"] = { protocols: [{ x402: {} }] };
  assert.deepEqual((await refused(partial, { requiredPaths: ["meta", "private", " ok ", "ok"] })).diagnostic,
    diagnostic({ decision: "admissible", missingRequiredPathIndexes: [1, 2, 3] }));
});

test("unsupported selections, ambiguous successes and unreadable schemas leave declaration unknown", async () => {
  const ambiguous = primary();
  ambiguous.paths[input.route].get.responses[201] = success;
  const noPayment = primary();
  delete noPayment.paths[input.route].get.responses[402];
  for (const doc of [
    null, {}, ambiguous, noPayment, primary(null), primary({ $ref: "#/components/responses/Missing" }),
    primary(json(false)), primary(json(null)), primary(json({ $ref: "private-ref" })),
    primary(json({ oneOf: [valid] })), primary(json({ ...valid, required: ["ok", "ok"] })),
    primary({ ...success, content: { "text/plain": {} } }),
    primary({ ...success, content: { "application/json": {}, "Application/JSON": { schema: valid } } }),
  ]) assert.deepEqual((await refused(doc)).diagnostic, diagnostic(null));
  for (const overrides of [
    { route: null }, { route: "/other" }, { route: "/private?query" }, { requiredPaths: ["bad..path"] },
    { method: "POST" }, { maxRoutes: 0 },
  ]) assert.deepEqual((await refused(primary(), overrides)).diagnostic, diagnostic(null));
});

test("primary, custom paths and unrelated failures never gain companion redirect evidence", async () => {
  for (const first of [redirect(), reply(502, "private"), { status: 200, body: Buffer.from("{") }]) {
    const calls = [];
    await assert.rejects(auditOrigin({ ...input, requestImpl: async (url) => {
      calls.push(url.pathname);
      if (first instanceof Error) throw first;
      return first;
    } }), (error) => error.diagnostic === undefined);
    assert.deepEqual(calls, paths.slice(0, 1));
  }
  const failure = await refused(primary(), {}, reply(503, "private"));
  assert.equal(failure.message, "document returned HTTP 503");
  assert.equal(failure.diagnostic, undefined);
  const custom = await refused(primary(), { mppPath: "/mpp-openapi.json?private" });
  assert.equal(custom.diagnostic, undefined);
  const misleading = new Error("redirects are not allowed HTTP 404");
  assert.equal(await refused(primary(), {}, misleading), misleading);
});

test("a rejected request cannot supply the optional companion 404", async () => {
  const document = primary(json(valid));
  document.paths[input.route].get["x-payment-info"] = { protocols: [{ x402: {} }] };
  let captured;
  let primaryCalls = 0;
  await assert.rejects(auditOrigin({ ...input, requestImpl: async () => {
    primaryCalls++;
    return reply(404, {});
  } }), (error) => {
    captured = error;
    return error.name === "DocumentHttpError" && error.status === 404;
  });
  assert.equal(primaryCalls, 1);
  const options = { quoteTransport: "measure" };
  assert.equal(await refused(document, options, captured), captured);
  captured.message = "upstream lookup failed";
  assert.equal(await refused(document, options, captured), captured);
  for (const error of [new Error("public DNS returned HTTP 404"), new Error("lookup failed"),
    Object.assign(new Error("document returned HTTP 404"), { name: "DocumentHttpError", status: 404 })]) {
    assert.equal(await refused(document, options, error), error);
    assert.equal(error.diagnostic, undefined);
  }
  const wrongType = await refused(document, options, reply("404", {}));
  assert.equal(wrongType.status, "404");
  for (const value of [null, false, [], "private"]) {
    const failure = await refused(document, options, reply(200, value));
    assert.equal(failure.message, "MPP OpenAPI document must be an object");
  }
  const calls = [];
  await assert.rejects(auditOrigin({ ...input, requestImpl: async (url) => {
    calls.push(url.pathname);
    return calls.length === 1 ? reply(200, document) : captured;
  } }), (error) => error === captured);
  assert.deepEqual(calls, paths);
});

test("marker-only GET and response-only GET inform diagnostics without adding probe targets", async () => {
  const markerOnly = primary();
  const operation = markerOnly.paths[input.route].get;
  delete operation.responses[402];
  operation["x-payment-info"] = { protocols: [{ x402: {} }] };
  assert.deepEqual((await refused(markerOnly)).diagnostic, absent);
  operation.responses[200] = json(valid);
  assert.deepEqual((await refused(markerOnly)).diagnostic,
    diagnostic({ decision: "admissible", missingRequiredPathIndexes: [] }));
  operation["x-payment-info"] = "private";
  assert.deepEqual((await refused(markerOnly)).diagnostic, diagnostic(null));
  assert.deepEqual((await refused(primary())).diagnostic, absent);
  const unselected = await refused(primary(), {}, reply(404, {}));
  assert.equal(unselected.message, "exact paid GET route was not declared");
});

test("conflicting JSON members suppress advice in either order", async () => {
  const missing = JSON.stringify(success);
  const present = JSON.stringify(json(valid));
  for (const [first, last] of [[missing, present], [present, missing]]) {
    const body = JSON.stringify(primary()).replace(`"200":${missing}`, `"2\\u00300":${first},"200" :${last}`);
    const calls = [];
    await assert.rejects(auditOrigin({ ...input, requestImpl: async (url) => {
      calls.push(url.pathname);
      if (calls.length === 1) return { status: 200, body: Buffer.from(body) };
      throw redirect();
    } }), (error) => {
      assert.deepEqual(error.diagnostic, diagnostic(null));
      return true;
    });
    assert.deepEqual(calls, paths);
  }
});
