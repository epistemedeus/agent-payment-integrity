import assert from "node:assert/strict";
import test from "node:test";
import packageMetadata from "./package.json" with { type: "json" };

import { declareDiscoveryExtension } from "@x402/extensions/bazaar";
import { PURCHASE_EVIDENCE_RELATION, createPurchaseEvidenceManifest } from "agent-payment-policy";

import {
  SCHEMA_VERSION,
  auditIntegrity,
  auditOrigin,
  buildAuditTarget,
  createPurchaseEvidenceScaffold,
  isPublicAddress,
  normalizeOrigin,
  parseMppChallenges,
  parseX402Challenge,
  resolvePublicHost,
  toSarif,
  validateBazaarContract,
} from "./integrity.mjs";

const ASSET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const RECIPIENT = "0x1111111111111111111111111111111111111111";

test("distinguishes observed ingress failures from ordinary declaration HTTP errors", async () => {
  const routeUnavailable = { status: "error", code: 404, message: "Application not found" };
  const upstreamUnavailable = { status: "error", code: 502, message: "Application failed to respond" };
  const edge = { "x-railway-fallback": "true", "x-railway-request-id": "never-export-this" };
  for (const [status, headers, body, code] of [
    [404, edge, routeUnavailable, "document_ingress_route_unavailable"],
    [502, edge, upstreamUnavailable, "document_ingress_upstream_unavailable"],
    [404, {}, routeUnavailable, "document_http_status"],
    [404, edge, { status: "error", code: 404, message: "No route" }, "document_http_status"],
    [404, edge, upstreamUnavailable, "document_http_status"],
    [404, edge, "invalid JSON", "document_http_status"],
    [404, edge, { ...routeUnavailable, padding: " ".repeat(4096) }, "document_http_status"],
  ]) {
    const calls = [];
    await assert.rejects(auditOrigin({
      origin: "https://example.com",
      route: "/rpc/polygon",
      method: "POST",
      requestImpl: async (url) => {
        calls.push(url.href);
        return { status, headers, body: Buffer.from(typeof body === "string" ? body : JSON.stringify(body)) };
      },
    }), (error) => {
      assert.equal(error.code, code);
      assert.equal(error.status, status);
      assert.equal(error.message, `document returned HTTP ${status}`);
      assert.deepEqual(Object.keys(error).sort(), ["code", "name", "status"]);
      assert.doesNotMatch(JSON.stringify(error), /never-export-this|Application not found/);
      return true;
    });
    assert.deepEqual(calls, ["https://example.com/openapi.json"]);
  }
});

const MULTICHAIN_RESOURCE = "https://agent402.tools/api/unemployment-rate";
const MULTICHAIN_BASE_ASSET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const MULTICHAIN_BASE_RECIPIENT = "0xaBF4FAbd7c416fB67202E5f9002389Fc75e2a9D0";
const FROZEN_MULTICHAIN_X402_V2_CHALLENGE = {
  x402Version: 2,
  resource: {
    url: MULTICHAIN_RESOURCE,
    description: "Latest US unemployment rate plus a trailing N-month series for trend.",
    mimeType: "application/json",
  },
  accepts: [
    { scheme: "exact", network: "eip155:8453", amount: "10000", asset: MULTICHAIN_BASE_ASSET, payTo: MULTICHAIN_BASE_RECIPIENT, maxTimeoutSeconds: 300 },
    { scheme: "exact", network: "eip155:137", amount: "10000", asset: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359", payTo: MULTICHAIN_BASE_RECIPIENT, maxTimeoutSeconds: 300 },
    { scheme: "exact", network: "eip155:42161", amount: "10000", asset: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831", payTo: MULTICHAIN_BASE_RECIPIENT, maxTimeoutSeconds: 300 },
    { scheme: "exact", network: "eip155:143", amount: "10000", asset: "0x754704Bc059F8C67012fEd69BC8A327a5aafb603", payTo: MULTICHAIN_BASE_RECIPIENT, maxTimeoutSeconds: 300 },
    { scheme: "exact", network: "eip155:43114", amount: "10000", asset: "0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E", payTo: MULTICHAIN_BASE_RECIPIENT, maxTimeoutSeconds: 300 },
    { scheme: "exact", network: "eip155:1329", amount: "10000", asset: "0xe15fC38F6D8c56aF07bbCBe3BAf5708A2Bf42392", payTo: MULTICHAIN_BASE_RECIPIENT, maxTimeoutSeconds: 300 },
    { scheme: "exact", network: "eip155:10", amount: "11000", asset: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85", payTo: MULTICHAIN_BASE_RECIPIENT, maxTimeoutSeconds: 300 },
    { scheme: "exact", network: "eip155:4663", amount: "10000", asset: "0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168", payTo: MULTICHAIN_BASE_RECIPIENT, maxTimeoutSeconds: 300 },
    { scheme: "exact", network: "eip155:42220", amount: "10000", asset: "0xcebA9300f2b948710d2653dD7B07f33A8B32118C", payTo: MULTICHAIN_BASE_RECIPIENT, maxTimeoutSeconds: 300 },
    { scheme: "upto", network: "eip155:8453", amount: "10000", asset: MULTICHAIN_BASE_ASSET, payTo: MULTICHAIN_BASE_RECIPIENT, maxTimeoutSeconds: 300 },
    { scheme: "exact", network: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", amount: "10000", asset: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v", payTo: "J7aN3PLJnTCF5qpEnvJHJsnCjcGuqC2rYtEM8Gv3xwg", maxTimeoutSeconds: 300 },
    { scheme: "exact", network: "stellar:pubnet", amount: "100000", asset: "CCW67TSZV3SSS2HXMBQ5JFGCKJNXKZM7UQUWUZPUTHXSTZLEO7SJMI75", payTo: "GDNJXCKW7ZM7GEEVP674TWPU26YJNBQ2FI4ZIPRKTPTNUEJMDHFJWWRL", maxTimeoutSeconds: 300 },
    { scheme: "exact", network: "algorand:wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8=", amount: "10000", asset: "31566704", payTo: "C7IIHG7SPLPZ5H7ZT6HW3UV2OQMQQE6Y2HBNGZXSLRJULE42BEE2OY2XIE", maxTimeoutSeconds: 300 },
  ],
};
const FROZEN_MULTICHAIN_X402_V2_HEADER = Buffer.from(
  JSON.stringify(FROZEN_MULTICHAIN_X402_V2_CHALLENGE),
).toString("base64url");

function discoveryExtension({ invalidOutput = false, legacyOutputSchema = false } = {}) {
  const outputSchema = {
    type: "object",
    properties: { ok: { type: "boolean" }, title: { type: "string" } },
    required: ["ok", "title"],
    additionalProperties: false,
  };
  const result = declareDiscoveryExtension({
    input: { url: "https://example.com" },
    inputSchema: {
      type: "object",
      properties: { url: { type: "string" } },
      required: ["url"],
      additionalProperties: false,
    },
    output: legacyOutputSchema
      ? { example: { ok: true, title: "Example" } }
      : { example: { ok: true, ...(invalidOutput ? {} : { title: "Example" }) }, schema: outputSchema },
    ...(legacyOutputSchema ? { outputSchema } : {}),
  }).bazaar;
  result.info.input.method = "GET";
  return result;
}

function x402Header(target, extension = discoveryExtension(), overrides = {}, resourceOverrides = {}) {
  return Buffer.from(JSON.stringify({
    x402Version: 2,
    resource: { url: target, description: "fixture", mimeType: "application/json", ...resourceOverrides },
    accepts: [{
      scheme: "exact",
      network: "eip155:8453",
      amount: "50000",
      asset: ASSET,
      payTo: RECIPIENT,
      maxTimeoutSeconds: 300,
      ...overrides,
    }],
    extensions: { bazaar: extension },
  })).toString("base64url");
}

function mppHeader(overrides = {}, realm = "example.com") {
  const request = Buffer.from(JSON.stringify({
    amount: "50000",
    currency: ASSET,
    recipient: RECIPIENT,
    methodDetails: { chainId: 8453, decimals: 6, credentialTypes: ["authorization"] },
    ...overrides,
  })).toString("base64url");
  return `Payment id="fixture", realm="${realm}", method="evm", intent="charge", request="${request}", expires="2099-08-10T00:00:00.000Z"`;
}

function documents() {
  const parameters = [{ name: "url", in: "query", required: true, schema: { type: "string", example: "https://example.com" } }];
  return {
    x402Document: {
      openapi: "3.1.0",
      info: { title: "fixture", version: "1.0.0" },
      paths: {
        "/read": { get: { parameters, responses: { 200: { content: { "application/json": { schema: { type: "object", required: ["ok", "data"], properties: { ok: { type: "boolean" }, data: { type: "object", required: ["value"], properties: { value: { type: "number" } } } } } } } } }, "x-payment-info": { price: { amount: "0.05", currency: "USD" }, protocols: [{ x402: { asset: ASSET, network: "eip155:8453", scheme: "exact" } }] } } },
      },
    },
    mppDocument: {
      openapi: "3.1.0",
      info: { title: "fixture", version: "1.0.0" },
      paths: {
        "/read": { get: { parameters, "x-payment-info": { offers: [
          { amount: "50000", currency: ASSET, method: "evm", intent: "charge", recipient: RECIPIENT, network: "eip155:8453", methodDetails: { chainId: 8453, decimals: 6 } },
          { amount: "50000", currency: ASSET, method: "x402", intent: "exact", payTo: RECIPIENT, network: "eip155:8453", scheme: "exact" },
        ] } } },
      },
    },
  };
}

function multichainDocuments() {
  const result = documents();
  const x402Operation = result.x402Document.paths["/read"].get;
  const mppOperation = result.mppDocument.paths["/read"].get;
  x402Operation.parameters = [];
  mppOperation.parameters = [];
  result.x402Document.paths = { "/api/unemployment-rate": { get: x402Operation } };
  result.mppDocument.paths = { "/api/unemployment-rate": { get: mppOperation } };
  for (const offer of mppOperation["x-payment-info"].offers) {
    offer.amount = "10000";
    offer.currency = MULTICHAIN_BASE_ASSET;
    offer.network = "eip155:8453";
    if (offer.method === "evm") offer.recipient = MULTICHAIN_BASE_RECIPIENT;
    if (offer.method === "x402") offer.payTo = MULTICHAIN_BASE_RECIPIENT;
  }
  return result;
}

function postDocuments({ requireAttributes = false } = {}) {
  const responseSchema = {
    type: "object",
    required: ["data"],
    properties: {
      data: {
        type: "object",
        ...(requireAttributes ? { required: ["attributes"] } : {}),
        properties: { attributes: { type: "object" } },
      },
    },
  };
  return {
    x402Document: {
      openapi: "3.1.0",
      info: { title: "fixture", version: "1.0.0" },
      paths: {
        "/simulate": {
          post: {
            requestBody: { required: true, content: { "application/json": { schema: { type: "object", required: ["address"], properties: { address: { type: "string" } } } } } },
            responses: { 200: { content: { "application/json": { schema: responseSchema } } } },
            "x-payment-info": { price: { amount: "0.01", currency: "USD" }, protocols: [{ x402: {} }, { mpp: {} }] },
          },
        },
      },
    },
  };
}

function requestFixture({ extension, xOverrides, mppOverrides, resourceUrl, resourceOverrides, link } = {}) {
  return async (url) => ({
    status: 402,
    headers: {
      "payment-required": x402Header(resourceUrl || url.toString(), extension || discoveryExtension(), xOverrides, resourceOverrides),
      "www-authenticate": mppHeader(mppOverrides),
      ...(link ? { link } : {}),
    },
    body: Buffer.alloc(0),
  });
}

test("rejects private addresses and credential-like query parameters", () => {
  assert.equal(isPublicAddress("8.8.8.8"), true);
  assert.equal(isPublicAddress("127.0.0.1"), false);
  assert.equal(isPublicAddress("169.254.169.254"), false);
  assert.equal(isPublicAddress("::1"), false);
  assert.equal(isPublicAddress("fc00::1"), false);
  assert.equal(isPublicAddress("ff02::1"), false);
  assert.equal(isPublicAddress("::ffff:127.0.0.1"), false);
  assert.equal(isPublicAddress("2606:4700:4700::1111"), true);
  assert.throws(() => buildAuditTarget("https://example.com", "/read", {
    parameters: [{ name: "api_key", in: "query", required: true, schema: { type: "string" } }],
  }), /unsafe required query parameter/);
  assert.throws(() => buildAuditTarget("https://example.com", "//other.example/read", {}), /unsafe route/);
  assert.throws(() => buildAuditTarget("https://example.com", "/a/%2e%2e/read", {}), /unsafe route/);
});

test("GET probes include inherited and locally referenced required parameters", async () => {
  const { x402Document } = documents();
  const path = x402Document.paths["/read"];
  const required = (name, example) => ({ name, in: "query", required: true, example });
  path.parameters = [required("url", "https://old.example/"), { $ref: "#/components/parameters/Locale" }];
  path.get.parameters = [{ $ref: "#/components/parameters/Target" }];
  x402Document.components = { parameters: {
    Locale: required("locale", "en-US"),
    Target: { $ref: "#/components/parameters/ActualTarget" },
    ActualTarget: required("url", "https://changed.example/?a=b"),
  } };
  const observed = [];
  const respond = requestFixture();
  const report = await auditIntegrity({ origin: "https://example.com", x402Document,
    requestImpl: (url) => { observed.push(url.href); return respond(url); } });
  assert.deepEqual(observed, ["https://example.com/read?locale=en-US&url=https%3A%2F%2Fchanged.example%2F%3Fa%3Db"]);
  assert.deepEqual(report.routes[0].queryKeys, ["locale", "url"]);
  assert.equal(report.routes[0].runtimeChallengeVerified, true);
  assert.doesNotMatch(JSON.stringify(report), /changed\.example/);
});

test("unsupported or unsafe required inputs prevent a live quote probe", async () => {
  for (const [input, components, reason] of [
    [{ $ref: "https://other.example/parameters.json#/URL" }, {}, /unsupported parameter reference/],
    [{ $ref: "#/components/parameters/Missing" }, {}, /unresolved parameter reference/],
    [{ $ref: "#/components/parameters/A" }, { A: { $ref: "#/components/parameters/A" } }, /cyclic or excessive parameter references/],
    [{ $ref: "#/components/parameters/Secret" }, { Secret: { name: "api_key", in: "query", required: true, example: "do-not-send" } }, /unsafe required query parameter/],
    [{ name: "tenant", in: "header", required: true, example: "do-not-send" }, {}, /unsupported required parameter location/],
  ]) {
    const { x402Document } = documents();
    x402Document.paths["/read"].parameters = [input];
    x402Document.components = { parameters: components };
    let requested = 0;
    const report = await auditIntegrity({ origin: "https://example.com", x402Document,
      requestImpl: async () => { requested++; throw new Error("must not probe"); } });
    assert.equal(requested, 0);
    assert.equal(report.routes[0].runtimeChallengeVerified, false);
    assert.equal(report.routes[0].probe.reason, "target_not_constructible");
    assert.match(report.routes[0].findings[0], reason);
    assert.doesNotMatch(JSON.stringify(report), /do-not-send|other\.example/);
  }
});

test("MPP-only targets use the parameters in their own document", async () => {
  const { x402Document, mppDocument } = documents();
  const path = mppDocument.paths["/read"];
  x402Document.paths = {};
  path.get["x-payment-info"].offers = path.get["x-payment-info"].offers.slice(0, 1);
  path.parameters = [{ $ref: "#/components/parameters/Asset" }];
  path.get.parameters = [];
  mppDocument.components = { parameters: { Asset: { name: "asset", in: "query", required: true, example: "example-asset" } } };
  const observed = [];
  const report = await auditIntegrity({ origin: "https://example.com", x402Document, mppDocument,
    requestImpl: async (url) => {
      observed.push(url.href);
      return { status: 402, headers: { "www-authenticate": mppHeader() }, body: Buffer.alloc(0) };
    } });
  assert.deepEqual(observed, ["https://example.com/read?asset=example-asset"]);
  assert.deepEqual(report.routes[0].queryKeys, ["asset"]);
  assert.equal(report.routes[0].runtimeChallengeVerified, true);
});

test("rejects unsafe origins and mixed public-private DNS answers", async () => {
  assert.throws(() => normalizeOrigin("https://user:password@example.com"), /credential-free HTTPS origin/);
  assert.throws(() => normalizeOrigin("https://example.com:8443"), /credential-free HTTPS origin/);
  assert.throws(() => normalizeOrigin("https://example.com/path"), /credential-free HTTPS origin/);
  assert.throws(() => normalizeOrigin("https://127.0.0.1"), /not public/);

  await assert.rejects(
    resolvePublicHost("example.com", async () => [
      { address: "8.8.8.8", family: 4 },
      { address: "127.0.0.1", family: 4 },
    ]),
    /non-public address/,
  );
  assert.deepEqual(
    await resolvePublicHost("example.com", async () => [
      { address: "2606:4700:4700::1111", family: 6 },
      { address: "8.8.8.8", family: 4 },
    ]),
    [
      { address: "8.8.8.8", family: 4 },
      { address: "2606:4700:4700::1111", family: 6 },
    ],
  );
});

test("official Bazaar validation also enforces example against schema", () => {
  assert.deepEqual(validateBazaarContract(discoveryExtension()), { valid: true, findings: [] });
  const invalid = validateBazaarContract(discoveryExtension({ invalidOutput: true }));
  assert.equal(invalid.valid, false);
  assert.ok(invalid.findings.some((finding) => finding.startsWith("bazaar_output_example_invalid")));
  const legacy = validateBazaarContract(discoveryExtension({ legacyOutputSchema: true }));
  assert.equal(legacy.valid, false);

  const badFormat = discoveryExtension();
  badFormat.schema.properties.input.properties.queryParams.properties.url.format = "uri";
  badFormat.schema.properties.input.properties.queryParams.properties.format = { type: "string" };
  badFormat.schema.properties.input.properties.queryParams.required.push("format");
  badFormat.info.input.queryParams.url = "not a uri";
  badFormat.info.input.queryParams.format = "json";
  const formatted = validateBazaarContract(badFormat);
  assert.equal(formatted.valid, false);
  assert.ok(formatted.findings.some((finding) => finding.includes("bazaar_input_example_invalid") && finding.includes("format")));
});

test("parses public x402 and MPP economics without retaining opaque state", () => {
  const target = "https://example.com/read?url=https%3A%2F%2Fexample.com";
  const x402 = parseX402Challenge(x402Header(target));
  const mpp = parseMppChallenges(mppHeader());
  assert.equal(x402.accepts[0].amountAtomic, "50000");
  assert.equal(x402.payload.resource.url, target);
  assert.equal(mpp.offers[0].recipient, RECIPIENT.toLowerCase());
  assert.equal(mpp.offers[0].network, "eip155:8453");
});

test("rejects protocol-invalid x402 resource metadata before economics promotion", async () => {
  const tags = ["generic", "common", "shared", "tool", "api", "overflow"];
  const target = "https://example.com/read?url=https%3A%2F%2Fexample.com";
  const parsed = parseX402Challenge(x402Header(target, discoveryExtension(), {}, { tags }));
  assert.equal(parsed.errorCode, "x402_payment_required_schema_invalid");
  assert.equal(parsed.accepts, undefined);

  const report = await auditIntegrity({
    origin: "https://example.com",
    ...documents(),
    requestImpl: requestFixture({ resourceOverrides: { tags } }),
  });
  assert.equal(report.ok, false);
  assert.ok(report.routes[0].findings.includes("x402_payment_required_schema_invalid"));
  assert.equal(report.routes[0].protocols.includes("x402"), false);
  assert.equal(report.safety.paymentSigned, false);
  assert.equal(report.safety.paymentSent, false);
});

test("parses a frozen Base, Solana, Stellar, and Algorand x402 v2 challenge by network family", () => {
  const x402 = parseX402Challenge(FROZEN_MULTICHAIN_X402_V2_HEADER);
  assert.equal(x402.error, undefined);
  assert.equal(x402.accepts.length, 13);

  for (let index = 0; index < 10; index += 1) {
    assert.equal(x402.accepts[index].asset, FROZEN_MULTICHAIN_X402_V2_CHALLENGE.accepts[index].asset.toLowerCase());
    assert.equal(x402.accepts[index].recipient, FROZEN_MULTICHAIN_X402_V2_CHALLENGE.accepts[index].payTo.toLowerCase());
  }
  assert.deepEqual(x402.accepts.slice(10).map(({ network, asset, recipient }) => ({ network, asset, recipient })), [
    {
      network: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
      asset: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
      recipient: "J7aN3PLJnTCF5qpEnvJHJsnCjcGuqC2rYtEM8Gv3xwg",
    },
    {
      network: "stellar:pubnet",
      asset: "CCW67TSZV3SSS2HXMBQ5JFGCKJNXKZM7UQUWUZPUTHXSTZLEO7SJMI75",
      recipient: "GDNJXCKW7ZM7GEEVP674TWPU26YJNBQ2FI4ZIPRKTPTNUEJMDHFJWWRL",
    },
    {
      network: "algorand:wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8=",
      asset: "31566704",
      recipient: "C7IIHG7SPLPZ5H7ZT6HW3UV2OQMQQE6Y2HBNGZXSLRJULE42BEE2OY2XIE",
    },
  ]);

  const namespaceCase = structuredClone(FROZEN_MULTICHAIN_X402_V2_CHALLENGE);
  namespaceCase.accepts[10].network = "SoLaNa:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";
  namespaceCase.accepts[0].network = "EIP155:8453";
  const normalized = parseX402Challenge(Buffer.from(JSON.stringify(namespaceCase)).toString("base64url"));
  assert.equal(normalized.accepts[0].network, "eip155:8453");
  assert.equal(normalized.accepts[10].network, "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp");
  assert.deepEqual(normalized.payload, namespaceCase);
});

test("keeps official validation around the exact legacy Algorand mainnet alias", () => {
  const challenge = structuredClone(FROZEN_MULTICHAIN_X402_V2_CHALLENGE);
  const legacyOffer = challenge.accepts.at(-1);
  const canonicalNetwork = "algorand:wGHE2Pwdvd7S12BL5FaOP20EGYesN73k";
  const parse = (payload) => parseX402Challenge(Buffer.from(JSON.stringify(payload)).toString("base64url"));
  const canonical = parse({ ...challenge, accepts: [{ ...legacyOffer, network: canonicalNetwork }] });
  assert.equal(canonical.accepts[0].network, canonicalNetwork);

  const legacy = parse({ ...challenge, accepts: [legacyOffer] });
  assert.equal(legacy.accepts[0].network, legacyOffer.network);
  assert.equal(legacy.payload.accepts[0].network, legacyOffer.network);

  for (const invalid of [
    { accepts: [{ ...legacyOffer, network: legacyOffer.network.replace("kit8=", "kit4=") }] },
    { accepts: [{ ...legacyOffer, maxTimeoutSeconds: 0 }] },
    { accepts: Array(1025).fill(legacyOffer) },
    { resource: { description: "missing required URL" } },
    { extensions: [] },
  ]) {
    assert.equal(parse({ ...challenge, ...invalid }).errorCode, "x402_payment_required_schema_invalid");
  }
});

test("audits the frozen multichain PAYMENT-REQUIRED header with a zero-byte body", async () => {
  let requests = 0;
  const report = await auditIntegrity({
    origin: "https://agent402.tools",
    ...multichainDocuments(),
    requestImpl: async (url) => {
      requests += 1;
      assert.equal(url.toString(), MULTICHAIN_RESOURCE);
      return {
        status: 402,
        headers: {
          "payment-required": FROZEN_MULTICHAIN_X402_V2_HEADER,
          "www-authenticate": mppHeader({
            amount: "10000",
            currency: MULTICHAIN_BASE_ASSET,
            recipient: MULTICHAIN_BASE_RECIPIENT,
          }, "agent402.tools"),
        },
        body: Buffer.alloc(0),
      };
    },
  });
  assert.equal(requests, 1);
  assert.equal(report.ok, true);
  assert.deepEqual(report.routes[0].protocols, ["mpp", "x402"]);
  assert.equal(report.routes[0].findings.includes("x402_challenge_invalid"), false);
  assert.deepEqual(report.routes[0].economics.x402, {
    amountAtomic: "10000",
    asset: "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
    network: "eip155:8453",
    recipient: "0xabf4fabd7c416fb67202e5f9002389fc75e2a9d0",
    decimals: null,
    method: "x402",
    intent: "exact",
    scheme: "exact",
  });
  assert.equal(report.safety.credentialsUsed, false);
  assert.equal(report.safety.paymentSigned, false);
  assert.equal(report.safety.paymentSent, false);
});

test("fails the entire mixed x402 challenge when one network-family identifier is malformed", () => {
  const cases = [
    ["missing non-EVM recipient", 10, (offer) => { delete offer.payTo; }],
    ["whitespace identifier", 10, (offer) => { offer.asset = "EPjF Wdd5"; }],
    ["control identifier", 11, (offer) => { offer.asset = "USDC\u0000"; }],
    ["trailing newline identifier", 11, (offer) => { offer.asset = "USDC\n"; }],
    ["oversized identifier", 12, (offer) => { offer.asset = "A".repeat(257); }],
    ["malformed EVM recipient", 0, (offer) => { offer.payTo = "0x1234"; }],
    ["namespace-only EVM network", 0, (offer) => { offer.network = "eip155"; }],
    ["namespace-only Solana network", 10, (offer) => { offer.network = "solana"; }],
  ];
  for (const [name, index, mutate] of cases) {
    const challenge = structuredClone(FROZEN_MULTICHAIN_X402_V2_CHALLENGE);
    mutate(challenge.accepts[index]);
    const parsed = parseX402Challenge(Buffer.from(JSON.stringify(challenge)).toString("base64url"));
    assert.match(parsed.error, /official protocol schema|invalid x402 economics/, name);
    assert.ok(["x402_payment_required_schema_invalid", "x402_challenge_invalid"].includes(parsed.errorCode), name);
    assert.equal(parsed.accepts, undefined, name);
  }
});

test("MPP-only GET retains every exact Tempo offer without requiring an x402 header", async () => {
  const ousd = "0x20c0000000000000000000006a37DA5C996874BE";
  const usdc = "0x20C000000000000000000000b9537d11c60E8b50";
  const op = documents().x402Document;
  op.paths["/read"].get["x-payment-info"] = { offers: [
    { method: "tempo", intent: "charge", amount: "5000", currency: ousd, recipient: RECIPIENT },
  ] };
  const header = (currency, chainId = 4217, realm = "example.com") => {
    const request = Buffer.from(JSON.stringify({
      currency, recipient: RECIPIENT, amount: "5000", methodDetails: { chainId, feePayer: true },
    })).toString("base64url");
    return 'Payment id="fixture", realm="' + realm + '", method="tempo", intent="charge", request="' +
      request + '", expires="2099-08-10T00:00:00.000Z", opaque="not_public"';
  };
  const run = (headers, extra = {}) => auditIntegrity({
    origin: "https://example.com", x402Document: op, route: "/read",
    requestImpl: async () => ({ status: 402, headers, body: Buffer.alloc(0) }), ...extra,
  });
  const good = { "www-authenticate": [header(usdc), header(ousd)].join(", ") };
  const report = await run(good);
  assert.equal(report.ok, true);
  assert.equal(report.routes[0].runtimeChallengeVerified, true);
  assert.deepEqual(report.routes[0].protocols, ["mpp"]);
  assert.deepEqual(report.routes[0].economics.mppOffers.map(o => [o.network, o.asset]),
    [["eip155:4217", usdc.toLowerCase()], ["eip155:4217", ousd.toLowerCase()]]);
  assert.equal(JSON.stringify(report).includes("not_public"), false);
  for (const headers of [{}, { "www-authenticate": header(ousd, "4217") },
    { "www-authenticate": header(ousd, 4217, "another.example") },
    { "www-authenticate": header(ousd).replace('Payment id="fixture"', 'Basic id="fixture"') },
    { "www-authenticate": header(ousd).replace('id="fixture"', 'id="first", id="duplicate"') }]) {
    const invalid = await run(headers);
    assert.equal(invalid.ok, false);
    assert.equal(invalid.routes[0].runtimeChallengeVerified, false);
  }
  const wrongAsset = await run({ "www-authenticate": header(usdc) });
  assert.ok(wrongAsset.routes[0].findings.includes("mpp_declaration_runtime_mismatch"));
  assert.equal(wrongAsset.routes[0].runtimeChallengeVerified, true);
  const wrongChain = structuredClone(op);
  wrongChain.paths["/read"].get["x-payment-info"].offers[0].methodDetails = { chainId: 42431 };
  assert.ok((await run(good, { x402Document: wrongChain })).routes[0].findings.includes("mpp_declaration_runtime_mismatch"));
  const malformedX402 = await run({ ...good, "payment-required": "bad" });
  assert.equal(malformedX402.ok, false);
  assert.equal((await run(good, { requireBazaar: true })).ok, false);
  const strict = await run(good, { quoteTransport: 8190 });
  assert.equal(strict.quoteTransport.ok, false);
  assert.equal(strict.routes[0].quoteTransport.reason, "raw_headers_unavailable");
});

test("auditOrigin still probes once after an ordinary MPP 404 or valid pair", async () => {
  const { x402Document, mppDocument } = documents();
  x402Document.paths["/read"].get.parameters = [];
  for (const status of [404, 200]) {
    const calls = [];
    const report = await auditOrigin({
      origin: "https://seller.example", route: "/read", requiredPaths: ["data.value"],
      requestImpl: async (url) => {
        calls.push(url.pathname);
        if (calls.length === 1) return { status: 200, body: Buffer.from(JSON.stringify(x402Document)) };
        if (calls.length === 2) return { status, body: Buffer.from(JSON.stringify(status === 200 ? mppDocument : {})) };
        const headers = { "payment-required": x402Header(url.href) };
        if (status === 200) headers["www-authenticate"] = mppHeader({}, url.hostname);
        return { status: 402, headers, body: Buffer.alloc(0) };
      },
    });
    assert.deepEqual(calls, ["/openapi.json", "/mpp-openapi.json", "/read"]);
    assert.equal(report.ok, true);
    assert.deepEqual(report.routes[0].protocols, status === 200 ? ["mpp", "x402"] : ["x402"]);
  }
});

test("passes a dual-rail declaration bound to the full runtime request", async () => {
  const report = await auditIntegrity({
    origin: "https://example.com",
    ...documents(),
    requestImpl: requestFixture(),
  });
  assert.equal(report.ok, true);
  assert.equal(report.schemaVersion, "agent-payment-integrity.audit.v5");
  assert.equal(report.machineBuyable, true);
  assert.equal(report.routeCount, 1);
  assert.deepEqual(report.routes[0].protocols, ["mpp", "x402"]);
  assert.deepEqual(report.routes[0].findings, []);
  assert.equal(report.routes[0].responseContract.schemaVersion, "agent-payment-policy.response-contract-report.v2");
  assert.equal(report.routes[0].responseContract.decision, "admissible");
  assert.deepEqual(report.routes[0].responseContract.requiredPaths, ["data", "data.value", "ok"]);
  assert.equal("schema" in report.routes[0].responseContract, false);
  assert.deepEqual(report.routes[0].discovery.bazaar, { present: true, valid: true });
  assert.deepEqual(report.safety, {
    credentialsUsed: false,
    paymentSigned: false,
    paymentSent: false,
    redirectsAllowed: false,
    dnsPinned: true,
    rawPaymentHeadersRetained: false,
    opaqueStateRetained: false,
    queryValuesRetained: false,
  });
});

test("a 402 is not a verified quote without the applicable parsers and bindings", async () => {
  const quote = (target) => x402Header(target.href);
  const probes = [
    ["unrecognized 402", () => ({})],
    ["malformed x402", () => ({ "payment-required": "invalid", "www-authenticate": mppHeader() })],
    ["malformed declared MPP", (target) => ({ "payment-required": quote(target), "www-authenticate": "invalid" })],
    ["unbound x402", () => ({ "payment-required": x402Header("https://example.com/read"), "www-authenticate": mppHeader() })],
    ["wrong MPP realm", (target) => ({ "payment-required": quote(target), "www-authenticate": mppHeader({}, "other.example") })],
  ];
  for (const [label, headers] of probes) {
    const report = await auditIntegrity({ origin: "https://example.com", ...documents(),
      requestImpl: async (target) => ({ status: 402, headers: headers(target), body: Buffer.alloc(0) }),
    });
    assert.equal(report.routes[0].runtimeChallengeVerified, false, label);
    assert.equal(report.machineBuyable, false, label);
  }
  const report = await auditIntegrity({ origin: "https://example.com", x402Document: documents().x402Document,
    requestImpl: async (target) => ({ status: 402, headers: { "payment-required": quote(target) }, body: Buffer.alloc(0) }),
  });
  assert.equal(report.routes[0].runtimeChallengeVerified, true);
  assert.equal(report.machineBuyable, true);
});

test("identifies a declared no-payment, zero-amount Tempo challenge without qualifying a purchase", async () => {
  const x402Document = documents().x402Document;
  x402Document.paths["/read"].get["x-payment-info"] = { authMode: "none" };
  const challenge = (amount = "0", realm) => mppHeader({ amount,
    currency: "0x20C000000000000000000000b9537d11c60E8b50", methodDetails: { chainId: 4217 },
  }, realm).replace('method="evm"', 'method="tempo"');
  const run = (header, { status = 402, x402, declaration, mppDocument } = {}) => {
    const doc = structuredClone(x402Document);
    if (declaration) doc.paths["/read"].get["x-payment-info"] = declaration;
    return auditIntegrity({ origin: "https://example.com", x402Document: doc, mppDocument,
      requestImpl: async (target) => ({ status, headers: { "www-authenticate": header,
        ...(x402 && { "payment-required": x402 === true ? x402Header(target.href) : x402 }) }, body: Buffer.alloc(0) }),
    });
  };
  const result = await run(challenge());
  assert.deepEqual(result.routes[0].findings, ["zero_amount_mpp_challenge_not_paid"]);
  assert.equal(result.routes[0].runtimeChallengeVerified, false);
  assert.equal(result.routes[0].economics.mpp, null);
  assert.equal(result.machineBuyable, false);
  assert.match(parseMppChallenges(challenge()).error, /invalid MPP economics/);
  for (const [header, options] of [
    [challenge("1"), {}], [challenge("0", "other.example"), {}],
    [challenge().replace("2099-08", "2020-08"), {}],
    [[challenge(), challenge("1")].join(", "), {}],
    [challenge(), { status: 200 }], [challenge(), { x402: "malformed" }],
    [challenge(), { declaration: { authMode: "required" } }],
    [challenge(), { mppDocument: documents().mppDocument }],
  ]) {
    const invalid = await run(header, options);
    assert.equal(invalid.routes[0].findings.includes("zero_amount_mpp_challenge_not_paid"), false);
    assert.equal(invalid.machineBuyable, false);
  }
  const conflict = await run(challenge(), { x402: true });
  assert.deepEqual(conflict.routes[0].findings, ["non_paid_declaration_live_paid_challenge"]);
  assert.equal(conflict.machineBuyable, false);
});

test("treats an omitted optional Bazaar extension as a discovery state, not a payment-integrity failure", async () => {
  const requestImpl = async (url) => ({
    status: 402,
    headers: {
      "payment-required": Buffer.from(JSON.stringify({
        x402Version: 2,
        resource: { url: url.pathname + url.search, description: "fixture", mimeType: "application/json" },
        accepts: [{ scheme: "exact", network: "eip155:8453", amount: "50000", asset: ASSET, payTo: RECIPIENT, maxTimeoutSeconds: 300 }],
      })).toString("base64url"),
      "www-authenticate": mppHeader(),
    },
    body: Buffer.alloc(0),
  });
  const report = await auditIntegrity({ origin: "https://example.com", ...documents(), requestImpl });
  assert.equal(report.ok, true);
  assert.deepEqual(report.policy, { requireBazaar: false, requirePurchaseEvidence: false });
  assert.deepEqual(report.routes[0].discovery.bazaar, { present: false, valid: null });
  assert.equal(report.routes[0].findings.includes("bazaar_extension_missing"), false);

  const strict = await auditIntegrity({ origin: "https://example.com", ...documents(), requireBazaar: true, requestImpl });
  assert.equal(strict.ok, false);
  assert.deepEqual(strict.policy, { requireBazaar: true, requirePurchaseEvidence: false });
  assert.ok(strict.routes[0].findings.includes("bazaar_extension_missing"));
});

test("audits one exact declared route and rejects absent, unsafe, or excessive selections", async () => {
  const exact = await auditIntegrity({
    origin: "https://example.com",
    ...documents(),
    route: "/read",
    maxRoutes: 1,
    requestImpl: requestFixture(),
  });
  assert.equal(exact.ok, true);
  assert.deepEqual(exact.selection, { route: "/read", method: "GET", requiredPaths: [], maxRoutes: 1, availableRouteCount: 1 });
  assert.equal(exact.routeCount, 1);

  await assert.rejects(
    auditIntegrity({ origin: "https://example.com", ...documents(), route: "/missing", requestImpl: requestFixture() }),
    /not declared/,
  );
  await assert.rejects(
    auditIntegrity({ origin: "https://example.com", ...documents(), route: "//other.example/read", requestImpl: requestFixture() }),
    /exact absolute path/,
  );
  await assert.rejects(
    auditIntegrity({ origin: "https://example.com", ...documents(), maxRoutes: 65, requestImpl: requestFixture() }),
    /from 1 to 64/,
  );

  const expanded = documents();
  expanded.x402Document.paths["/second"] = expanded.x402Document.paths["/read"];
  await assert.rejects(
    auditIntegrity({ origin: "https://example.com", ...expanded, maxRoutes: 1, requestImpl: requestFixture() }),
    /route count exceeds 1/,
  );
});

test("audits POST response contracts without transmitting the target request", async () => {
  let requests = 0;
  const missing = await auditIntegrity({
    origin: "https://api.example.com",
    ...postDocuments(),
    method: "POST",
    route: "/simulate",
    requiredPaths: ["data.attributes"],
    maxRoutes: 1,
    requestImpl: async () => { requests += 1; throw new Error("must not send"); },
  });
  assert.equal(requests, 0);
  assert.equal(missing.ok, false);
  assert.equal(missing.machineBuyable, false);
  assert.deepEqual(missing.selection.requiredPaths, ["data.attributes"]);
  assert.deepEqual(missing.routes[0].probe, { attempted: false, reason: "post_requires_explicit_non_secret_fixture" });
  assert.equal(missing.routes[0].runtimeChallengeVerified, false);
  assert.deepEqual(missing.routes[0].protocols, ["mpp", "x402"]);
  assert.ok(missing.routes[0].findings.includes("seller_response_required_path_missing:data.attributes"));
  assert.deepEqual(missing.routes[0].repairPlan, {
    mode: "advisory_openapi_repair",
    requiredPaths: ["data.attributes"],
    guaranteedPaths: [],
    actions: [{
      requiredPath: "data.attributes",
      action: "add_property_to_required",
      parentPath: "data",
      property: "attributes",
      propertyDeclared: true,
      propertyType: "object",
    }],
    complete: false,
    boundary: {
      schemaMutationApplied: false,
      propertyTypesInferred: false,
      sellerRuntimeVerified: false,
      statement: "Apply only after the seller confirms each property's real runtime type and semantics, then rerun integrity CI.",
    },
  });

  const complete = await auditIntegrity({
    origin: "https://api.example.com",
    ...postDocuments({ requireAttributes: true }),
    method: "POST",
    route: "/simulate",
    requiredPaths: ["data.attributes"],
    maxRoutes: 1,
    requestImpl: async () => { requests += 1; throw new Error("must not send"); },
  });
  assert.equal(requests, 0);
  assert.equal(complete.ok, true);
  assert.equal(complete.machineBuyable, false);
  assert.deepEqual(complete.routes[0].findings, []);
  assert.equal(complete.routes[0].repairPlan.complete, true);
  assert.deepEqual(complete.routes[0].repairPlan.guaranteedPaths, ["data.attributes"]);
});

test("requires exact runtime-linked purchase evidence and binds it to current OpenAPI", async () => {
  const baseline = await auditIntegrity({
    origin: "https://example.com",
    ...documents(),
    requestImpl: requestFixture(),
  });
  const contract = baseline.routes[0].responseContract;
  const manifest = createPurchaseEvidenceManifest({
    service: { origin: "https://example.com", version: "1.0.0" },
    protocols: ["x402", "mpp"],
    evidence: {},
    operations: [{
      method: "GET",
      path: "/read",
      effect: "read_only",
      output: {
        mediaType: "application/json",
        schemaDigest: contract.schemaDigest,
        requiredPaths: contract.requiredPaths,
        declaration: "seller_declared",
      },
      replay: {},
      receipt: { runtimeValidationRequired: true },
    }],
    boundary: {},
  });
  const manifestUrl = "https://example.com/.well-known/agent-payment-evidence.json";
  const link = `<${manifestUrl}>; rel="describedby ${PURCHASE_EVIDENCE_RELATION}"; type="application/json"`;
  const verified = await auditIntegrity({
    origin: "https://example.com",
    ...documents(),
    requirePurchaseEvidence: true,
    requestImpl: requestFixture({ link }),
    purchaseEvidenceLoader: async (url) => {
      assert.equal(url, manifestUrl);
      return manifest;
    },
  });
  assert.equal(verified.ok, true);
  assert.deepEqual(verified.routes[0].purchaseEvidence, {
    status: "verified",
    source: "runtime_402",
    relation: PURCHASE_EVIDENCE_RELATION,
    manifestUrl,
    manifestDigest: manifest.manifestDigest,
    serviceVersion: "1.0.0",
    responseSchemaDigest: contract.schemaDigest,
    requiredPaths: contract.requiredPaths,
    declaration: "seller_declared",
  });
  const transport = await auditIntegrity({
    origin: "https://example.com",
    ...documents(),
    requirePurchaseEvidence: true,
    quoteTransport: 1,
    requestImpl: async (url) => {
      const response = await requestFixture({ link })(url);
      return { ...response, quoteFields: ["Payment-Required", response.headers["payment-required"]] };
    },
    purchaseEvidenceLoader: async () => manifest,
  });
  assert.equal(transport.quoteTransport.ok, false);
  const { quoteTransport, ...contractRoute } = transport.routes[0];
  assert.equal(quoteTransport.status, "over_budget");
  assert.deepEqual(contractRoute, {
    ...verified.routes[0],
    responseContract: { ...verified.routes[0].responseContract, evaluatedAt: contractRoute.responseContract.evaluatedAt },
  });

  // A verified seller manifest describes the seller's actual contract. It
  // does not guarantee that contract satisfies every caller's requested paths.
  const unmet = await auditIntegrity({
    origin: "https://example.com",
    ...documents(),
    requiredPaths: ["data.missing"],
    requirePurchaseEvidence: true,
    requestImpl: requestFixture({ link }),
    purchaseEvidenceLoader: async () => manifest,
  });
  assert.equal(unmet.ok, false);
  assert.equal(unmet.machineBuyable, false);
  assert.equal(unmet.routes[0].valid, false);
  assert.deepEqual(unmet.routes[0].findings, ["seller_response_required_path_missing:data.missing"]);
  assert.deepEqual(unmet.routes[0].purchaseEvidence, verified.routes[0].purchaseEvidence);

  const unrelated = await auditIntegrity({
    origin: "https://example.com",
    ...documents(),
    requirePurchaseEvidence: true,
    requestImpl: requestFixture({ link: '<https://example.com/openapi.json>; rel="describedby"' }),
    purchaseEvidenceLoader: async () => assert.fail("unrelated documentation must not be fetched"),
  });
  assert.ok(unrelated.routes[0].findings.includes("purchase_evidence_required"));

  const changed = structuredClone(manifest);
  changed.operations[0].output.schemaDigest = `sha256:${"f".repeat(64)}`;
  const rebuilt = createPurchaseEvidenceManifest(changed);
  const drifted = await auditIntegrity({
    origin: "https://example.com",
    ...documents(),
    requirePurchaseEvidence: true,
    requestImpl: requestFixture({ link }),
    purchaseEvidenceLoader: async () => rebuilt,
  });
  assert.ok(drifted.routes[0].findings.includes("purchase_evidence_response_contract_mismatch"));
});

test("scaffolds deterministic minimal purchase evidence only from a passing audit", async () => {
  const report = await auditIntegrity({
    origin: "https://example.com",
    ...documents(),
    requestImpl: requestFixture(),
  });
  const first = createPurchaseEvidenceScaffold({ report, serviceVersion: "1.0.0" });
  const second = createPurchaseEvidenceScaffold({ report, serviceVersion: "1.0.0" });
  assert.equal(first.manifestDigest, second.manifestDigest);
  assert.deepEqual(first.protocols, ["mpp", "x402"]);
  assert.deepEqual(first.evidence, {});
  assert.deepEqual(first.operations, [{
    method: "GET",
    path: "/read",
    effect: "read_only",
    output: {
      mediaType: "application/json",
      schemaDigest: report.routes[0].responseContract.schemaDigest,
      requiredPaths: ["data", "data.value", "ok"],
      declaration: "seller_declared",
    },
    replay: {},
    receipt: { runtimeValidationRequired: true },
  }]);
  assert.equal(first.boundary.claims, "seller_declared_until_independently_verified");
});

test("scaffolding fails closed on invalid reports and requires an explicit POST assertion", async () => {
  assert.throws(
    () => createPurchaseEvidenceScaffold({ report: { schemaVersion: SCHEMA_VERSION, ok: false }, serviceVersion: "1.0.0" }),
    /passing agent-payment-integrity audit/,
  );
  const postReport = await auditIntegrity({
    origin: "https://api.example.com",
    ...postDocuments({ requireAttributes: true }),
    method: "POST",
    route: "/simulate",
    requiredPaths: ["data.attributes"],
  });
  assert.equal(postReport.ok, true);
  assert.throws(
    () => createPurchaseEvidenceScaffold({ report: postReport, serviceVersion: "2.0.0" }),
    /explicit read-only assertion/,
  );
  const broadPostReport = structuredClone(postReport);
  broadPostReport.selection.route = null;
  assert.throws(
    () => createPurchaseEvidenceScaffold({ report: broadPostReport, serviceVersion: "2.0.0", assertReadOnlyPost: true }),
    /one exact explicitly selected route/,
  );
  const manifest = createPurchaseEvidenceScaffold({
    report: postReport,
    serviceVersion: "2.0.0",
    assertReadOnlyPost: true,
  });
  assert.equal(manifest.operations[0].method, "POST");
  assert.equal(manifest.operations[0].effect, "read_only");
});

test("verifies POST purchase evidence from the free OpenAPI entry point without sending POST", async () => {
  const declared = postDocuments({ requireAttributes: true });
  const baseline = await auditIntegrity({
    origin: "https://api.example.com",
    ...declared,
    method: "POST",
    route: "/simulate",
    requiredPaths: ["data.attributes"],
  });
  const contract = baseline.routes[0].responseContract;
  const manifest = createPurchaseEvidenceManifest({
    service: { origin: "https://api.example.com", version: "2.0.0" },
    protocols: ["x402", "mpp"],
    evidence: {},
    operations: [{
      method: "POST",
      path: "/simulate",
      effect: "read_only",
      output: {
        mediaType: "application/json",
        schemaDigest: contract.schemaDigest,
        requiredPaths: contract.requiredPaths,
        declaration: "seller_declared",
      },
      replay: {},
      receipt: { runtimeValidationRequired: true },
    }],
    boundary: {},
  });
  let sellerRequests = 0;
  const manifestUrl = "https://api.example.com/evidence.json";
  const report = await auditIntegrity({
    origin: "https://api.example.com",
    ...declared,
    method: "POST",
    route: "/simulate",
    requiredPaths: ["data.attributes"],
    requirePurchaseEvidence: true,
    purchaseEvidenceLink: `<${manifestUrl}>; rel="describedby ${PURCHASE_EVIDENCE_RELATION}"`,
    purchaseEvidenceLoader: async () => manifest,
    requestImpl: async () => { sellerRequests += 1; throw new Error("must not send seller POST"); },
  });
  assert.equal(sellerRequests, 0);
  assert.equal(report.ok, true);
  assert.equal(report.machineBuyable, false);
  assert.equal(report.routes[0].purchaseEvidence.status, "verified");
  assert.equal(report.routes[0].purchaseEvidence.source, "openapi_entrypoint");

  const unmet = await auditIntegrity({
    origin: "https://api.example.com",
    ...declared,
    method: "POST",
    route: "/simulate",
    requiredPaths: ["data.attributes", "data.missing"],
    requirePurchaseEvidence: true,
    purchaseEvidenceLink: `<${manifestUrl}>; rel="describedby ${PURCHASE_EVIDENCE_RELATION}"`,
    purchaseEvidenceLoader: async () => manifest,
    requestImpl: async () => { sellerRequests += 1; throw new Error("must not send seller POST"); },
  });
  assert.equal(sellerRequests, 0);
  assert.equal(unmet.ok, false);
  assert.equal(unmet.machineBuyable, false);
  assert.equal(unmet.routes[0].valid, false);
  assert.deepEqual(unmet.routes[0].findings, ["seller_response_required_path_missing:data.missing"]);
  assert.deepEqual(unmet.routes[0].purchaseEvidence, report.routes[0].purchaseEvidence);
});

test("returns bounded repair actions without inventing missing property types", async () => {
  const missingProperty = postDocuments();
  delete missingProperty.x402Document.paths["/simulate"].post.responses[200].content["application/json"].schema.properties.data.properties.attributes;
  const result = await auditIntegrity({
    origin: "https://api.example.com",
    ...missingProperty,
    method: "POST",
    route: "/simulate",
    requiredPaths: ["data.attributes.value"],
    maxRoutes: 1,
  });
  assert.deepEqual(result.routes[0].repairPlan.actions, [{
    requiredPath: "data.attributes.value",
    action: "define_and_require_property",
    parentPath: "data",
    property: "attributes",
    propertyDeclared: false,
    propertyType: null,
  }]);
  assert.equal(result.routes[0].repairPlan.boundary.propertyTypesInferred, false);
});

test("rejects unsafe POST method and required-path selections", async () => {
  await assert.rejects(auditIntegrity({ origin: "https://example.com", ...documents(), method: "DELETE" }), /GET or POST/);
  await assert.rejects(auditIntegrity({ origin: "https://example.com", ...documents(), requiredPaths: ["data..secret"] }), /safe dotted JSON paths/);
  await assert.rejects(auditIntegrity({ origin: "https://example.com", ...documents(), requiredPaths: Array(17).fill("data") }), /at most 16/);
});

test("fails seller CI when exact OpenAPI success output is absent or underconstrained", async () => {
  const absentDocuments = documents();
  delete absentDocuments.x402Document.paths["/read"].get.responses;
  const absent = await auditIntegrity({
    origin: "https://example.com",
    ...absentDocuments,
    requestImpl: requestFixture(),
  });
  assert.equal(absent.ok, false);
  assert.ok(absent.routes[0].findings.includes("seller_response_contract_absent"));

  const partialDocuments = documents();
  partialDocuments.x402Document.paths["/read"].get.responses[200].content["application/json"].schema = {
    type: "object",
    additionalProperties: true,
  };
  const partial = await auditIntegrity({
    origin: "https://example.com",
    ...partialDocuments,
    requestImpl: requestFixture(),
  });
  assert.equal(partial.ok, false);
  assert.ok(partial.routes[0].findings.includes("seller_response_contract_partial"));
});

test("local Response and root Schema Object references preserve exact inline evidence", async () => {
  const fixture = documents();
  const input = { origin: "https://example.com", ...fixture, requestImpl: requestFixture(), requiredPaths: ["data.value"] };
  const baseline = (await auditIntegrity(input)).routes[0];
  const operation = fixture.x402Document.paths["/read"].get;
  const schema = operation.responses[200].content["application/json"].schema;
  fixture.x402Document.components = {
    responses: { Success: { $ref: "#/components/responses/JSON" }, JSON: { content: { "application/json": { schema: { $ref: "#/components/schemas/Payload" } } } } },
    schemas: { Payload: { $ref: "#/components/schemas/Final" }, Final: schema },
  };
  operation.responses[200] = { $ref: "#/components/responses/Success", description: "Seller annotation" };
  const resolved = (await auditIntegrity(input)).routes[0];
  assert.equal(resolved.valid, true);
  assert.equal(resolved.responseContract.schemaDigest, baseline.responseContract.schemaDigest);
  assert.deepEqual(resolved.responseContract.requiredPaths, baseline.responseContract.requiredPaths);
  assert.deepEqual(resolved.repairPlan, baseline.repairPlan);

  // The live watch's generic envelope describes a deliverable but not a watch ID.
  fixture.x402Document.components.schemas.Final = {
    type: "object", required: ["deliverable"], properties: { deliverable: { description: "Item-specific payload" } },
  };
  const loose = (await auditIntegrity({ ...input, requiredPaths: ["deliverable.watch_id"] })).routes[0];
  assert.notEqual(loose.responseContract.decision, "absent");
  assert.equal(loose.valid, false);
  assert.ok(loose.findings.includes("seller_response_required_path_missing:deliverable.watch_id"));
  assert.equal(loose.repairPlan.actions[0].parentPath, "deliverable");
});

test("unresolved, external, cyclic and mixed schema references cannot grant output coverage", async () => {
  const fixture = documents();
  const operation = fixture.x402Document.paths["/read"].get;
  fixture.x402Document.components = {
    responses: { Loop: { $ref: "#/components/responses/Loop" } },
    schemas: { Good: operation.responses[200].content["application/json"].schema },
  };
  for (const value of [
    { $ref: "https://outside.example/other#/Success" },
    { $ref: "#/components/responses/Missing" },
    { $ref: "#/components/responses/Loop" },
    { $ref: "#/components/responses/__proto__" },
    { $ref: "#/components/schemas/Good" },
    { content: { "application/json": { schema: { $ref: "#/components/schemas/Good", not: {} } } } },
  ]) {
    operation.responses[200] = value;
    let requests = 0;
    const entry = (await auditIntegrity({ origin: "https://example.com", ...fixture, requiredPaths: ["data.value"],
      requestImpl: (target) => { requests++; assert.equal(target.origin, "https://example.com"); return requestFixture()(target); } })).routes[0];
    assert.equal(requests, 1);
    assert.equal(entry.valid, false);
    assert.ok(entry.findings.includes("seller_response_reference_unresolved"));
    assert.deepEqual(entry.responseContract.requiredPaths, []);
  }
});

test("fails closed on full-query drift and cross-rail economics drift", async () => {
  const fullQueryMismatch = await auditIntegrity({
    origin: "https://example.com",
    ...documents(),
    requestImpl: requestFixture({ resourceUrl: "https://example.com/read" }),
  });
  assert.ok(fullQueryMismatch.routes[0].findings.includes("x402_full_request_binding_mismatch"));

  const priceMismatch = await auditIntegrity({
    origin: "https://example.com",
    ...documents(),
    requestImpl: requestFixture({ mppOverrides: { amount: "60000" } }),
  });
  assert.ok(priceMismatch.routes[0].findings.includes("x402_mpp_economics_mismatch"));
  assert.ok(priceMismatch.routes[0].findings.includes("mpp_declaration_runtime_mismatch"));
});

test("accepts an exact root-relative resource binding and rejects scheme-relative or changed paths", async () => {
  const exact = await auditIntegrity({
    origin: "https://example.com",
    ...documents(),
    requestImpl: requestFixture({ resourceUrl: "/read?url=https%3A%2F%2Fexample.com" }),
  });
  assert.equal(exact.ok, true);

  for (const resourceUrl of [
    "//lookalike.example/read?url=https%3A%2F%2Fexample.com",
    "/other?url=https%3A%2F%2Fexample.com",
  ]) {
    const report = await auditIntegrity({
      origin: "https://example.com",
      ...documents(),
      requestImpl: requestFixture({ resourceUrl }),
    });
    assert.ok(report.routes[0].findings.includes("x402_full_request_binding_mismatch"));
  }
});

test("emits SARIF with controlled findings and no raw headers", async () => {
  const report = await auditIntegrity({
    origin: "https://example.com",
    ...documents(),
    requestImpl: requestFixture({ resourceUrl: "https://example.com/read" }),
  });
  const sarif = toSarif(report);
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].results[0].ruleId, "x402_full_request_binding_mismatch");
  assert.equal(sarif.runs[0].tool.driver.version, packageMetadata.version);
  assert.equal(JSON.stringify(sarif).includes("payment-required"), false);
});

test("quote transport separates the 12,436-byte quote from the contract verdict", async () => {
  const calls = [];
  const requestImpl = async (url, options) => {
    calls.push({ url: url.href, options });
    const response = await requestFixture()(url);
    const payload = JSON.parse(Buffer.from(response.headers["payment-required"], "base64url"));
    payload.resource.description = "synthetic-padding:";
    payload.resource.description += "a".repeat(9_327 - Buffer.byteLength(JSON.stringify(payload)));
    const value = Buffer.from(JSON.stringify(payload)).toString("base64");
    assert.equal(value.length, 12_436);
    return {
      ...response,
      headers: { ...response.headers, "payment-required": value },
      quoteFields: ["PAYMENT-REQUIRED", value],
    };
  };
  const options = { origin: "https://example.com", ...documents(), requireBazaar: true, requestImpl };
  const baseline = await auditIntegrity(options);
  assert.equal(baseline.ok, true);
  assert.equal(baseline.routes[0].runtimeChallengeVerified, true);
  assert.equal("quoteTransport" in baseline, false);
  assert.equal("quoteTransport" in baseline.routes[0], false);
  const gated = await auditIntegrity({ ...options, quoteTransport: 8_190 });
  assert.deepEqual(gated.quoteTransport, { maxLineBytes: 8_190, ok: false });
  const { quoteTransport, ...contract } = gated.routes[0];
  assert.deepEqual(contract, {
    ...baseline.routes[0],
    responseContract: { ...baseline.routes[0].responseContract, evaluatedAt: contract.responseContract.evaluatedAt },
  });
  assert.equal(gated.ok, true);
  assert.deepEqual(quoteTransport, { status: "over_budget", headerName: "payment-required", lineBytes: 12_454 });
  assert.deepEqual(calls.map(({ options }) => options.observeQuoteTransport), [undefined, true]);
  assert.doesNotMatch(JSON.stringify(gated), /synthetic-padding|YWFhYWFhYWFhYWFh/);
  const run = toSarif(gated).runs[0];
  assert.equal(run.results[0].ruleId, "x402_quote_transport_over_budget");
  assert.equal(run.properties.quoteTransport.routes[0].lineBytes, 12_454);
});

test("quote transport measures the alternate header and distinguishes missing, invalid and ambiguous evidence", async () => {
  const options = { origin: "https://example.com", ...documents(), quoteTransport: "measure" };
  for (const [name, fixture, expected] of [
    ["alternate", (value) => ["X-Payment-Required", value], { status: "measured", headerName: "x-payment-required" }],
    ["missing", () => [], { status: "unverified", reason: "field_missing" }],
    ["raw unavailable", () => undefined, { status: "unverified", reason: "raw_headers_unavailable" }],
    ["duplicates", (value) => ["Payment-Required", value, "PAYMENT-REQUIRED", value], { status: "unverified", reason: "multiple_fields" }],
    ["aliases", (value) => ["Payment-Required", value, "X-Payment-Required", value], { status: "unverified", reason: "multiple_fields" }],
    ["malformed", (value) => ["X-Payment-Required", value + ","], { status: "unverified", reason: "field_invalid", headerName: "x-payment-required" }],
    ["non-ASCII", (value) => ["X-Payment-Required", value + "é"], { status: "unverified", reason: "field_invalid", headerName: "x-payment-required" }],
  ]) {
    const report = await auditIntegrity({
      ...options,
      requestImpl: async (url) => {
        const response = await requestFixture()(url);
        const value = response.headers["payment-required"];
        const quoteFields = fixture(value);
        if (expected.headerName) {
          delete response.headers["payment-required"];
          response.headers[expected.headerName] = quoteFields[1];
          expected.lineBytes = expected.headerName.length + 2 + quoteFields[1].length;
        }
        return { ...response, quoteFields };
      },
    });
    assert.deepEqual(report.routes[0].quoteTransport, expected, name);
    assert.deepEqual(report.quoteTransport, { maxLineBytes: null, ok: expected.status === "measured" }, name);
  }
});

test("quote transport fails closed for contract-only POST and unobserved GET", async () => {
  const post = await auditIntegrity({
    origin: "https://example.com",
    ...postDocuments({ requireAttributes: true }),
    method: "POST",
    quoteTransport: 8_190,
    requestImpl: async () => assert.fail("must not send POST"),
  });
  assert.equal(post.ok, true);
  assert.equal(post.routes[0].runtimeChallengeVerified, false);
  assert.deepEqual(post.routes[0].quoteTransport, { status: "unverified", reason: "post_not_probed" });
  assert.equal(post.quoteTransport.ok, false);
  const get = await auditIntegrity({
    origin: "https://example.com",
    ...documents(),
    quoteTransport: 8_190,
    requestImpl: async () => { throw new Error("unavailable"); },
  });
  assert.deepEqual(get.routes[0].quoteTransport, { status: "unverified", reason: "request_failed" });
  assert.equal(get.quoteTransport.ok, false);
});


test("Solana economics use the maintained 32-byte base58 profile and preserve case", () => {
  const challenge = structuredClone(FROZEN_MULTICHAIN_X402_V2_CHALLENGE);
  const offer = challenge.accepts[10];
  challenge.accepts = [offer];
  const parse = () => parseX402Challenge(Buffer.from(JSON.stringify(challenge)).toString("base64url"));
  assert.equal(parse().error, undefined);
  assert.equal(parse().accepts[0].recipient, offer.payTo);
  // Address syntax includes off-curve addresses; this is not wallet ownership or balance verification.
  offer.payTo = "11111111111111111111111111111111";
  assert.equal(parse().error, undefined);
  for (const field of ["asset", "payTo"]) {
    const original = offer[field];
    for (const value of ["notAnAddress", "A".repeat(32), "z".repeat(44), "0".repeat(32),
      RECIPIENT, " J7aN3PLJnTCF5qpEnvJHJsnCjcGuqC2rYtEM8Gv3xwg", "J7aN3PLJnTCF5qpEnvJHJsnCjcGuqC2rYtEM8Gv3xwg\n"]) {
      offer[field] = value;
      const result = parse();
      assert.ok(result.error, `${field} invalid network-bound value ${value.length}`);
      assert.equal(result.accepts, undefined);
    }
    offer[field] = original;
  }
});

test("EVM economics reject Solana identifiers and keep existing EVM normalization", () => {
  const challenge = structuredClone(FROZEN_MULTICHAIN_X402_V2_CHALLENGE);
  const evm = challenge.accepts[0], solana = challenge.accepts[10];
  const parse = offer => parseX402Challenge(Buffer.from(JSON.stringify({...challenge, accepts:[offer]})).toString("base64url"));
  assert.equal(parse(evm).accepts[0].recipient, evm.payTo.toLowerCase());
  for (const field of ["asset", "payTo"]) {
    const result = parse({...evm,[field]:solana[field]});
    assert.ok(result.error); assert.equal(result.accepts, undefined);
  }
  assert.ok(parse({...solana, network:"eip155:8453"}).error);
  assert.ok(parse({...evm, network:solana.network}).error);
});
