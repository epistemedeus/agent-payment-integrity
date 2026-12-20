import dns from "node:dns/promises";
import https from "node:https";
import net from "node:net";

import Ajv2020 from "ajv/dist/2020.js";
import addFormats from "ajv-formats";
import ipaddr from "ipaddr.js";
import { isAddress as isSolanaAddress } from "@solana/addresses";
import {
  validateDiscoveryExtension,
  validateDiscoveryExtensionSpec,
} from "@x402/extensions/bazaar";
import { parsePaymentRequired, ResourceInfoSchema } from "@x402/core/schemas";
import {
  PURCHASE_EVIDENCE_RELATION,
  SCHEMAS as POLICY_SCHEMAS,
  createPurchaseEvidenceManifest,
  evaluateResponseContract,
  selectPurchaseEvidenceLink,
  verifyPurchaseEvidenceManifest,
} from "agent-payment-policy";
import packageMetadata from "./package.json" with { type: "json" };

export const SCHEMA_VERSION = "agent-payment-integrity.audit.v5";
export const TOOL_VERSION = packageMetadata.version;

const CREDENTIAL_KEY = /(?:^|[-_])(?:api[-_]?key|key|token|secret|password|credential|authorization|auth)(?:$|[-_])/i;
const ROUTE_PATTERN = /^\/[A-Za-z0-9._~!$&'()*+,;=:@%\/-]*$/;
const DECIMAL_INTEGER = /^(?:0|[1-9][0-9]{0,77})$/;
const EVM_ADDRESS = /^0x[0-9a-fA-F]{40}$/;
const NETWORK_NAMESPACE = /^[A-Za-z][A-Za-z0-9-]{0,31}$/;
const NON_PRINTABLE_PROTOCOL_IDENTIFIER = /[^\x21-\x7e]/;
const MAX_PROTOCOL_IDENTIFIER_BYTES = 256;
const DEFAULT_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_BYTES = 2_000_000;
const DEFAULT_MAX_ROUTES = 64;
const MAX_RESPONSE_HEADER_BYTES = 65_536;
const SUPPORTED_METHODS = new Set(["GET", "POST"]);
const REQUIRED_PATH = /^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){0,7}$/;
const X402_QUOTE_FIELDS = new Set(["payment-required", "x-payment-required"]);

export function parseQuoteTransportOption(value) {
  if (value == null) return null;
  if (value === "measure") return value;
  const bytes = typeof value === "string" && /^[1-9][0-9]*$/.test(value) ? Number(value) : value;
  if (!Number.isSafeInteger(bytes) || bytes < 1 || bytes > MAX_RESPONSE_HEADER_BYTES) {
    throw new Error("quote-transport must be measure or an integer from 1 to 65536");
  }
  return bytes;
}

function collectQuoteFields(rawHeaders) {
  const fields = [];
  for (let i = 0; i < rawHeaders.length; i += 2) {
    if (X402_QUOTE_FIELDS.has(rawHeaders[i].toLowerCase())) {
      fields.push(rawHeaders[i], rawHeaders[i + 1]);
    }
  }
  return fields;
}

function unverifiedQuote(reason) {
  return { status: "unverified", reason };
}

function observeQuoteLine(response, selectedHeader, challenge, budget) {
  if (response.status !== 402) return unverifiedQuote("not_402");
  const fields = response.quoteFields;
  if (!Array.isArray(fields)) return unverifiedQuote("raw_headers_unavailable");
  if (!fields.length) return unverifiedQuote("field_missing");
  if (fields.length !== 2) return unverifiedQuote("multiple_fields");
  const [name, value] = fields;
  const headerName = typeof name === "string" && name.toLowerCase();
  if (!X402_QUOTE_FIELDS.has(headerName) || typeof value !== "string" || value !== selectedHeader) {
    return unverifiedQuote("field_invalid");
  }
  const lineBytes = headerName.length + 2 + Buffer.byteLength(value, "latin1");
  if (challenge.error || !/^(?:[A-Za-z0-9+/]+|[A-Za-z0-9_-]+)={0,2}$/.test(value)
      || value.length % 4 === 1 || (value.endsWith("=") && value.length % 4 !== 0)) {
    return { ...unverifiedQuote("field_invalid"), headerName, lineBytes };
  }
  const status = budget === "measure" ? "measured" : lineBytes <= budget ? "within_budget" : "over_budget";
  return { status, headerName, lineBytes };
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function lowerAddress(value) {
  if (typeof value !== "string" || !EVM_ADDRESS.test(value) || /^0x0{40}$/i.test(value)) return null;
  return value.toLowerCase();
}

function protocolIdentifier(value) {
  if (
    typeof value !== "string"
    || value.length === 0
    || Buffer.byteLength(value, "utf8") > MAX_PROTOCOL_IDENTIFIER_BYTES
    || NON_PRINTABLE_PROTOCOL_IDENTIFIER.test(value)
  ) {
    return null;
  }
  return value;
}

function normalizeNetwork(value, { requireReference = false } = {}) {
  if (typeof value !== "string") return null;
  const separator = value.indexOf(":");
  const namespace = separator === -1 ? value : value.slice(0, separator);
  if (!NETWORK_NAMESPACE.test(namespace)) return null;
  const normalizedNamespace = namespace.toLowerCase();
  if (separator === -1) {
    return requireReference ? null : { namespace: normalizedNamespace, value: normalizedNamespace };
  }
  const reference = value.slice(separator + 1);
  if (!protocolIdentifier(reference)) return null;
  return { namespace: normalizedNamespace, value: `${normalizedNamespace}:${reference}` };
}

function publicIpv4(address) {
  const octets = address.split(".").map(Number);
  if (octets.length !== 4 || octets.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) return false;
  const [a, b, c] = octets;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 0) return false;
  if (a === 192 && b === 168) return false;
  if (a === 198 && (b === 18 || b === 19)) return false;
  if (a === 198 && b === 51 && c === 100) return false;
  if (a === 203 && b === 0 && c === 113) return false;
  return true;
}

export function isPublicAddress(address) {
  try {
    const parsed = ipaddr.process(address);
    if (parsed.kind() === "ipv4") return publicIpv4(parsed.toString());
    return parsed.kind() === "ipv6" && parsed.range() === "unicast";
  } catch {
    return false;
  }
}

export function normalizeOrigin(origin) {
  const url = new URL(origin);
  if (
    url.protocol !== "https:"
    || url.port
    || url.pathname !== "/"
    || url.search
    || url.hash
    || url.username
    || url.password
    || !url.hostname.includes(".")
  ) {
    throw new Error("origin must be a credential-free HTTPS origin on port 443");
  }
  if (net.isIP(url.hostname) && !isPublicAddress(url.hostname)) {
    throw new Error("origin address is not public");
  }
  return url;
}

export async function resolvePublicHost(hostname, lookupImpl = dns.lookup) {
  const literalFamily = net.isIP(hostname);
  if (literalFamily) {
    if (!isPublicAddress(hostname)) throw new Error("resolved address is not public");
    return [{ address: hostname, family: literalFamily }];
  }
  const results = await lookupImpl(hostname, { all: true, verbatim: true });
  if (!Array.isArray(results) || results.length === 0) throw new Error("hostname did not resolve");
  const normalized = results.map(({ address, family }) => ({ address, family: Number(family) }));
  if (normalized.some(({ address }) => !isPublicAddress(address))) {
    throw new Error("hostname resolved to a non-public address");
  }
  return normalized.sort((left, right) => left.family - right.family || left.address.localeCompare(right.address));
}

async function publicDohQuery(hostname, type) {
  const path = `/resolve?name=${encodeURIComponent(hostname)}&type=${type}`;
  const response = await new Promise((resolve, reject) => {
    const request = https.request({
      protocol: "https:",
      hostname: "dns.google",
      servername: "dns.google",
      port: 443,
      path,
      method: "GET",
      maxHeaderSize: 16_384,
      headers: { accept: "application/dns-json", "user-agent": "agent-payment-integrity/0.1" },
      lookup: (_hostname, options, callback) => {
        if (options?.all) callback(null, [{ address: "8.8.8.8", family: 4 }]);
        else callback(null, "8.8.8.8", 4);
      },
    }, (result) => {
      const chunks = [];
      let total = 0;
      result.on("data", (chunk) => {
        total += chunk.length;
        if (total > 131_072) request.destroy(new Error("DoH response exceeded byte limit"));
        else chunks.push(chunk);
      });
      result.on("end", () => resolve({ status: result.statusCode, body: Buffer.concat(chunks) }));
    });
    request.setTimeout(5_000, () => request.destroy(new Error("DoH request timed out")));
    request.on("error", reject);
    request.end();
  });
  if (response.status !== 200) throw new Error(`public DNS returned HTTP ${response.status}`);
  const payload = JSON.parse(response.body.toString("utf8"));
  if (payload?.Status !== 0) throw new Error(`public DNS returned status ${payload?.Status}`);
  return (payload.Answer || [])
    .filter((answer) => answer?.type === (type === "A" ? 1 : 28) && typeof answer?.data === "string")
    .map((answer) => ({ address: answer.data, family: type === "A" ? 4 : 6 }));
}

export async function resolvePublicDoh(hostname) {
  if (!/^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$/.test(hostname)) {
    throw new Error("hostname is not valid for public DNS");
  }
  const records = [...await publicDohQuery(hostname, "A"), ...await publicDohQuery(hostname, "AAAA")];
  if (records.length === 0) throw new Error("public DNS returned no address records");
  if (records.some(({ address }) => !isPublicAddress(address))) throw new Error("public DNS returned a non-public address");
  return records.sort((left, right) => left.family - right.family || left.address.localeCompare(right.address));
}

export async function requestPinned(urlInput, {
  lookupImpl = dns.lookup,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  maxBytes = DEFAULT_MAX_BYTES,
  accept = "application/json",
  userAgent = "agent-payment-integrity/0.1",
  publicDns = false,
  observeQuoteTransport = false,
} = {}) {
  const url = new URL(urlInput);
  if (url.protocol !== "https:" || url.port || url.username || url.password || url.hash) {
    throw new Error("request URL must be credential-free HTTPS on port 443");
  }
  const [{ address, family }] = publicDns
    ? await resolvePublicDoh(url.hostname)
    : await resolvePublicHost(url.hostname, lookupImpl);
  return await new Promise((resolve, reject) => {
    const request = https.request({
      protocol: "https:",
      hostname: url.hostname,
      servername: url.hostname,
      port: 443,
      method: "GET",
      path: `${url.pathname}${url.search}`,
      maxHeaderSize: MAX_RESPONSE_HEADER_BYTES,
      headers: { accept, "user-agent": userAgent },
      lookup: (_hostname, options, callback) => {
        if (options?.all) callback(null, [{ address, family }]);
        else callback(null, address, family);
      },
    }, (response) => {
      const chunks = [];
      let total = 0;
      response.on("data", (chunk) => {
        total += chunk.length;
        if (total > maxBytes) {
          request.destroy(new Error("response exceeded byte limit"));
          return;
        }
        chunks.push(chunk);
      });
      response.on("end", () => {
        const status = Number(response.statusCode || 0);
        if (status >= 300 && status < 400) {
          reject(new Error("redirects are not allowed"));
          return;
        }
        resolve({
          status,
          headers: Object.fromEntries(Object.entries(response.headers).map(([key, value]) => [
            key.toLowerCase(),
            Array.isArray(value) ? value.join(", ") : String(value ?? ""),
          ])),
          ...(observeQuoteTransport && { quoteFields: collectQuoteFields(response.rawHeaders) }),
          body: Buffer.concat(chunks),
          pinnedAddressFamily: family,
        });
      });
    });
    request.setTimeout(timeoutMs, () => request.destroy(new Error("request timed out")));
    request.on("error", reject);
    request.end();
  });
}

function documentFailureCode({ status, headers, body }) {
  // Keep observed hosting failures separate from application statuses. A
  // generic 404 or provider header alone is not enough to classify one.
  if ((status === 404 || status === 502)
      && headers?.["x-railway-fallback"] === "true"
      && Buffer.isBuffer(body) && body.length <= 4096) {
    try {
      const fallback = JSON.parse(body.toString("utf8"));
      if (fallback?.status === "error" && fallback.code === status) {
        if (status === 404 && fallback.message === "Application not found") {
          return "document_ingress_route_unavailable";
        }
        if (status === 502 && fallback.message === "Application failed to respond") {
          return "document_ingress_upstream_unavailable";
        }
      }
    } catch {
      // A malformed fallback is ordinary HTTP failure evidence only.
    }
  }
  return "document_http_status";
}

class DocumentHttpError extends Error {
  constructor(response) {
    super(`document returned HTTP ${response.status}`);
    this.name = "DocumentHttpError";
    this.status = response.status;
    this.code = documentFailureCode(response);
  }
}

async function fetchJsonResponse(url, { requestImpl = requestPinned, requestOptions = {} } = {}) {
  return parseJsonResponse(await requestImpl(url, requestOptions));
}

function parseJsonResponse(response) {
  if (response.status !== 200) throw new DocumentHttpError(response);
  try {
    return { document: JSON.parse(response.body.toString("utf8")), response };
  } catch {
    throw new Error("document did not return JSON");
  }
}

async function fetchJson(url, options = {}) {
  return (await fetchJsonResponse(url, options)).document;
}

function parameterExample(parameter) {
  const schema = parameter?.schema || {};
  const declared = parameter?.example ?? schema.example ?? schema.default ?? schema.enum?.[0];
  if (["string", "number", "boolean"].includes(typeof declared)) return String(declared);
  const name = String(parameter?.name || "");
  if (["url", "site", "origin"].includes(name)) return "https://example.com";
  if (name === "domain") return "example.com";
  if (name === "repo") return "expressjs/express";
  if (name === "intent") return "extract a public web page into structured JSON metadata";
  if (name === "address") return `0x${"0".repeat(40)}`;
  if (["marketId", "transactionHash"].includes(name)) return `0x${"0".repeat(64)}`;
  if (["number", "integer"].includes(schema.type)) {
    if (schema.exclusiveMinimum !== undefined) return String(Number(schema.exclusiveMinimum) + 1);
    return String(Number(schema.minimum ?? 0));
  }
  return null;
}

function auditParameter(entry, document) {
  const seen = new Set();
  while (isPlainObject(entry) && Object.hasOwn(entry, "$ref")) {
    const key = typeof entry.$ref === "string"
      && /^#\/components\/parameters\/([A-Za-z0-9_.-]+)$/.exec(entry.$ref)?.[1];
    if (!key) throw new Error("unsupported parameter reference");
    if (seen.has(key) || seen.size === 16) throw new Error("cyclic or excessive parameter references");
    seen.add(key);
    const components = document?.components?.parameters;
    if (!isPlainObject(components) || !Object.hasOwn(components, key)) {
      throw new Error("unresolved parameter reference");
    }
    entry = components[key];
  }
  if (!isPlainObject(entry) || typeof entry.name !== "string" || !entry.name
      || !["query", "header", "path", "cookie"].includes(entry.in)
      || (Object.hasOwn(entry, "required") && typeof entry.required !== "boolean")) {
    throw new Error("invalid parameter declaration");
  }
  return entry;
}

function auditParameters(document, route, operation) {
  const effective = new Map();
  // Operation-level definitions replace path-level definitions of the same
  // name and location. The two lists may not contain duplicates internally.
  for (const list of [document?.paths?.[route]?.parameters, operation?.parameters]) {
    if (list === undefined) continue;
    if (!Array.isArray(list) || list.length > 128) throw new Error("invalid parameter list");
    const scope = new Set();
    for (const entry of list) {
      const parameter = auditParameter(entry, document);
      const key = `${parameter.in}:${parameter.name}`;
      if (scope.has(key)) throw new Error("duplicate parameter declaration");
      scope.add(key);
      effective.set(key, parameter);
    }
  }
  return effective.values();
}

export function buildAuditTarget(origin, route, operation, document = null) {
  if (!ROUTE_PATTERN.test(route) || route.startsWith("//")) throw new Error("unresolved or unsafe route template");
  const target = new URL(route, origin);
  if (target.pathname !== route) throw new Error("unresolved or unsafe route template");
  const queryKeys = [];
  for (const parameter of auditParameters(document, route, operation)) {
    if (parameter.required !== true) continue;
    if (parameter.in !== "query") throw new Error("unsupported required parameter location");
    const name = String(parameter.name || "");
    if (!/^[A-Za-z][A-Za-z0-9_-]{0,63}$/.test(name) || CREDENTIAL_KEY.test(name)) {
      throw new Error(`unsafe required query parameter ${name || "unknown"}`);
    }
    const example = parameterExample(parameter);
    if (example === null) throw new Error(`unresolved required query parameter ${name}`);
    target.searchParams.set(name, example);
    queryKeys.push(name);
  }
  target.searchParams.sort();
  return { url: target, queryKeys: queryKeys.sort() };
}

function decodeJsonBase64(value) {
  if (typeof value !== "string" || value.length < 4 || value.length > 1_000_000) {
    throw new Error("missing or oversized encoded JSON");
  }
  return JSON.parse(Buffer.from(value, "base64url").toString("utf8"));
}

function normalizeEconomics(
  { amount, currency, asset, recipient, payTo, network, decimals, method, intent, scheme },
  { requireNetworkReference = false } = {},
) {
  const atomic = String(amount ?? "");
  const normalizedNetwork = normalizeNetwork(network, { requireReference: requireNetworkReference });
  const normalizeIdentifier = normalizedNetwork?.namespace === "eip155" ? lowerAddress
    : normalizedNetwork?.namespace === "solana" ? (value) => typeof value === "string" && isSolanaAddress(value) ? value : null
      : protocolIdentifier;
  return {
    amountAtomic: DECIMAL_INTEGER.test(atomic) ? atomic : null,
    asset: normalizeIdentifier(currency ?? asset),
    network: normalizedNetwork?.value ?? null,
    recipient: normalizeIdentifier(recipient ?? payTo),
    decimals: Number.isInteger(Number(decimals)) ? Number(decimals) : null,
    method: typeof method === "string" ? method.toLowerCase() : null,
    intent: typeof intent === "string" ? intent.toLowerCase() : null,
    scheme: typeof scheme === "string" ? scheme.toLowerCase() : null,
  };
}

function validEconomics(economics) {
  return Boolean(
    economics.amountAtomic
    && BigInt(economics.amountAtomic) > 0n
    && economics.asset
    && economics.network
    && economics.recipient,
  );
}

function offerForProtocolValidation(offer) {
  const network = normalizeNetwork(offer?.network, { requireReference: true })?.value;
  // Core 2.29 requires canonical CAIP-2. Recognize the observed legacy Algorand
  // mainnet hash as an exact alias, keeping the original wire value in reports.
  if (network === "algorand:wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8=") {
    return { ...offer, network: "algorand:wGHE2Pwdvd7S12BL5FaOP20EGYesN73k" };
  }
  return network && network !== offer.network ? { ...offer, network } : offer;
}

export function parseX402Challenge(header) {
  try {
    const payload = decodeJsonBase64(header);
    if (payload?.x402Version !== 2 || !Array.isArray(payload.accepts) || payload.accepts.length === 0) {
      throw new Error("unsupported x402 challenge");
    }
    const paymentRequired = parsePaymentRequired({
      ...payload,
      accepts: payload.accepts.map(offerForProtocolValidation),
    });
    if (!paymentRequired.success) {
      return {
        error: "x402 PaymentRequired failed the official protocol schema",
        errorCode: "x402_payment_required_schema_invalid",
      };
    }
    const resource = ResourceInfoSchema.safeParse(payload.resource);
    if (!resource.success) {
      return {
        error: "x402 resource metadata failed the official protocol schema",
        errorCode: "x402_resource_schema_invalid",
      };
    }
    const accepts = payload.accepts.map((offer) => normalizeEconomics(
      { ...offer, method: "x402", intent: "exact" },
      { requireNetworkReference: true },
    ));
    if (accepts.some((offer) => !validEconomics(offer))) throw new Error("invalid x402 economics");
    return { payload, accepts };
  } catch (error) {
    return {
      error: error instanceof Error ? error.message : "malformed x402 challenge",
      errorCode: "x402_challenge_invalid",
    };
  }
}

function parseQuotedParameters(value) {
  const parameters = Object.create(null);
  const source = value.replace(/^\s*Payment\s+/i, "");
  const pattern = /([A-Za-z][A-Za-z0-9_-]*)="((?:[^"\\]|\\.)*)"/g;
  let match;
  while ((match = pattern.exec(source))) {
    const key = match[1].toLowerCase();
    if (Object.hasOwn(parameters, key)) throw new Error("duplicate MPP challenge parameter");
    parameters[key] = match[2].replace(/\\(["\\])/g, "$1");
  }
  return parameters;
}

function parseMppOfferHeader(header, { zeroAmountOnly = false } = {}) {
  try {
    if (typeof header !== "string" || header.length < 8 || header.length > 1_000_000) {
      throw new Error("missing or oversized MPP challenge");
    }
    const segments = header.split(/,\s*(?=Payment\s)/i).filter(Boolean);
    const offers = segments.map((segment) => {
      if (!/^\s*Payment\s/i.test(segment)) throw new Error("unsupported MPP challenge scheme");
      const params = parseQuotedParameters(segment);
      if (!params.id || !params.request || !params.method || !params.intent || !params.realm || !params.expires) {
        throw new Error("MPP challenge parameters missing");
      }
      const expiresAt = Date.parse(params.expires);
      if (!Number.isFinite(expiresAt) || expiresAt <= Date.now()) throw new Error("MPP challenge expired");
      const request = decodeJsonBase64(params.request);
      const chainId = request?.methodDetails?.chainId;
      const explicitNetwork = Number.isSafeInteger(chainId) && chainId > 0 ? `eip155:${chainId}` : null;
      if (params.method.toLowerCase() === "tempo" && (!explicitNetwork || (request.network && request.network !== explicitNetwork))) {
        throw new Error("Tempo challenge needs an explicit consistent chain ID");
      }
      const network = request.network || (chainId ? `eip155:${chainId}` : null);
      const economics = normalizeEconomics({
        ...request,
        network,
        method: params.method,
        intent: params.intent,
        decimals: request?.methodDetails?.decimals,
      });
      const valid = zeroAmountOnly
        ? request.amount === "0" && economics.method === "tempo" && economics.intent === "charge"
          && economics.network && economics.asset && economics.recipient
        : validEconomics(economics);
      if (!valid) throw new Error("invalid MPP economics");
      return { ...economics, realm: params.realm.toLowerCase() };
    });
    if (offers.length === 0) throw new Error("no MPP Payment challenge");
    return { offers };
  } catch (error) {
    return { error: error instanceof Error ? error.message : "malformed MPP challenge" };
  }
}

export function parseMppChallenges(header) {
  return parseMppOfferHeader(header);
}

function ajvErrors(errors) {
  return (errors || []).slice(0, 10).map((error) => `${error.instancePath || "/"}:${error.keyword}`);
}

function schemaWithoutFormats(value) {
  if (Array.isArray(value)) return value.map(schemaWithoutFormats);
  if (!isPlainObject(value)) return value;
  const copy = structuredClone(value);
  delete copy.format;
  for (const key of ["additionalProperties", "contains", "else", "if", "items", "not", "propertyNames", "then", "unevaluatedItems", "unevaluatedProperties"]) {
    if (isPlainObject(copy[key])) copy[key] = schemaWithoutFormats(copy[key]);
  }
  for (const key of ["allOf", "anyOf", "oneOf", "prefixItems"]) {
    if (Array.isArray(copy[key])) copy[key] = copy[key].map(schemaWithoutFormats);
  }
  for (const key of ["$defs", "definitions", "dependentSchemas", "patternProperties", "properties"]) {
    if (isPlainObject(copy[key])) {
      copy[key] = Object.fromEntries(Object.entries(copy[key])
        .map(([name, schema]) => [name, schemaWithoutFormats(schema)]));
    }
  }
  return copy;
}

export function validateBazaarContract(extension) {
  const findings = [];
  if (!isPlainObject(extension)) return { valid: false, findings: ["bazaar_extension_missing"] };
  const declared = validateDiscoveryExtension({ ...extension, schema: schemaWithoutFormats(extension.schema) });
  const spec = validateDiscoveryExtensionSpec(extension);
  if (declared.valid !== true) findings.push("bazaar_schema_invalid");
  if (spec.valid !== true) findings.push("bazaar_spec_invalid");

  const ajv = new Ajv2020({ allErrors: true, strict: false, validateFormats: true, logger: false });
  addFormats(ajv);
  for (const key of ["input", "output"]) {
    const schema = extension?.schema?.properties?.[key];
    const example = extension?.info?.[key];
    if (!isPlainObject(schema) || example === undefined) {
      findings.push(`bazaar_${key}_example_or_schema_missing`);
      continue;
    }
    const valueSchema = key === "output" ? schema?.properties?.example : schema;
    if (
      key === "output"
      && isPlainObject(example?.example)
      && valueSchema?.type === "object"
      && !isPlainObject(valueSchema?.properties)
      && !Array.isArray(valueSchema?.required)
    ) {
      findings.push("bazaar_output_schema_unconstrained");
    }
    try {
      const validate = ajv.compile(schema);
      if (!validate(example)) findings.push(`bazaar_${key}_example_invalid:${ajvErrors(validate.errors).join("|")}`);
    } catch {
      findings.push(`bazaar_${key}_schema_compile_failed`);
    }
  }
  return { valid: findings.length === 0, findings };
}

function equivalentEconomics(left, right) {
  if (!left || !right) return false;
  const common = ["amountAtomic", "asset", "network", "recipient"];
  if (!common.every((key) => left[key] === right[key])) return false;
  if (left.decimals !== null && right.decimals !== null && left.decimals !== right.decimals) return false;
  return true;
}

function resourceBindsTarget(resourceUrl, target, origin) {
  if (typeof resourceUrl !== "string" || !resourceUrl) return false;
  try {
    if (resourceUrl.startsWith("/")) {
      if (resourceUrl.startsWith("//")) return false;
      return new URL(resourceUrl, origin).toString() === target.toString();
    }
    return new URL(resourceUrl).toString() === target.toString();
  } catch {
    return false;
  }
}

function declaredMppOffers(operation) {
  const offers = operation?.["x-payment-info"]?.offers;
  if (!Array.isArray(offers)) return [];
  return offers.map((offer) => normalizeEconomics({
    ...offer,
    recipient: offer.recipient ?? offer.payTo,
    decimals: offer?.methodDetails?.decimals,
  })).filter(validEconomics);
}

function explicitMppOfferMatches(declaration, observed) {
  const method = declaration.method.toLowerCase();
  const chainId = declaration.methodDetails?.chainId;
  const network = chainId === undefined
    ? declaration.network
    : Number.isSafeInteger(chainId) && chainId > 0 ? `eip155:${chainId}` : null;
  if (chainId !== undefined && (!network || (declaration.network !== undefined && declaration.network !== network))) return false;
  if (network !== undefined && !normalizeNetwork(network, { requireReference: true })) return false;
  // No declaration-side default: a missing network does not bind a chain.
  const expected = normalizeEconomics({
    ...declaration, network: network ?? observed.network, decimals: declaration.methodDetails?.decimals,
  }, { requireNetworkReference: true });
  return validEconomics(expected) && method === observed.method && expected.intent === observed.intent &&
    equivalentEconomics(expected, observed);
}

function paidOperations(document, method) {
  const operations = new Map();
  for (const [route, item] of Object.entries(document?.paths || {})) {
    const operation = item?.[method.toLowerCase()];
    if (operation?.["x-payment-info"]) operations.set(route, operation);
  }
  return operations;
}

function resolveLocalResponseComponent(document, group, entry) {
  const seen = new Set();
  while (isPlainObject(entry) && Object.hasOwn(entry, "$ref")) {
    const ref = typeof entry.$ref === "string" && /^#\/components\/(responses|schemas)\/([A-Za-z0-9_.-]+)$/.exec(entry.$ref);
    const components = document?.components?.[group];
    // Response Object refs can override annotations. Never discard sibling
    // schema constraints or interpret remote or cross-group references.
    const annotations = group === "responses" ? ["$ref", "summary", "description"] : ["$ref"];
    if (!ref || ref[1] !== group || Object.keys(entry).some((key) => !annotations.includes(key)) ||
        seen.has(ref[2]) || seen.size === 16 || !isPlainObject(components) ||
        !Object.hasOwn(components, ref[2]) || !isPlainObject(components[ref[2]])) {
      return { value: null, unresolved: true };
    }
    seen.add(ref[2]);
    entry = components[ref[2]];
  }
  return { value: isPlainObject(entry) ? entry : null, unresolved: false };
}

function responseDeclaration(operation, document) {
  const responses = isPlainObject(operation?.responses) ? operation.responses : {};
  const status = Object.keys(responses).filter((key) => /^2\d\d$/.test(key)).sort()[0];
  const declared = resolveLocalResponseComponent(document, "responses", responses[status]);
  const content = isPlainObject(declared.value?.content) ? declared.value.content : {};
  const key = Object.keys(content).find((item) => item.toLowerCase().split(";", 1)[0].trim() === "application/json");
  const media = isPlainObject(content?.[key]) ? content[key] : null;
  if (!status || !media) return { status: 200, mediaType: "application/json", schema: null, unresolved: declared.unresolved };
  const { value: schema, unresolved } = resolveLocalResponseComponent(document, "schemas", media.schema);
  let example = media.example;
  if (example === undefined) {
    const first = Object.values(isPlainObject(media.examples) ? media.examples : {})
      .find((item) => isPlainObject(item) && item.value !== undefined);
    example = first?.value;
  }
  if (example === undefined && schema?.example !== undefined) example = schema.example;
  return {
    status: Number(status),
    mediaType: "application/json",
    schema,
    unresolved,
    ...(example === undefined ? {} : { example }),
  };
}

function responseContractReport(origin, route, method, { unresolved: _unresolved, ...response }) {
  return evaluateResponseContract({
    schemaVersion: POLICY_SCHEMAS.responseContractObservation,
    source: "seller_openapi",
    request: { method, url: new URL(route, origin).toString() },
    response,
  });
}

function responseContractRepairPlan(schema, requestedPaths, guaranteedPaths) {
  const guaranteed = new Set(guaranteedPaths);
  const actions = [];

  for (const requiredPath of requestedPaths) {
    if (guaranteed.has(requiredPath)) continue;
    const segments = requiredPath.split(".");
    let current = schema;
    const traversed = [];
    for (const property of segments) {
      const parentPath = traversed.length ? traversed.join(".") : "$";
      if (!isPlainObject(current)) {
        actions.push({
          requiredPath,
          action: "define_nested_property_path",
          parentPath,
          property,
          propertyDeclared: false,
          propertyType: null,
        });
        break;
      }
      const properties = isPlainObject(current.properties) ? current.properties : {};
      const propertySchema = isPlainObject(properties[property]) ? properties[property] : null;
      if (!propertySchema) {
        actions.push({
          requiredPath,
          action: "define_and_require_property",
          parentPath,
          property,
          propertyDeclared: false,
          propertyType: null,
        });
        break;
      }
      const required = Array.isArray(current.required) ? current.required : [];
      if (!required.includes(property)) {
        actions.push({
          requiredPath,
          action: "add_property_to_required",
          parentPath,
          property,
          propertyDeclared: true,
          propertyType: typeof propertySchema.type === "string" ? propertySchema.type : null,
        });
      }
      traversed.push(property);
      current = propertySchema;
    }
  }

  return {
    mode: "advisory_openapi_repair",
    requiredPaths: [...requestedPaths],
    guaranteedPaths: requestedPaths.filter((path) => guaranteed.has(path)),
    actions,
    complete: actions.length === 0,
    boundary: {
      schemaMutationApplied: false,
      propertyTypesInferred: false,
      sellerRuntimeVerified: false,
      statement: "Apply only after the seller confirms each property's real runtime type and semantics, then rerun integrity CI.",
    },
  };
}

function purchaseEvidenceFailure(error) {
  const message = String(error?.message || "");
  if (/same-origin|exactly one|manifest URL|context URL/.test(message)) return "link_invalid";
  if (/unavailable|returned HTTP|did not return JSON|request|timeout|redirect|exceeded/.test(message)) return "document_unavailable";
  if (/schema digest|guarantee|required paths/.test(message)) return "response_contract_mismatch";
  return "contract_invalid";
}

async function purchaseEvidenceObservation({
  base,
  target,
  method,
  responseContract,
  linkHeader,
  manifestLoader,
  source,
} = {}) {
  let manifestUrl;
  try {
    manifestUrl = selectPurchaseEvidenceLink(linkHeader, target);
  } catch (error) {
    return { status: "invalid", reason: purchaseEvidenceFailure(error), source, relation: PURCHASE_EVIDENCE_RELATION };
  }
  if (!manifestUrl) return { status: "missing", source, relation: PURCHASE_EVIDENCE_RELATION };
  if (typeof manifestLoader !== "function") {
    return { status: "unverified", reason: "manifest_loader_missing", source, relation: PURCHASE_EVIDENCE_RELATION, manifestUrl };
  }
  try {
    const manifest = await manifestLoader(manifestUrl);
    const binding = verifyPurchaseEvidenceManifest(manifest, {
      target,
      method,
      requiredPaths: responseContract.requiredPaths,
    });
    const operation = manifest.operations.find((entry) => entry.method === method && entry.path === target.pathname);
    const declaredPaths = [...operation.output.requiredPaths].sort();
    const currentPaths = [...responseContract.requiredPaths].sort();
    // Caller requirements are checked independently by auditIntegrity.
    if (
      binding.responseSchemaDigest !== responseContract.schemaDigest
      || JSON.stringify(declaredPaths) !== JSON.stringify(currentPaths)
    ) {
      throw new Error("purchase evidence response schema digest or required paths changed");
    }
    return {
      status: "verified",
      source,
      relation: PURCHASE_EVIDENCE_RELATION,
      manifestUrl,
      manifestDigest: binding.manifestDigest,
      serviceVersion: binding.serviceVersion,
      responseSchemaDigest: binding.responseSchemaDigest,
      requiredPaths: declaredPaths,
      declaration: binding.declaration,
    };
  } catch (error) {
    return { status: "invalid", reason: purchaseEvidenceFailure(error), source, relation: PURCHASE_EVIDENCE_RELATION, manifestUrl };
  }
}

function advertisedProtocols(operation) {
  const protocols = new Set();
  for (const declaration of operation?.["x-payment-info"]?.protocols || []) {
    if (!isPlainObject(declaration)) continue;
    for (const key of Object.keys(declaration)) {
      if (["x402", "mpp"].includes(key.toLowerCase())) protocols.add(key.toLowerCase());
    }
  }
  for (const offer of operation?.["x-payment-info"]?.offers || []) {
    const method = String(offer?.method || "").toLowerCase();
    if (method === "x402") protocols.add("x402");
    if (method === "evm" || method === "tempo" || method === "stripe") protocols.add("mpp");
  }
  return [...protocols].sort();
}

function publicEconomics(offer) {
  return {
    amountAtomic: offer.amountAtomic,
    asset: offer.asset,
    network: offer.network,
    recipient: offer.recipient,
    decimals: offer.decimals,
    method: offer.method,
    intent: offer.intent,
    scheme: offer.scheme,
  };
}

function auditSelection(requestedMethod, requestedRoute, requiredPaths, maxRoutes) {
  const method = String(requestedMethod).toUpperCase();
  if (!SUPPORTED_METHODS.has(method)) throw new Error("method must be GET or POST");
  if (!Array.isArray(requiredPaths) || requiredPaths.length > 16) {
    throw new Error("requiredPaths must contain at most 16 dotted paths");
  }
  const normalizedRequiredPaths = [...new Set(requiredPaths.map((path) => String(path).trim()))].sort();
  if (normalizedRequiredPaths.some((path) => !REQUIRED_PATH.test(path))) {
    throw new Error("requiredPaths must contain safe dotted JSON paths");
  }
  if (!Number.isInteger(maxRoutes) || maxRoutes < 1 || maxRoutes > DEFAULT_MAX_ROUTES) {
    throw new Error(`maxRoutes must be an integer from 1 to ${DEFAULT_MAX_ROUTES}`);
  }
  if (
    requestedRoute !== null
    && (
      !ROUTE_PATTERN.test(requestedRoute)
      || !requestedRoute.startsWith("/")
      || requestedRoute.startsWith("//")
      || requestedRoute.includes("{")
    )
  ) {
    throw new Error("route must be one exact absolute path without parameters, query, or fragment");
  }
  return { method, normalizedRequiredPaths };
}

function missingRequiredPaths(requested, contract) {
  return requested.filter((path) => !contract.requiredPaths.includes(path));
}

// In already parsed JSON, every colon outside a string separates a member.
// Duplicate names (including escaped equivalents) disappear on reserialization.
function memberCount(json) {
  const outsideStrings = json.replace(/\\./g, "").replace(/"[^"]*"/g, "");
  return outsideStrings.match(/:/g)?.length ?? 0;
}

// Either a paid operation marker or a 402 can inform this static hint.
// Only paidOperations selects probe targets in an ordinary audit.
function primaryDeclaration(base, { document, response }, route, method, requiredPaths, maxRoutes) {
  try {
    const selection = auditSelection(method, route, requiredPaths, maxRoutes);
    if (selection.method !== "GET" || typeof route !== "string" || new URL(route, base).pathname !== route
        || typeof document?.openapi !== "string" || !/^3\.[01]\.\d+$/.test(document.openapi) || !isPlainObject(document.paths)) return null;
    const item = document.paths[route];
    const operation = item?.get;
    const responses = operation?.responses;
    if (!isPlainObject(item) || "$ref" in item || !isPlainObject(operation) || "$ref" in operation
        || !isPlainObject(responses)
        || Object.keys(responses).some((key) => key !== "200" && /^(2|default)/i.test(key))) return null;
    if (!isPlainObject(responses[402]) && !isPlainObject(operation["x-payment-info"])) return null;
    if (memberCount(response.body.toString("utf8")) !== memberCount(JSON.stringify(document))) return null;

    // responseDeclaration normally defaults missing status/media to 200/JSON.
    // Only attribute an omission to a concrete, unambiguous success response.
    const success = resolveLocalResponseComponent(document, "responses", responses[200]).value;
    if (!success || typeof success.description !== "string" || "schema" in success) return null;
    const { content } = success;
    if (content !== undefined && !isPlainObject(content)) return null;
    const mediaTypes = Object.keys(content ?? {});
    if (mediaTypes.length) {
      const [type] = mediaTypes;
      const media = content[type];
      if (mediaTypes.length !== 1 || type.toLowerCase() !== "application/json"
          || !isPlainObject(media) || "$ref" in media
          || ("schema" in media && !isPlainObject(media.schema))) return null;
    }
    const declaration = responseDeclaration(operation, document);
    if (declaration.unresolved) return null;
    const contract = responseContractReport(base, route, selection.method, declaration);
    if (!["absent", "admissible"].includes(contract.decision)) return null;
    const missing = missingRequiredPaths(selection.normalizedRequiredPaths, contract);
    return {
      decision: contract.decision,
      missingRequiredPathIndexes: requiredPaths.flatMap((path, index) => missing.includes(path.trim()) ? [index] : []),
    };
  } catch {
    // Invalid selection or unreadable evidence must never mask the refusal.
    return null;
  }
}

export async function auditIntegrity({
  origin,
  x402Document,
  mppDocument = null,
  requireBazaar = false,
  requirePurchaseEvidence = false,
  purchaseEvidenceLink = null,
  purchaseEvidenceLoader = null,
  route: requestedRoute = null,
  method: requestedMethod = "GET",
  requiredPaths = [],
  maxRoutes = DEFAULT_MAX_ROUTES,
  requestImpl = requestPinned,
  quoteTransport = null,
} = {}) {
  const quoteMode = parseQuoteTransportOption(quoteTransport);
  const base = normalizeOrigin(origin);
  if (!isPlainObject(x402Document)) throw new Error("x402 OpenAPI document is required");
  const { method, normalizedRequiredPaths } = auditSelection(requestedMethod, requestedRoute, requiredPaths, maxRoutes);
  const xOperations = paidOperations(x402Document, method);
  const mppOperations = mppDocument ? paidOperations(mppDocument, method) : new Map();
  const availableRoutes = [...new Set([...xOperations.keys(), ...mppOperations.keys()])].sort();
  const routeNames = requestedRoute === null
    ? availableRoutes
    : availableRoutes.filter((candidate) => candidate === requestedRoute);
  if (requestedRoute !== null && routeNames.length === 0) throw new Error(`exact paid ${method} route was not declared`);
  if (routeNames.length > maxRoutes) throw new Error(`paid ${method} route count exceeds ${maxRoutes}`);
  const routes = [];
  const addRoute = (entry, observation) => routes.push(
    quoteMode === null ? entry : { ...entry, quoteTransport: observation },
  );

  for (const route of routeNames) {
    const operation = xOperations.get(route) || mppOperations.get(route);
    const document = xOperations.has(route) ? x402Document : mppDocument;
    const paymentDeclarations = [xOperations.get(route), mppOperations.get(route)]
      .map((entry) => entry?.["x-payment-info"]).filter((entry) => entry !== undefined);
    const explicitlyNonPaid = paymentDeclarations.length > 0 && paymentDeclarations.every((entry) =>
      isPlainObject(entry) && entry.authMode === "none" && Object.keys(entry).length === 1);
    const declaredProtocols = new Set([
      ...advertisedProtocols(xOperations.get(route)),
      ...advertisedProtocols(mppOperations.get(route)),
    ]);
    // Preserve the legacy x402 expectation for unidentified declarations.
    const mppOnly = declaredProtocols.has("mpp") && !declaredProtocols.has("x402") && !requireBazaar;
    const findings = [];
    const declaration = responseDeclaration(operation, document);
    const responseContract = responseContractReport(base, route, method, declaration);
    const repairPlan = responseContractRepairPlan(declaration.schema, normalizedRequiredPaths, responseContract.requiredPaths);
    if (declaration.unresolved) findings.push("seller_response_reference_unresolved");
    if (responseContract.decision !== "admissible") {
      findings.push(`seller_response_contract_${responseContract.decision}`);
    }
    for (const path of missingRequiredPaths(normalizedRequiredPaths, responseContract)) {
      findings.push(`seller_response_required_path_missing:${path}`);
    }

    if (method === "POST") {
      const target = new URL(route, base);
      const purchaseEvidence = await purchaseEvidenceObservation({
        base,
        target,
        method,
        responseContract,
        linkHeader: purchaseEvidenceLink,
        manifestLoader: purchaseEvidenceLoader,
        source: "openapi_entrypoint",
      });
      if (purchaseEvidence.status === "invalid") findings.push(`purchase_evidence_${purchaseEvidence.reason}`);
      if (requirePurchaseEvidence && purchaseEvidence.status !== "verified") findings.push("purchase_evidence_required");
      addRoute({
        method,
        route,
        status: null,
        queryKeys: [],
        valid: findings.length === 0,
        runtimeChallengeVerified: false,
        probe: { attempted: false, reason: "post_requires_explicit_non_secret_fixture" },
        findings,
        protocols: [...new Set([
          ...advertisedProtocols(xOperations.get(route)),
          ...advertisedProtocols(mppOperations.get(route)),
        ])].sort(),
        economics: null,
        discovery: { bazaar: { present: null, valid: null } },
        responseContract,
        repairPlan,
        purchaseEvidence,
      }, unverifiedQuote("post_not_probed"));
      continue;
    }
    let target;
    let queryKeys = [];
    try {
      ({ url: target, queryKeys } = buildAuditTarget(base, route, operation, document));
    } catch (error) {
      addRoute({
        method,
        route,
        status: null,
        queryKeys,
        valid: false,
        runtimeChallengeVerified: false,
        probe: { attempted: false, reason: "target_not_constructible" },
        findings: [`target_invalid:${error.message}`],
        protocols: [],
      }, unverifiedQuote("target_not_constructible"));
      continue;
    }

    let response;
    try {
      response = await requestImpl(target, {
        accept: "application/json",
        ...(quoteMode !== null && { observeQuoteTransport: true }),
      });
    } catch {
      addRoute({ method, route, status: null, queryKeys, valid: false, runtimeChallengeVerified: false, probe: { attempted: true, reason: "request_failed" }, findings: ["credential_free_probe_failed"], protocols: [] }, unverifiedQuote("request_failed"));
      continue;
    }
    if (response.status !== 402) findings.push(`expected_402_received_${response.status}`);

    const livePurchaseLink = response.headers?.link || null;
    const purchaseEvidence = await purchaseEvidenceObservation({
      base,
      target,
      method,
      responseContract,
      linkHeader: livePurchaseLink,
      manifestLoader: purchaseEvidenceLoader,
      source: "runtime_402",
    });
    if (purchaseEvidence.status === "invalid") findings.push(`purchase_evidence_${purchaseEvidence.reason}`);
    if (requirePurchaseEvidence && purchaseEvidence.status !== "verified") findings.push("purchase_evidence_required");

    const x402Header = response.headers?.["payment-required"] ?? response.headers?.["x-payment-required"];
    const mppHeader = response.headers?.["www-authenticate"];
    const x402 = parseX402Challenge(x402Header);
    const mpp = parseMppChallenges(mppHeader);
    const protocols = [];
    let bazaarObservation = { present: false, valid: null };
    const zeroAmount = explicitlyNonPaid && response.status === 402 && x402Header === undefined
      ? parseMppOfferHeader(mppHeader, { zeroAmountOnly: true }) : null;
    const isNonPaidChallenge = zeroAmount?.offers?.every(({ realm }) => realm === base.hostname.toLowerCase()) === true;
    const x402Bound = !x402.error && resourceBindsTarget(x402.payload?.resource?.url, target, base);
    const mppBound = !mpp.error && mpp.offers.every(({ realm }) => realm === base.hostname.toLowerCase());
    if (explicitlyNonPaid && response.status === 402 && (!x402.error || !mpp.error)) {
      findings.push("non_paid_declaration_live_paid_challenge");
    }

    if (x402.error) {
      if (isNonPaidChallenge) findings.push("zero_amount_mpp_challenge_not_paid");
      else if (!mppOnly || x402Header !== undefined) findings.push(x402.errorCode || "x402_challenge_invalid");
    } else {
      protocols.push("x402");
      if (!x402Bound) findings.push("x402_full_request_binding_mismatch");
      const bazaarExtension = x402.payload?.extensions?.bazaar;
      const bazaar = bazaarExtension === undefined
        ? { present: false, valid: null, findings: requireBazaar ? ["bazaar_extension_missing"] : [] }
        : { present: true, ...validateBazaarContract(bazaarExtension) };
      bazaarObservation = { present: bazaar.present, valid: bazaar.valid };
      findings.push(...bazaar.findings);
    }

    const mppDeclared = declaredMppOffers(mppOperations.get(route));
    const expectsMpp = declaredProtocols.has("mpp") || mppOperations.has(route) || mppDeclared.length > 0;
    if (mpp.error) {
      if (expectsMpp) findings.push("mpp_challenge_invalid");
    } else {
      protocols.push("mpp");
      if (!mppBound) {
        findings.push("mpp_realm_mismatch");
      }
    }

    if (mppOnly && !mpp.error) {
      const explicit = [xOperations.get(route), mppOperations.get(route)]
        .flatMap((op) => Array.isArray(op?.["x-payment-info"]?.offers) ? op["x-payment-info"].offers : [])
        .filter((offer) => typeof offer?.method === "string" && ["tempo", "evm"].includes(offer.method.toLowerCase()));
      if (explicit.some((declaration) => !mpp.offers.some((offer) => explicitMppOfferMatches(declaration, offer)))) {
        findings.push("mpp_declaration_runtime_mismatch");
      }
    }

    if (!mppOnly && !x402.error && !mpp.error) {
      const xOffer = x402.accepts[0];
      const evmOffer = mpp.offers.find((offer) => offer.method === "evm") || mpp.offers[0];
      if (!equivalentEconomics(xOffer, evmOffer)) findings.push("x402_mpp_economics_mismatch");
      const declaredEvm = mppDeclared.find((offer) => offer.method === "evm");
      const declaredX402 = mppDeclared.find((offer) => offer.method === "x402");
      if (declaredEvm && !equivalentEconomics(declaredEvm, evmOffer)) findings.push("mpp_declaration_runtime_mismatch");
      if (declaredX402 && !equivalentEconomics(declaredX402, xOffer)) findings.push("x402_declaration_runtime_mismatch");
    }

    addRoute({
      method,
      route,
      status: response.status,
      queryKeys,
      valid: findings.length === 0,
      runtimeChallengeVerified: response.status === 402 && !isNonPaidChallenge
        && (mppOnly && x402Header === undefined || x402Bound)
        && (!(expectsMpp || !mpp.error) || mppBound),
      probe: { attempted: true, reason: null },
      findings,
      protocols: [...new Set(protocols)].sort(),
      economics: {
        x402: x402.error ? null : publicEconomics(x402.accepts[0]),
        mpp: mpp.error ? null : publicEconomics(mpp.offers.find((offer) => offer.method === "evm") || mpp.offers[0]),
        ...(mppOnly && { mppOffers: mpp.error ? [] : mpp.offers.map(publicEconomics) }),
      },
      discovery: {
        bazaar: bazaarObservation,
      },
      responseContract,
      repairPlan,
      purchaseEvidence,
    }, quoteMode === null ? null : observeQuoteLine(response, x402Header, x402, quoteMode));
  }

  const invalidRoutes = routes.filter((entry) => !entry.valid).length;
  const machineBuyable = invalidRoutes === 0 && routes.length > 0 && routes.every((entry) => entry.runtimeChallengeVerified);
  return {
    schemaVersion: SCHEMA_VERSION,
    checkedAt: new Date().toISOString(),
    origin: base.origin,
    versions: {
      x402: x402Document?.info?.version || null,
      mpp: mppDocument?.info?.version || null,
    },
    selection: {
      route: requestedRoute,
      method,
      requiredPaths: normalizedRequiredPaths,
      maxRoutes,
      availableRouteCount: availableRoutes.length,
    },
    routeCount: routes.length,
    validRoutes: routes.length - invalidRoutes,
    invalidRoutes,
    ok: invalidRoutes === 0 && routes.length > 0,
    machineBuyable,
    routes,
    safety: {
      credentialsUsed: false,
      paymentSigned: false,
      paymentSent: false,
      redirectsAllowed: false,
      dnsPinned: true,
      rawPaymentHeadersRetained: false,
      opaqueStateRetained: false,
      queryValuesRetained: false,
    },
    policy: { requireBazaar, requirePurchaseEvidence },
    ...(quoteMode !== null && { quoteTransport: {
      maxLineBytes: quoteMode === "measure" ? null : quoteMode,
      ok: routes.length > 0 && routes.every(({ quoteTransport: { status } }) =>
        status === "measured" || status === "within_budget"),
    } }),
    boundary: "Unpaid point-in-time contract integrity only. No claim about settlement, paid delivery, catalog indexing, identity, or future availability.",
  };
}

export async function auditOrigin({
  origin,
  x402Path = "/openapi.json",
  mppPath = "/mpp-openapi.json",
  requestImpl = requestPinned,
  publicDns = false,
  requireBazaar = false,
  requirePurchaseEvidence = false,
  route = null,
  method = "GET",
  requiredPaths = [],
  maxRoutes = DEFAULT_MAX_ROUTES,
  quoteTransport = null,
} = {}) {
  const quoteMode = parseQuoteTransportOption(quoteTransport);
  const base = normalizeOrigin(origin);
  const requestOptions = { userAgent: "agent-payment-integrity/0.1", publicDns };
  const x402Result = await fetchJsonResponse(new URL(x402Path, base), { requestImpl, requestOptions });
  const x402Document = x402Result.document;
  function companionRedirect(error) {
    if (x402Path === "/openapi.json" && mppPath === "/mpp-openapi.json") {
      error.diagnostic = {
        code: "companion_redirect",
        document: "/mpp-openapi.json",
        primary: "/openapi.json",
        declaration: primaryDeclaration(base, x402Result, route, method, requiredPaths, maxRoutes),
      };
    }
    return error;
  }

  let mppResponse;
  try {
    mppResponse = await requestImpl(new URL(mppPath, base), requestOptions);
  } catch (error) {
    if (error?.message === "redirects are not allowed") {
      throw companionRedirect(new Error("redirects are not allowed"));
    }
    throw error;
  }
  // Only this request's returned numeric 404 can skip the companion.
  // Even a DocumentHttpError from a previous request is still a failure.
  if (mppResponse instanceof Error) throw mppResponse;
  const { status } = mppResponse;
  if (Number.isInteger(status) && status >= 300 && status < 400) {
    throw companionRedirect(new DocumentHttpError(mppResponse));
  }
  let mppDocument = null;
  if (status === 404) {
    mppResponse = null;
  } else {
    mppDocument = parseJsonResponse(mppResponse).document;
    if (!isPlainObject(mppDocument)) throw new Error("MPP OpenAPI document must be an object");
  }
  const boundRequest = (url, options = {}) => requestImpl(url, { ...requestOptions, ...options });
  const x402Link = x402Result.response.headers?.link || null;
  const mppLink = mppResponse?.headers?.link || null;
  if (x402Link && mppLink) {
    const x402Manifest = selectPurchaseEvidenceLink(x402Link, base);
    const mppManifest = selectPurchaseEvidenceLink(mppLink, base);
    if (x402Manifest !== mppManifest) throw new Error("OpenAPI entry points advertise different purchase evidence manifests");
  }
  const entryPurchaseEvidenceLink = x402Link || mppLink;
  const manifestCache = new Map();
  const purchaseEvidenceLoader = async (url) => {
    if (!manifestCache.has(url)) {
      manifestCache.set(url, fetchJson(url, {
        requestImpl,
        requestOptions: { ...requestOptions, maxBytes: 512_000 },
      }));
    }
    return manifestCache.get(url);
  };
  const report = await auditIntegrity({
    origin: base,
    x402Document,
    mppDocument,
    requireBazaar,
    requirePurchaseEvidence,
    purchaseEvidenceLink: entryPurchaseEvidenceLink,
    purchaseEvidenceLoader,
    route,
    method,
    requiredPaths,
    maxRoutes,
    quoteTransport: quoteMode,
    requestImpl: boundRequest,
  });
  report.safety.dnsMode = publicDns ? "explicit-public-doh" : "system-resolver";
  return report;
}

export function createPurchaseEvidenceScaffold({
  report,
  serviceVersion,
  assertReadOnlyPost = false,
} = {}) {
  if (!isPlainObject(report) || report.schemaVersion !== SCHEMA_VERSION || report.ok !== true) {
    throw new Error("a passing agent-payment-integrity audit report is required");
  }
  const origin = normalizeOrigin(report.origin).origin;
  const version = String(serviceVersion || "").trim();
  if (!version || version.length > 100) throw new Error("serviceVersion is required and must be at most 100 characters");
  if (!Array.isArray(report.routes) || report.routes.length < 1 || report.routes.length > 100) {
    throw new Error("audit report must contain 1 to 100 routes");
  }
  const protocols = [...new Set(report.routes.flatMap((route) => route.protocols || []))].sort();
  if (!protocols.length || protocols.some((protocol) => !["mpp", "x402"].includes(protocol))) {
    throw new Error("audit report has no supported payment protocol");
  }
  const operations = report.routes.map((route) => {
    const method = String(route?.method || "").toUpperCase();
    if (!route?.valid || !["GET", "POST"].includes(method)) {
      throw new Error("every scaffolded route must be a valid GET or POST audit result");
    }
    if (method === "POST" && assertReadOnlyPost !== true) {
      throw new Error("POST scaffolding requires an explicit read-only assertion");
    }
    if (method === "POST" && (report.routes.length !== 1 || report.selection?.route !== route.route)) {
      throw new Error("POST scaffolding requires one exact explicitly selected route");
    }
    if (route.responseContract?.decision !== "admissible") {
      throw new Error("every scaffolded route requires an admissible response contract");
    }
    return {
      method,
      path: route.route,
      effect: "read_only",
      output: {
        mediaType: "application/json",
        schemaDigest: route.responseContract.schemaDigest,
        requiredPaths: route.responseContract.requiredPaths,
        declaration: "seller_declared",
      },
      replay: {},
      receipt: { runtimeValidationRequired: true },
    };
  });
  return createPurchaseEvidenceManifest({
    service: { origin, version },
    protocols,
    evidence: {},
    operations,
    boundary: {
      claims: "seller_declared_until_independently_verified",
      authorization: "This manifest is evidence for a separate buyer policy decision and is not permission to spend.",
      runtime: "The buyer must still verify the live payment challenge, paid response, receipt, settlement, and required output.",
      scaffold: "Generated from one passing credential-free point-in-time audit. Review, serve from the same origin, advertise the exact relation, and rerun integrity CI before release.",
    },
  });
}

export function toSarif(report) {
  const results = report.routes.flatMap((route) => route.findings.map((finding) => ({
    ruleId: finding.split(":", 1)[0],
    level: "error",
    message: { text: `${route.method || "GET"} ${route.route}: ${finding}` },
    locations: [{ physicalLocation: { artifactLocation: { uri: report.origin + route.route } } }],
  })));
  const quoteTransport = report.quoteTransport;
  if (quoteTransport) {
    for (const route of report.routes) {
      const { status, reason, lineBytes } = route.quoteTransport;
      if (status !== "over_budget" && status !== "unverified") continue;
      const detail = status === "over_budget"
        ? `${lineBytes} bytes exceeds ${quoteTransport.maxLineBytes}`
        : reason;
      results.push({
        ruleId: `x402_quote_transport_${status}`,
        level: "error",
        message: { text: `${route.method} ${route.route}: x402 quote transport ${status} (${detail})` },
        locations: [{ physicalLocation: { artifactLocation: { uri: report.origin + route.route } } }],
      });
    }
  }
  return {
    version: "2.1.0",
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    runs: [{
      tool: { driver: { name: "agent-payment-integrity", version: TOOL_VERSION, rules: [] } },
      results,
      ...(quoteTransport && { properties: { quoteTransport: {
        ...quoteTransport,
        routes: report.routes.map(({ method, route, quoteTransport }) => ({ method, route, ...quoteTransport })),
      } } }),
    }],
  };
}
