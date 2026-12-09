import { test } from "node:test";
import assert from "node:assert/strict";
import { connect, OvnpError, localNetworkPermission, helpText, isSafari } from "../ovnp.js";

const CERT = {
  id: "TOK1:01",
  subjectCn: "CÔNG TY TNHH GIẢI PHÁP ABC",
  organization: null,
  taxCode: "0101234567",
  personalId: null,
  issuerCn: "Test CA",
  serialHex: "01",
  notBefore: "2026-01-01T00:00:00Z",
  notAfter: "2027-01-01T00:00:00Z",
  key: "RSA-2048",
  pinState: "ok",
  certificate: "AQID",
};

const json = (status, body) =>
  new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: body === undefined ? {} : { "content-type": "application/json" },
  });

/** A fake helper on `port`; `routes` maps "METHOD /path" to a handler. */
function helper(port, routes = {}, { refuses = false, scheme = "http" } = {}) {
  const calls = [];
  const fetch = async (url, init = {}) => {
    calls.push({ url, init });
    const u = new URL(url);
    if (u.protocol !== `${scheme}:` || u.hostname !== "127.0.0.1" || Number(u.port) !== port) {
      throw new TypeError("Failed to fetch");
    }
    if (refuses) {
      // OVNP answers a refused site without CORS headers: the browser hides
      // the answer from a cors request and gives no-cors an opaque one.
      if (init.mode === "no-cors") return { type: "opaque", ok: false, status: 0 };
      throw new TypeError("Failed to fetch");
    }
    const key = `${init.method ?? "GET"} ${u.pathname}`;
    if (key === "GET /v1/status" && !routes[key]) return json(200, { version: "0.1.0" });
    const handler = routes[key];
    if (!handler) return json(404);
    return handler(init.body === undefined ? undefined : JSON.parse(init.body), init);
  };
  return { fetch, calls };
}

const b64 = (bytes) => Buffer.from(bytes).toString("base64");

test("connect finds the helper on the first port that answers", async () => {
  const h = helper(52082);
  const ovnp = await connect({ fetch: h.fetch });
  assert.equal(ovnp.base, "http://127.0.0.1:52082");
  const tried = h.calls.map((c) => new URL(c.url).port);
  assert.deepEqual(tried, ["52080", "52081", "52082"]);
});

test("every request asks the browser for loopback access", async () => {
  const h = helper(52080, { "GET /v1/certificates": () => json(200, []) });
  const ovnp = await connect({ fetch: h.fetch });
  await ovnp.certificates();
  assert.ok(h.calls.length >= 2);
  for (const c of h.calls) assert.equal(c.init.targetAddressSpace, "loopback");
});

test("every discovery try has a time limit", async () => {
  for (const state of ["prompt", "granted", "unknown"]) {
    const h = helper(52081);
    const navigator =
      state === "unknown" ? {} : { permissions: { query: async () => ({ state }) } };
    await connect({ fetch: h.fetch, navigator });
    for (const c of h.calls) assert.ok(c.init.signal, state);
  }
});

test("connect reports not_found when no port answers", async () => {
  const h = helper(1);
  await assert.rejects(connect({ fetch: h.fetch, navigator: {} }), (e) => {
    assert.ok(e instanceof OvnpError);
    assert.equal(e.code, "not_found");
    assert.equal(e.blocked, false);
    return true;
  });
  const discovery = h.calls.filter((c) => c.init.mode !== "no-cors");
  assert.equal(discovery.length, 10, "tries 52080 to 52089");
});

test("connect says when the browser blocked loopback access", async () => {
  const h = helper(1);
  const navigator = { permissions: { query: async () => ({ state: "denied" }) } };
  await assert.rejects(connect({ fetch: h.fetch, navigator }), (e) => {
    assert.equal(e.code, "not_found");
    assert.equal(e.blocked, true);
    return true;
  });
});

test("a status answer without a version is not the helper", async () => {
  const h = helper(52080, { "GET /v1/status": () => json(200, { ok: true }) });
  await assert.rejects(connect({ fetch: h.fetch, navigator: {} }), { code: "not_found" });
});

test("certificates come back with bytes and dates", async () => {
  const h = helper(52080, { "GET /v1/certificates": () => json(200, [CERT]) });
  const [c] = await (await connect({ fetch: h.fetch })).certificates();
  assert.deepEqual(c.certificate, new Uint8Array([1, 2, 3]));
  assert.ok(c.notAfter instanceof Date);
  assert.equal(c.notAfter.toISOString(), "2027-01-01T00:00:00.000Z");
  assert.equal(c.taxCode, "0101234567");
});

test("sign hashes the data and sends only the digest", async () => {
  let sent;
  const h = helper(52080, {
    "POST /v1/sign": (body) => {
      sent = body;
      return json(200, { signature: "BAU=", certificate: "AQID", publicKey: "Bgc=" });
    },
  });
  const ovnp = await connect({ fetch: h.fetch });
  const r = await ovnp.sign({
    certId: "TOK1:01",
    data: "Xin chào",
    document: { name: "a.txt", kind: "text", summary: "Xin chào" },
  });
  const expected = new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode("Xin chào")),
  );
  assert.deepEqual(sent, {
    certId: "TOK1:01",
    digestAlg: "SHA-256",
    digest: b64(expected),
    document: { name: "a.txt", kind: "text", summary: "Xin chào" },
  });
  assert.deepEqual(r.signature, new Uint8Array([4, 5]));
  assert.deepEqual(r.certificate, new Uint8Array([1, 2, 3]));
  assert.deepEqual(r.publicKey, new Uint8Array([6, 7]));
});

test("sign accepts bytes, buffers and blobs", async () => {
  const digests = [];
  const h = helper(52080, {
    "POST /v1/sign": (body) => {
      digests.push(body.digest);
      return json(200, { signature: "", certificate: "", publicKey: "" });
    },
  });
  const ovnp = await connect({ fetch: h.fetch });
  const document = { name: "x", kind: "bin" };
  const bytes = new Uint8Array([1, 2, 3]);
  for (const data of [bytes, bytes.buffer, new DataView(bytes.buffer), new Blob([bytes])]) {
    await ovnp.sign({ certId: "c", data, document });
  }
  assert.equal(new Set(digests).size, 1);
});

test("signDigest refuses a digest that is not 32 bytes without calling the helper", async () => {
  const h = helper(52080);
  const ovnp = await connect({ fetch: h.fetch });
  const before = h.calls.length;
  await assert.rejects(
    ovnp.signDigest({ certId: "c", digest: new Uint8Array(31), document: { name: "x", kind: "y" } }),
    { code: "bad_digest" },
  );
  assert.equal(h.calls.length, before);
});

test("signXml sends the document and returns it signed", async () => {
  let sent;
  const xml = `<?xml version="1.0" encoding="UTF-8"?><HDon>${"<a>Hóa đơn</a>".repeat(20000)}</HDon>`;
  const h = helper(52080, {
    "POST /v1/sign/xml": (body) => {
      sent = body;
      const doc = Buffer.from(body.xml, "base64").toString("utf8");
      return json(200, { xml: b64(Buffer.from(doc + "<!--signed-->")), certificate: "AQID" });
    },
  });
  const r = await (await connect({ fetch: h.fetch })).signXml({
    certId: "c",
    profile: "vn-einvoice",
    xml,
  });
  assert.equal(sent.profile, "vn-einvoice");
  assert.equal(Buffer.from(sent.xml, "base64").toString("utf8"), xml);
  assert.equal(r.xml, xml + "<!--signed-->");
  assert.deepEqual(r.certificate, new Uint8Array([1, 2, 3]));
});

const PDF = new Uint8Array([0x25, 0x50, 0x44, 0x46, 0x2d, 0x31, 0x2e, 0x37, 0x0a, 0xff, 0x00, 0x80]);

/** A fake helper whose `/v1/sign/pdf` records the body and returns the file with a marker. */
function pdfHelper(timestamp = { time: "2026-12-07T05:01:02Z", tsa: "tsa.ca.gov.vn" }) {
  const sent = [];
  const h = helper(52080, {
    "POST /v1/sign/pdf": (body) => {
      sent.push(body);
      const doc = Buffer.from(body.pdf, "base64");
      return json(200, {
        pdf: b64(Buffer.concat([doc, Buffer.from("%signed")])),
        certificate: "AQID",
        timestamp,
      });
    },
  });
  return { ...h, sent };
}

test("signPdf posts base64 and decodes the result", async () => {
  const h = pdfHelper();
  const appearance = { page: 1, x: 360, y: 730, width: 200, height: 70 };
  const r = await (await connect({ fetch: h.fetch })).signPdf({
    certId: "c",
    pdf: PDF,
    fileName: "hop-dong-12.pdf",
    appearance,
  });
  assert.equal(h.sent[0].certId, "c");
  assert.equal(h.sent[0].fileName, "hop-dong-12.pdf");
  assert.deepEqual(h.sent[0].appearance, appearance);
  assert.equal(h.sent[0].pdf, b64(PDF));
  assert.ok(r.pdf instanceof Uint8Array);
  assert.deepEqual(r.pdf, new Uint8Array([...PDF, ...Buffer.from("%signed")]));
  assert.deepEqual(r.certificate, new Uint8Array([1, 2, 3]));
  const call = h.calls.find((c) => c.url.endsWith("/v1/sign/pdf"));
  assert.equal(call.init.targetAddressSpace, "loopback");
});

test("signPdf accepts Blob, ArrayBuffer and Uint8Array", async () => {
  for (const pdf of [new Blob([PDF]), PDF.slice().buffer, PDF]) {
    const h = pdfHelper();
    await (await connect({ fetch: h.fetch })).signPdf({ certId: "c", pdf });
    assert.equal(h.sent[0].pdf, b64(PDF));
  }
});

test("signPdf leaves out what the caller did not give", async () => {
  const h = pdfHelper();
  await (await connect({ fetch: h.fetch })).signPdf({ certId: "c", pdf: PDF });
  assert.deepEqual(Object.keys(h.sent[0]).sort(), ["certId", "pdf"]);
});

test("signPdf timestamp time is a Date", async () => {
  const h = pdfHelper();
  const r = await (await connect({ fetch: h.fetch })).signPdf({ certId: "c", pdf: PDF });
  assert.ok(r.timestamp.time instanceof Date);
  assert.equal(r.timestamp.time.toISOString(), "2026-12-07T05:01:02.000Z");
  assert.equal(r.timestamp.tsa, "tsa.ca.gov.vn");
});

test("signPdf with timestamp false sends false and returns null", async () => {
  const h = pdfHelper(null);
  const r = await (await connect({ fetch: h.fetch })).signPdf({ certId: "c", pdf: PDF, timestamp: false });
  assert.equal(h.sent[0].timestamp, false);
  assert.equal(r.timestamp, null);
});

test("signPdf sends a timestamp server as given", async () => {
  const h = pdfHelper();
  await (await connect({ fetch: h.fetch })).signPdf({
    certId: "c",
    pdf: PDF,
    timestamp: { url: "https://tsa.example.vn/ts" },
  });
  assert.deepEqual(h.sent[0].timestamp, { url: "https://tsa.example.vn/ts" });
});

test("signPdf encodes a large file without overflowing the stack", async () => {
  const big = new Uint8Array(3 * 1024 * 1024 + 7);
  for (let i = 0; i < big.length; i++) big[i] = (i * 31 + 7) & 0xff;
  const h = pdfHelper();
  const r = await (await connect({ fetch: h.fetch })).signPdf({ certId: "c", pdf: big });
  assert.equal(h.sent[0].pdf, Buffer.from(big).toString("base64"));
  assert.equal(r.pdf.length, big.length + 7);
  assert.deepEqual(r.pdf.subarray(0, 100), big.subarray(0, 100));
});

test("signPdf rejects a timestamp_failed answer with its code and status", async () => {
  const h = helper(52080, { "POST /v1/sign/pdf": () => json(502, { error: "timestamp_failed" }) });
  await assert.rejects((await connect({ fetch: h.fetch })).signPdf({ certId: "c", pdf: PDF }), {
    code: "timestamp_failed",
    status: 502,
  });
});

test("signPdf passes the abort signal on", async () => {
  const h = pdfHelper();
  const controller = new AbortController();
  await (await connect({ fetch: h.fetch })).signPdf({ certId: "c", pdf: PDF, signal: controller.signal });
  const call = h.calls.find((c) => c.url.endsWith("/v1/sign/pdf"));
  assert.equal(call.init.signal, controller.signal);
});

test("signPdf refuses something that is not bytes without calling the helper", async () => {
  const h = pdfHelper();
  const ovnp = await connect({ fetch: h.fetch });
  const before = h.calls.length;
  await assert.rejects(ovnp.signPdf({ certId: "c", pdf: 42 }), TypeError);
  assert.equal(h.calls.length, before);
});

test("an answer to signPdf that is not what the protocol says is bad_response", async () => {
  const h = helper(52080, { "POST /v1/sign/pdf": () => json(200, { pdf: 5, certificate: "", timestamp: null }) });
  await assert.rejects((await connect({ fetch: h.fetch })).signPdf({ certId: "c", pdf: PDF }), {
    code: "bad_response",
  });
});

test("helpText timestamp_failed en/vi", () => {
  const e = new OvnpError("timestamp_failed", 502, "x");
  assert.equal(
    helpText(e),
    "The timestamp server could not provide a valid timestamp. Try again, or ask the site to sign without a timestamp.",
  );
  assert.equal(
    helpText(e, "vi"),
    "Máy chủ dấu thời gian không cấp được dấu thời gian hợp lệ. Hãy thử lại, hoặc đề nghị trang web ký không kèm dấu thời gian.",
  );
});

test("helpText bad_document tells the user how to retry a PDF", () => {
  const e = new OvnpError("bad_document", 400, "x");
  assert.equal(
    helpText(e),
    "OVNP cannot sign this document. If it is a PDF, re-save it or use Print to PDF, then try again.",
  );
  assert.equal(
    helpText(e, "vi"),
    "OVNP không ký được tài liệu này. Nếu là tệp PDF, hãy lưu lại hoặc dùng In ra PDF rồi thử lại.",
  );
});

test("helpText too_large mentions the PDF limit", () => {
  const e = new OvnpError("too_large", 413, "x");
  assert.match(helpText(e), /16 MiB/);
  assert.match(helpText(e, "vi"), /16 MiB/);
});

test("sign calls wait for the user: no timeout, but the page can cancel", async () => {
  const h = helper(52080, {
    "POST /v1/sign": () => json(200, { signature: "", certificate: "", publicKey: "" }),
  });
  const ovnp = await connect({ fetch: h.fetch });
  const document = { name: "x", kind: "y" };
  await ovnp.signDigest({ certId: "c", digest: new Uint8Array(32), document });
  assert.equal(h.calls.at(-1).init.signal, undefined);
  const controller = new AbortController();
  await ovnp.signDigest({ certId: "c", digest: new Uint8Array(32), document, signal: controller.signal });
  assert.equal(h.calls.at(-1).init.signal, controller.signal);
});

test("protocol errors keep their code and HTTP status", async () => {
  const replies = {
    denied: json(403, { error: "denied" }),
    pin_locked: json(423, { error: "pin_locked" }),
    some_future_code: json(400, { error: "some_future_code" }),
    too_large: json(413),
    bad_response: new Response("<html>", { status: 502 }),
  };
  for (const [code, reply] of Object.entries(replies)) {
    const h = helper(52080, { "POST /v1/sign/xml": () => reply });
    const ovnp = await connect({ fetch: h.fetch });
    await assert.rejects(ovnp.signXml({ certId: "c", profile: "vn-einvoice", xml: "<HDon/>" }), (e) => {
      assert.ok(e instanceof OvnpError, code);
      assert.equal(e.code, code);
      assert.equal(e.status, reply.status);
      return true;
    });
  }
});

test("a dropped connection is a network error, or blocked when the browser denied access", async () => {
  for (const [state, code] of [["granted", "network"], ["denied", "blocked"]]) {
    let up = true;
    const base = helper(52080);
    const fetch = async (url, init) => {
      if (!up) throw new TypeError("Failed to fetch");
      return base.fetch(url, init);
    };
    const navigator = { permissions: { query: async () => ({ state }) } };
    const ovnp = await connect({ fetch, navigator });
    up = false;
    await assert.rejects(ovnp.certificates(), (e) => {
      assert.equal(e.code, code);
      assert.equal(e.status, 0);
      return true;
    });
  }
});

test("an aborted sign call rejects with the abort, not a network error", async () => {
  const base = helper(52080);
  const fetch = async (url, init) => {
    if (init.signal?.aborted) throw new DOMException("The operation was aborted.", "AbortError");
    return base.fetch(url, init);
  };
  const ovnp = await connect({ fetch });
  const controller = new AbortController();
  controller.abort();
  await assert.rejects(
    ovnp.signDigest({ certId: "c", digest: new Uint8Array(32), document: { name: "x", kind: "y" }, signal: controller.signal }),
    { name: "AbortError" },
  );
});

test("a site OVNP refuses is told so, not that OVNP is missing", async () => {
  const h = helper(52083, {}, { refuses: true });
  await assert.rejects(connect({ fetch: h.fetch, navigator: {} }), (e) => {
    assert.equal(e.code, "origin_not_allowed");
    assert.equal(e.status, 0);
    return true;
  });
  const probes = h.calls.filter((c) => c.init.mode === "no-cors");
  assert.ok(probes.length >= 1);
  for (const p of probes) {
    assert.equal(new URL(p.url).pathname, "/v1/status", "probes never sign");
    assert.equal(p.init.targetAddressSpace, "loopback");
  }
});

test("a site refused after connecting is told so", async () => {
  let refuses = false;
  const base = helper(52080);
  const refused = helper(52080, {}, { refuses: true });
  const fetch = (url, init) => (refuses ? refused.fetch(url, init) : base.fetch(url, init));
  const ovnp = await connect({ fetch, navigator: {} });
  refuses = true;
  await assert.rejects(ovnp.certificates(), { code: "origin_not_allowed", status: 0 });
});

test("answers that are not what the protocol says are bad_response", async () => {
  const cases = [
    ["GET /v1/certificates", (o) => o.certificates(), json(200, null)],
    ["GET /v1/certificates", (o) => o.certificates(), json(200, {})],
    ["GET /v1/certificates", (o) => o.certificates(), json(200, [{ ...CERT, certificate: "%%" }])],
    ["POST /v1/sign", (o) => o.signDigest({ certId: "c", digest: new Uint8Array(32), document: { name: "x", kind: "y" } }), json(200, {})],
    ["POST /v1/sign/xml", (o) => o.signXml({ certId: "c", profile: "vn-einvoice", xml: "<HDon/>" }), json(200, { xml: b64([0xff, 0xfe]), certificate: "" })],
    ["POST /v1/sign/xml", (o) => o.signXml({ certId: "c", profile: "vn-einvoice", xml: "<HDon/>" }), json(200, { xml: 5, certificate: "" })],
  ];
  for (const [route, call, reply] of cases) {
    const h = helper(52080, { [route]: () => reply });
    const ovnp = await connect({ fetch: h.fetch });
    await assert.rejects(call(ovnp), (e) => {
      assert.ok(e instanceof OvnpError, `${route}: ${e}`);
      assert.equal(e.code, "bad_response", route);
      return true;
    });
  }
});

test("a sign call is sent once, whatever the answer", async () => {
  for (const reply of [() => json(500, { error: "internal" }), () => { throw new TypeError("Failed to fetch"); }]) {
    const h = helper(52080, { "POST /v1/sign": reply });
    const ovnp = await connect({ fetch: h.fetch, navigator: {} });
    await assert.rejects(ovnp.signDigest({ certId: "c", digest: new Uint8Array(32), document: { name: "x", kind: "y" } }));
    assert.equal(h.calls.filter((c) => c.init.method === "POST").length, 1);
  }
});

test("while the prompt may be open, the first try still has a long limit", async () => {
  const h = helper(52080);
  const navigator = { permissions: { query: async () => ({ state: "prompt" }) } };
  const used = [];
  const fetch = (url, init) => {
    used.push(init.signal);
    return h.fetch(url, init);
  };
  await connect({ fetch, navigator, promptTimeoutMs: 60_000 });
  assert.ok(used[0], "never wait forever");
});

test("a fetch that needs window as this still works after connect", async () => {
  const h = helper(52080, { "GET /v1/certificates": () => json(200, []) });
  const owner = {};
  function strictFetch(url, init) {
    if (this !== undefined && this !== globalThis && this !== owner) throw new TypeError("Illegal invocation");
    return h.fetch(url, init);
  }
  const ovnp = await connect({ fetch: strictFetch });
  assert.deepEqual(await ovnp.certificates(), []);
});

test("aborting while the answer is read rejects with the abort", async () => {
  const controller = new AbortController();
  const base = helper(52080);
  const fetch = async (url, init) => {
    if (init.method !== "POST") return base.fetch(url, init);
    return {
      ok: true,
      status: 200,
      json: async () => {
        controller.abort();
        throw new DOMException("The operation was aborted.", "AbortError");
      },
    };
  };
  const ovnp = await connect({ fetch });
  await assert.rejects(
    ovnp.signDigest({ certId: "c", digest: new Uint8Array(32), document: { name: "x", kind: "y" }, signal: controller.signal }),
    { name: "AbortError" },
  );
});

test("localNetworkPermission asks for loopback-network only", async () => {
  const asked = [];
  const nav = (answer) => ({
    permissions: {
      query: async ({ name }) => {
        asked.push(name);
        return answer(name);
      },
    },
  });
  assert.equal(await localNetworkPermission({ navigator: nav(() => ({ state: "granted" })) }), "granted");
  assert.equal(await localNetworkPermission({ navigator: nav(() => ({ state: "prompt" })) }), "prompt");
  assert.equal(
    await localNetworkPermission({
      navigator: nav(() => {
        throw new TypeError("not a valid permission name");
      }),
    }),
    "unknown",
  );
  assert.equal(await localNetworkPermission({ navigator: {} }), "unknown");
  assert.equal(await localNetworkPermission({ navigator: undefined }), "unknown");
  assert.deepEqual([...new Set(asked)], ["loopback-network"]);
});

test("helpText explains errors in English and Vietnamese", () => {
  const notFound = new OvnpError("not_found", 0, "x");
  assert.match(helpText(notFound), /OVNP/);
  assert.match(helpText(notFound, "vi"), /OVNP/);
  assert.notEqual(helpText(notFound), helpText(notFound, "vi"));
  const blocked = Object.assign(new OvnpError("not_found", 0, "x"), { blocked: true });
  assert.notEqual(helpText(blocked), helpText(notFound));
  for (const code of ["denied", "cancelled", "pin_locked", "token_removed", "bad_document", "origin_not_allowed"]) {
    const en = helpText(new OvnpError(code, 400, "x"));
    const vi = helpText(new OvnpError(code, 400, "x"), "vi");
    assert.ok(en && vi && en !== vi, code);
  }
  assert.ok(helpText(new OvnpError("never_heard_of_it", 400, "x")).length > 0);
});

const SAFARI_UA =
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15";

test("on an https page, connect tries https after http", async () => {
  const h = helper(52081, {}, { scheme: "https" });
  const ovnp = await connect({ fetch: h.fetch, navigator: {}, location: { protocol: "https:" } });
  assert.equal(ovnp.base, "https://127.0.0.1:52081");
  const urls = h.calls.map((c) => c.url);
  assert.deepEqual(urls.slice(0, 10), Array.from({ length: 10 }, (_, i) => `http://127.0.0.1:${52080 + i}/v1/status`));
  assert.deepEqual(urls.slice(10), ["https://127.0.0.1:52080/v1/status", "https://127.0.0.1:52081/v1/status"]);
});

test("on an http page, connect never tries https", async () => {
  const h = helper(52081, {}, { scheme: "https" });
  await assert.rejects(connect({ fetch: h.fetch, navigator: {}, location: { protocol: "http:" } }), (e) => {
    assert.equal(e.code, "not_found");
    return true;
  });
  assert.ok(h.calls.every((c) => c.url.startsWith("http://")));
});

test("when http answers, https is never tried", async () => {
  const h = helper(52082);
  const ovnp = await connect({ fetch: h.fetch, navigator: {}, location: { protocol: "https:" } });
  assert.equal(ovnp.base, "http://127.0.0.1:52082");
  assert.ok(h.calls.every((c) => c.url.startsWith("http://")));
});

test("the https pass has no long prompt limit", async () => {
  const h = helper(1);
  const navigator = { permissions: { query: async () => ({ state: "prompt" }) } };
  const limits = [];
  const real = AbortSignal.timeout;
  AbortSignal.timeout = (ms) => (limits.push(ms), real.call(AbortSignal, ms));
  try {
    await assert.rejects(
      connect({ fetch: h.fetch, navigator, location: { protocol: "https:" }, timeoutMs: 7, promptTimeoutMs: 99 }),
    );
  } finally {
    AbortSignal.timeout = real;
  }
  assert.equal(limits[0], 99);
  assert.equal(limits.filter((ms) => ms === 99).length, 1);
  assert.equal(limits.slice(1, 20).every((ms) => ms === 7), true);
});

test("a refused site on https is told so", async () => {
  const h = helper(52083, {}, { refuses: true, scheme: "https" });
  await assert.rejects(connect({ fetch: h.fetch, navigator: {}, location: { protocol: "https:" } }), (e) => {
    assert.equal(e.code, "origin_not_allowed");
    return true;
  });
});

test("not_found in Safari says to use another browser", async () => {
  const h = helper(1);
  const navigator = { userAgent: SAFARI_UA };
  await assert.rejects(connect({ fetch: h.fetch, navigator }), (e) => {
    assert.equal(e.code, "not_found");
    assert.equal(e.safari, true);
    assert.equal(
      helpText(e, "en"),
      "Safari can't reach OVNP. Open this page in Chrome, Edge or Firefox to sign, or turn on Safari support in OVNP \u2192 Settings.",
    );
    assert.equal(
      helpText(e, "vi"),
      "Safari kh\u00f4ng k\u1ebft n\u1ed1i \u0111\u01b0\u1ee3c t\u1edbi OVNP. H\u00e3y m\u1edf trang n\u00e0y b\u1eb1ng Chrome, Edge ho\u1eb7c Firefox \u0111\u1ec3 k\u00fd, ho\u1eb7c b\u1eadt H\u1ed7 tr\u1ee3 Safari trong OVNP \u2192 C\u00e0i \u0111\u1eb7t.",
    );
    return true;
  });
});

test("not_found outside Safari is not marked safari, and blocked wins", async () => {
  const h = helper(1);
  await assert.rejects(connect({ fetch: h.fetch, navigator: {} }), (e) => e.safari === false);
  const navigator = { userAgent: SAFARI_UA, permissions: { query: async () => ({ state: "denied" }) } };
  await assert.rejects(connect({ fetch: h.fetch, navigator }), (e) => {
    assert.equal(e.safari, true);
    assert.equal(helpText(e, "en"), helpText({ code: "blocked" }, "en"));
    return true;
  });
});

test("isSafari tells Safari from Chrome, Edge and Firefox", () => {
  const cases = [
    [SAFARI_UA, true],
    ["Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", false],
    ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0", false],
    ["Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:133.0) Gecko/20100101 Firefox/133.0", false],
    ["Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0.6778.73 Mobile/15E148 Safari/604.1", false],
    ["Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/133.0 Mobile/15E148 Safari/605.1.15", false],
    ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 OPR/115.0.0.0", false],
    ["Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36", false],
  ];
  for (const [userAgent, expected] of cases) {
    assert.equal(isSafari({ userAgent }), expected, userAgent);
  }
  assert.equal(isSafari(undefined), false);
  assert.equal(isSafari({}), false);
});
