import { test } from "node:test";
import assert from "node:assert/strict";
import { connect, OvnpError, localNetworkPermission, helpText } from "../ovnp.js";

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
function helper(port, routes = {}, { refuses = false } = {}) {
  const calls = [];
  const fetch = async (url, init = {}) => {
    calls.push({ url, init });
    const u = new URL(url);
    if (u.hostname !== "127.0.0.1" || Number(u.port) !== port) {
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
