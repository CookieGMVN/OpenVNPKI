// OVNP JavaScript SDK: call OVNP, the open-source signing helper for
// Vietnamese USB tokens, from a web page. Implements the OVNP Local Signing
// Protocol v1 (docs/protocol/ovnp-local-signing-protocol-v1.md).
// MIT licence. No dependencies, no build step.

const PORTS = Array.from({ length: 10 }, (_, i) => 52080 + i);
const DISCOVERY_TIMEOUT_MS = 1000;
/** The first try while Chrome may be asking the user: long, but not forever. */
const PROMPT_TIMEOUT_MS = 60_000;

/** `AbortSignal.timeout`, or the same built by hand where it is missing. */
function timeoutSignal(ms) {
  if (typeof AbortSignal.timeout === "function") return AbortSignal.timeout(ms);
  const controller = new AbortController();
  setTimeout(() => controller.abort(new DOMException("Timed out", "TimeoutError")), ms);
  return controller.signal;
}

/** Whether something answers on `base` when the answer is hidden from us.
 * OVNP sends a refused site no CORS headers, so a normal request fails
 * like a network error; a `no-cors` request still gets an opaque answer.
 * Only `GET /v1/status`, which never asks the user anything. */
async function answersOpaquely(fetch, base, timeoutMs) {
  try {
    await fetch(`${base}/v1/status`, {
      mode: "no-cors",
      targetAddressSpace: "loopback",
      signal: timeoutSignal(timeoutMs),
    });
    return true;
  } catch {
    return false;
  }
}

function refusedError() {
  return new OvnpError(
    "origin_not_allowed",
    0,
    "OVNP is running but does not allow this site, or another program holds its port.",
  );
}

/** An error from OVNP or from reaching it. `code` is the protocol's error
 * code, or one of `not_found`, `blocked`, `network`, `too_large`,
 * `bad_response`, `bad_digest` (raised before sending). `status` is the HTTP
 * status, 0 when there was no response. */
export class OvnpError extends Error {
  constructor(code, status, message) {
    super(message);
    this.name = "OvnpError";
    this.code = code;
    this.status = status;
    /** Set on `not_found` when the browser has denied loopback access. */
    this.blocked = false;
    /** Set on `not_found`: the browser is Safari. */
    this.safari = false;
  }
}

/** The browser's Local Network Access decision for loopback addresses:
 * `"granted"`, `"prompt"`, `"denied"`, or `"unknown"` where the browser has
 * no such permission. Queries only `loopback-network`; the legacy
 * `local-network-access` name crashes some older Chrome renderers. */
export async function localNetworkPermission({ navigator = globalThis.navigator } = {}) {
  try {
    const status = await navigator.permissions.query({ name: "loopback-network" });
    return ["granted", "prompt", "denied"].includes(status.state) ? status.state : "unknown";
  } catch {
    return "unknown";
  }
}

/** Whether `navigator` is Safari: its user agent says Safari, and none of
 * the other browsers that also say it. */
export function isSafari(navigator = globalThis.navigator) {
  const ua = navigator?.userAgent;
  if (typeof ua !== "string") return false;
  return ua.includes("Safari/") && !/Chrome|Chromium|CriOS|FxiOS|Edg|OPR|Android/.test(ua);
}

/** Finds OVNP on 127.0.0.1, ports 52080 to 52089 in order, and returns a
 * client for it. Tries `http://` first; only when none answers and the page
 * is on `https:` (Safari support in OVNP) does it try `https://` on the same
 * ports. Rejects with `OvnpError("not_found")`; its `blocked` is true when
 * the browser has denied loopback access, and its `safari` when the browser
 * is Safari. */
export async function connect({
  ports = PORTS,
  timeoutMs = DISCOVERY_TIMEOUT_MS,
  promptTimeoutMs = PROMPT_TIMEOUT_MS,
  fetch = globalThis.fetch.bind(globalThis),
  navigator = globalThis.navigator,
  location = globalThis.location,
} = {}) {
  // Chrome may hold the first request while it asks the user whether this
  // site may reach the computer; a short timeout would cut that short.
  const mayPrompt = (await localNetworkPermission({ navigator })) === "prompt";
  const unreachable = [];
  const schemes = location?.protocol === "https:" ? ["http", "https"] : ["http"];
  for (const scheme of schemes) {
    for (const [i, port] of ports.entries()) {
      const base = `${scheme}://127.0.0.1:${port}`;
      // The long limit is for the very first try only.
      const limit = mayPrompt && scheme === "http" && i === 0 ? promptTimeoutMs : timeoutMs;
      let res;
      try {
        res = await fetch(`${base}/v1/status`, {
          targetAddressSpace: "loopback",
          signal: timeoutSignal(limit),
        });
      } catch {
        unreachable.push(base);
        continue;
      }
      let body = null;
      try {
        body = res.ok ? await res.json() : null;
      } catch {
        // Not JSON: not OVNP.
      }
      if (body && typeof body.version === "string") {
        return new OvnpClient(base, fetch, navigator);
      }
    }
  }
  const blocked = (await localNetworkPermission({ navigator })) === "denied";
  if (!blocked) {
    for (const base of unreachable) {
      if (await answersOpaquely(fetch, base, timeoutMs)) throw refusedError();
    }
  }
  const error = new OvnpError(
    "not_found",
    0,
    "OVNP was not found on 127.0.0.1, ports 52080 to 52089.",
  );
  error.blocked = blocked;
  error.safari = isSafari(navigator);
  throw error;
}

class OvnpClient {
  constructor(base, fetch, navigator) {
    /** The helper's address, e.g. `http://127.0.0.1:52080`. */
    this.base = base;
    this._fetch = fetch;
    this._navigator = navigator;
  }

  /** `GET /v1/status`. */
  status() {
    return this._call("GET", "/v1/status", undefined, undefined, (r) => {
      if (typeof r?.version !== "string") throw new TypeError("no version");
      return r;
    });
  }

  /** `GET /v1/certificates`, with `certificate` as bytes and the validity
   * dates as `Date`. */
  certificates() {
    return this._call("GET", "/v1/certificates", undefined, undefined, (list) => {
      if (!Array.isArray(list)) throw new TypeError("not a list");
      return list.map((c) => ({
        ...c,
        notBefore: new Date(c.notBefore),
        notAfter: new Date(c.notAfter),
        certificate: fromBase64(c.certificate),
      }));
    });
  }

  /** Hashes `data` (a string, as UTF-8, or bytes or a Blob) with SHA-256
   * and asks the user to sign the digest. Resolves when the user has
   * decided; there is no timeout, but `signal` can cancel waiting. */
  async sign({ certId, data, document, signal }) {
    const bytes = await toBytes(data);
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
    return this.signDigest({ certId, digest, document, signal });
  }

  /** `POST /v1/sign` with a SHA-256 digest the page computed (32 bytes). */
  async signDigest({ certId, digest, document, signal }) {
    const bytes = await toBytes(digest);
    if (bytes.length !== 32) {
      throw new OvnpError("bad_digest", 0, "A SHA-256 digest is 32 bytes.");
    }
    return this._call(
      "POST",
      "/v1/sign",
      { certId, digestAlg: "SHA-256", digest: toBase64(bytes), document },
      signal,
      (r) => ({
        signature: fromBase64(r.signature),
        certificate: fromBase64(r.certificate),
        publicKey: fromBase64(r.publicKey),
      }),
    );
  }

  /** `POST /v1/sign/xml`: sends the whole document (a string or UTF-8
   * bytes); OVNP shows the user what it says, signs it and returns it
   * signed. OVNP verifies the signature before returning it. */
  async signXml({ certId, profile, xml, signal }) {
    const bytes = typeof xml === "string" ? new TextEncoder().encode(xml) : await toBytes(xml);
    return this._call(
      "POST",
      "/v1/sign/xml",
      { certId, profile, xml: toBase64(bytes) },
      signal,
      (r) => ({
        xml: new TextDecoder("utf-8", { fatal: true }).decode(fromBase64(r.xml)),
        certificate: fromBase64(r.certificate),
      }),
    );
  }

  /** `POST /v1/sign/pdf`: sends the whole file (a Blob, an ArrayBuffer or a
   * Uint8Array, up to 16 MiB); OVNP shows the user what it read, signs it
   * (PAdES, with a timestamp unless `timestamp` is `false`) and returns it
   * signed. `appearance` places a visible box, in points from the top-left
   * of the page as viewed. The original bytes are unchanged: OVNP appends
   * an incremental update. */
  async signPdf({ certId, pdf, fileName, appearance, timestamp, signal }) {
    if (typeof pdf === "string") throw new TypeError("Expected a Blob, an ArrayBuffer or a Uint8Array.");
    const bytes = await toBytes(pdf);
    const body = { certId, pdf: toBase64(bytes) };
    if (fileName !== undefined) body.fileName = fileName;
    if (appearance !== undefined) body.appearance = appearance;
    if (timestamp !== undefined) body.timestamp = timestamp;
    return this._call("POST", "/v1/sign/pdf", body, signal, (r) => {
      let stamp = null;
      if (r.timestamp != null) {
        const time = new Date(r.timestamp.time);
        if (Number.isNaN(time.getTime()) || typeof r.timestamp.tsa !== "string") {
          throw new TypeError("bad timestamp");
        }
        stamp = { time, tsa: r.timestamp.tsa };
      }
      return {
        pdf: fromBase64(r.pdf),
        certificate: fromBase64(r.certificate),
        timestamp: stamp,
      };
    });
  }

  /** One request. `read` turns a successful answer into the result; if it
   * throws, the answer was not what the protocol says (`bad_response`). */
  async _call(method, path, body, signal, read = (r) => r) {
    const init = { method, targetAddressSpace: "loopback" };
    if (body !== undefined) {
      init.headers = { "content-type": "application/json" };
      init.body = JSON.stringify(body);
    }
    if (signal) init.signal = signal;
    // Called unbound: a browser's fetch throws "Illegal invocation" when
    // `this` is anything but the window.
    const fetch = this._fetch;
    let res;
    try {
      res = await fetch(this.base + path, init);
    } catch (e) {
      if (e?.name === "AbortError" || signal?.aborted) throw e;
      if ((await localNetworkPermission({ navigator: this._navigator })) === "denied") {
        throw new OvnpError("blocked", 0, "The browser blocked this page from reaching OVNP.");
      }
      if (await answersOpaquely(fetch, this.base, DISCOVERY_TIMEOUT_MS)) throw refusedError();
      throw new OvnpError("network", 0, `Could not reach OVNP at ${this.base}.`);
    }
    let parsed;
    try {
      parsed = await res.json();
    } catch (e) {
      // The page gave up while the answer was arriving: that is the abort,
      // not a bad answer.
      if (signal?.aborted) throw signal.reason ?? e;
      parsed = undefined;
    }
    if (res.ok && parsed !== undefined) {
      try {
        return read(parsed);
      } catch {
        throw new OvnpError("bad_response", res.status, "OVNP's answer was not what the protocol says.");
      }
    }
    if (res.status === 413) {
      throw new OvnpError("too_large", 413, "The request is larger than OVNP accepts.");
    }
    if (!res.ok && typeof parsed?.error === "string") {
      throw new OvnpError(parsed.error, res.status, `OVNP answered ${res.status} ${parsed.error}.`);
    }
    throw new OvnpError("bad_response", res.status, `OVNP gave an unexpected answer (HTTP ${res.status}).`);
  }
}

const HELP = {
  en: {
    not_found:
      "OVNP is not running on this computer. Start OVNP (it lives in the menu bar or system tray) and try again.",
    not_found_safari:
      "Safari can't reach OVNP. Open this page in Chrome, Edge or Firefox to sign, or turn on Safari support in OVNP \u2192 Settings.",
    blocked:
      "Your browser is blocking this page from reaching OVNP on your computer. Allow local network access for this site in the browser's site settings, then try again.",
    network: "The connection to OVNP was lost. Check that OVNP is still running and try again.",
    origin_not_allowed: "OVNP does not allow this site. Allow it in OVNP, under Allowed sites, then try again.",
    denied: "You declined the request in OVNP.",
    cancelled: "The request was closed in OVNP before it was approved.",
    no_such_certificate: "The certificate is no longer available. Check that the token is plugged in.",
    token_removed: "The token was unplugged. Plug it back in and try again.",
    pin_locked: "The token's PIN is locked. Ask your certificate authority to unlock it.",
    bad_document:
      "OVNP cannot sign this document. If it is a PDF, re-save it or use Print to PDF, then try again.",
    unknown_profile: "This version of OVNP cannot sign this kind of document. Update OVNP.",
    timestamp_failed:
      "The timestamp server could not provide a valid timestamp. Try again, or ask the site to sign without a timestamp.",
    too_large: "The document is too large for OVNP. A PDF can be up to 16 MiB.",
    other: "OVNP could not complete the request.",
  },
  vi: {
    not_found:
      "OVNP chưa chạy trên máy tính này. Hãy mở OVNP (biểu tượng nằm trên thanh menu hoặc khay hệ thống) rồi thử lại.",
    not_found_safari:
      "Safari không kết nối được tới OVNP. Hãy mở trang này bằng Chrome, Edge hoặc Firefox để ký, hoặc bật Hỗ trợ Safari trong OVNP \u2192 Cài đặt.",
    blocked:
      "Trình duyệt đang chặn trang này kết nối tới OVNP trên máy tính của bạn. Hãy cho phép truy cập mạng cục bộ cho trang này trong phần cài đặt trang của trình duyệt, rồi thử lại.",
    network: "Mất kết nối tới OVNP. Hãy kiểm tra OVNP vẫn đang chạy rồi thử lại.",
    origin_not_allowed:
      "OVNP chưa cho phép trang này. Hãy cho phép trong OVNP, mục Trang web được phép, rồi thử lại.",
    denied: "Bạn đã từ chối yêu cầu trong OVNP.",
    cancelled: "Yêu cầu đã bị đóng trong OVNP trước khi được duyệt.",
    no_such_certificate: "Chứng thư số không còn khả dụng. Hãy kiểm tra token đã được cắm.",
    token_removed: "Token đã bị rút ra. Hãy cắm lại rồi thử lại.",
    pin_locked: "Mã PIN của token đã bị khóa. Hãy liên hệ tổ chức cung cấp chứng thư số để mở khóa.",
    bad_document:
      "OVNP không ký được tài liệu này. Nếu là tệp PDF, hãy lưu lại hoặc dùng In ra PDF rồi thử lại.",
    unknown_profile: "Phiên bản OVNP này chưa ký được loại tài liệu này. Hãy cập nhật OVNP.",
    timestamp_failed:
      "Máy chủ dấu thời gian không cấp được dấu thời gian hợp lệ. Hãy thử lại, hoặc đề nghị trang web ký không kèm dấu thời gian.",
    too_large: "Tài liệu quá lớn so với giới hạn của OVNP. Tệp PDF tối đa 16 MiB.",
    other: "OVNP không thực hiện được yêu cầu.",
  },
};

/** One sentence for the page to show the user about `error`, in English
 * (`"en"`) or Vietnamese (`"vi"`). */
export function helpText(error, lang = "en") {
  const table = HELP[lang] ?? HELP.en;
  let code = error?.code;
  if (code === "not_found") {
    if (error.blocked) code = "blocked";
    else if (error.safari) code = "not_found_safari";
  }
  return table[code] ?? table.other;
}

async function toBytes(data) {
  if (typeof data === "string") return new TextEncoder().encode(data);
  if (data instanceof Uint8Array) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  if (typeof Blob !== "undefined" && data instanceof Blob) {
    return new Uint8Array(await data.arrayBuffer());
  }
  throw new TypeError("Expected a string, bytes or a Blob.");
}

// In chunks: spreading a large document into one call overflows the stack.
function toBase64(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(s);
}

function fromBase64(s) {
  if (typeof s !== "string") throw new TypeError("not base64");
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
}
