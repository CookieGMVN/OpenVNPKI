// Types for ovnp.js. See README.md.

/** Protocol error codes ([Section 8] of the spec) plus the SDK's own. */
export type OvnpErrorCode =
  | "bad_request"
  | "bad_digest"
  | "unknown_profile"
  | "bad_document"
  | "origin_not_allowed"
  | "denied"
  | "cancelled"
  | "no_such_certificate"
  | "token_removed"
  | "pin_locked"
  | "timestamp_failed"
  | "internal"
  | "not_found"
  | "blocked"
  | "network"
  | "too_large"
  | "bad_response"
  | (string & {});

export class OvnpError extends Error {
  constructor(code: OvnpErrorCode, status: number, message: string);
  readonly name: "OvnpError";
  /** The protocol's error code, or one of the SDK's: `not_found`, `blocked`,
   * `network`, `too_large`, `bad_response`, `bad_digest`. Unknown codes from
   * a newer OVNP pass through unchanged. */
  code: OvnpErrorCode;
  /** HTTP status, or 0 when there was no response. */
  status: number;
  /** On `not_found`: the browser has denied loopback access. */
  blocked: boolean;
  /** On `not_found`: the browser is Safari. */
  safari: boolean;
}

export type LocalNetworkPermission = "granted" | "prompt" | "denied" | "unknown";

/** The browser's Local Network Access decision for loopback addresses. */
export function localNetworkPermission(options?: { navigator?: Navigator }): Promise<LocalNetworkPermission>;

export interface ConnectOptions {
  /** Ports to try, in order. Default 52080 to 52089. */
  ports?: number[];
  /** Per-port discovery timeout. Default 1000 ms. */
  timeoutMs?: number;
  /** Timeout for the first port while the browser may be showing its Local
   * Network Access prompt. Default 60000 ms. */
  promptTimeoutMs?: number;
  fetch?: typeof globalThis.fetch;
  navigator?: Navigator;
  /** Where the page is; on `https:` the HTTPS ports are tried after HTTP. */
  location?: { protocol: string };
}

/** Whether the browser is Safari (not Chrome, Edge, Firefox or Opera). */
export function isSafari(navigator?: { userAgent?: string }): boolean;

/** Finds OVNP on 127.0.0.1 and returns a client. Rejects with
 * `OvnpError` code `not_found`, or `origin_not_allowed` when OVNP is running
 * but has refused this site. */
export function connect(options?: ConnectOptions): Promise<OvnpClient>;

export interface Status {
  version: string;
  tokens?: number;
  certificates?: number;
}

export type KeyKind = `RSA-${number}` | "EC-P256";
export type PinState = "ok" | "count_low" | "final_try" | "locked";

export interface Certificate {
  /** Opaque; pass it back as `certId`. */
  id: string;
  subjectCn: string;
  organization: string | null;
  /** Mã số thuế, from the subject UID `MST:<code>`. */
  taxCode: string | null;
  /** CCCD or CMND number, from the subject UID. */
  personalId: string | null;
  issuerCn: string;
  serialHex: string;
  notBefore: Date;
  notAfter: Date;
  key: KeyKind;
  pinState: PinState;
  /** DER X.509 certificate. */
  certificate: Uint8Array;
}

/** What the approval dialog shows for `sign` and `signDigest`. */
export interface DocumentDescription {
  name: string;
  /** Short label such as "xml", "pdf", "invoice". */
  kind: string;
  summary?: string | null;
}

export interface SignResult {
  /** RSASSA-PKCS1-v1_5, or 64-byte r‖s for EC-P256. Verifies with WebCrypto. */
  signature: Uint8Array;
  /** DER X.509 signing certificate. */
  certificate: Uint8Array;
  /** DER SubjectPublicKeyInfo. */
  publicKey: Uint8Array;
}

export interface XmlSignResult {
  /** The signed document. */
  xml: string;
  /** DER X.509 signing certificate. */
  certificate: Uint8Array;
}

/** A visible signature box, in PDF points from the top-left corner of the
 * page as viewed (after /Rotate). At least 120 × 36, inside the page. */
export interface PdfAppearance {
  /** 1-based. */
  page: number;
  x: number;
  y: number;
  width: number;
  height: number;
}

/** `true` (default): the server in the user's OVNP Settings, else the
 * Government CA's. `false`: no timestamp (PAdES B-B). `{ url }`: this server
 * first; only this form names the site's own server. */
export type PdfTimestamp = boolean | { url: string };

export interface PdfSignResult {
  /** The signed file: the original bytes followed by an incremental update. */
  pdf: Uint8Array;
  /** DER X.509 signing certificate. */
  certificate: Uint8Array;
  /** The trusted time and the host that answered; `null` when `timestamp` was `false`. */
  timestamp: { time: Date; tsa: string } | null;
}

export type Data = string | ArrayBuffer | ArrayBufferView | Blob;

export interface OvnpClient {
  /** The helper's address, e.g. `http://127.0.0.1:52080`. */
  readonly base: string;
  status(): Promise<Status>;
  certificates(): Promise<Certificate[]>;
  /** Hashes `data` with SHA-256 (strings as UTF-8) and asks the user to sign. */
  sign(request: {
    certId: string;
    data: Data;
    document: DocumentDescription;
    signal?: AbortSignal;
  }): Promise<SignResult>;
  /** Signs a SHA-256 digest the page computed: exactly 32 bytes. */
  signDigest(request: {
    certId: string;
    digest: ArrayBuffer | ArrayBufferView;
    document: DocumentDescription;
    signal?: AbortSignal;
  }): Promise<SignResult>;
  /** Sends the whole document; OVNP shows what it says and returns it signed. */
  signXml(request: {
    certId: string;
    profile: "vn-einvoice" | (string & {});
    xml: string | Uint8Array;
    signal?: AbortSignal;
  }): Promise<XmlSignResult>;
  /** Sends a whole PDF (up to 16 MiB); OVNP shows what it read and returns it
   * signed (PAdES B-B, or B-T with a timestamp). */
  signPdf(request: {
    certId: string;
    pdf: Blob | ArrayBuffer | Uint8Array;
    /** Shown in the approval dialog as named by the site. At most 255 characters. */
    fileName?: string;
    /** Without it the signature is invisible. */
    appearance?: PdfAppearance;
    timestamp?: PdfTimestamp;
    signal?: AbortSignal;
  }): Promise<PdfSignResult>;
}

/** One sentence for the page to show the user about `error`. */
export function helpText(error: unknown, lang?: "en" | "vi"): string;
