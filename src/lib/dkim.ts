export interface DkimRecord {
  raw: string;
  tags: Record<string, string>;
  version?: string;
  keyType: string;
  /** The public key, base64. Empty means the key is revoked. */
  publicKey?: string;
  revoked: boolean;
  /** Estimated RSA key size in bits, when it can be read from the key. */
  bits?: number;
  flags: string[];
  errors: string[];
  warnings: string[];
}

export interface DkimAnalysis {
  state: "missing" | "found" | "multiple";
  records: string[];
  record?: DkimRecord;
}

/** Size of an RSA public key in bits, from its base64 SubjectPublicKeyInfo. Returns undefined if it cannot be read. */
export function rsaBits(base64: string): number | undefined {
  try {
    const bin = atob(base64.replace(/\s+/g, ""));
    const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    let i = 0;
    const readLen = (): number => {
      let len = bytes[i++];
      if (len & 0x80) {
        const n = len & 0x7f;
        len = 0;
        for (let k = 0; k < n; k++) len = len * 256 + bytes[i++];
      }
      return len;
    };
    if (bytes[i++] !== 0x30) return undefined;
    readLen();
    if (bytes[i] === 0x30) {
      // SubjectPublicKeyInfo: skip the algorithm identifier, then the BIT STRING holding the RSAPublicKey.
      i++;
      const algLen = readLen();
      i += algLen;
      if (bytes[i++] !== 0x03) return undefined;
      readLen();
      i++; // unused bits
    }
    if (bytes[i++] !== 0x30) return undefined;
    readLen();
    if (bytes[i++] !== 0x02) return undefined;
    let modLen = readLen();
    while (modLen > 1 && bytes[i] === 0) {
      i++;
      modLen--;
    }
    return modLen * 8;
  } catch {
    return undefined;
  }
}

export function parseDkim(raw: string): DkimRecord {
  const errors: string[] = [];
  const warnings: string[] = [];
  const tags: Record<string, string> = {};
  for (const part of raw.trim().replace(/;$/, "").split(";")) {
    if (!part.trim()) continue;
    const m = /^\s*([a-z]+)\s*=\s*(.*?)\s*$/i.exec(part);
    if (!m) {
      errors.push(`Could not read "${part.trim()}".`);
      continue;
    }
    const name = m[1].toLowerCase();
    if (name in tags) warnings.push(`The tag "${name}" appears more than once.`);
    else tags[name] = m[2];
  }
  if (tags.v !== undefined && tags.v !== "DKIM1") errors.push(`"v=${tags.v}" is not valid. The version must be DKIM1.`);
  const keyType = (tags.k ?? "rsa").toLowerCase();
  if (keyType !== "rsa" && keyType !== "ed25519") warnings.push(`Unknown key type "${tags.k}".`);
  const publicKey = tags.p?.replace(/\s+/g, "");
  if (publicKey === undefined) errors.push('The record has no "p" tag with the public key.');
  else if (publicKey !== "" && !/^[A-Za-z0-9+/]+={0,2}$/.test(publicKey)) errors.push("The public key is not valid base64.");
  const revoked = publicKey === "";
  let bits: number | undefined;
  if (publicKey && keyType === "rsa" && !revoked) {
    bits = rsaBits(publicKey);
    if (bits !== undefined && bits < 1024) warnings.push(`The RSA key is about ${bits} bits. Keys shorter than 1024 bits are weak.`);
    else if (bits !== undefined && bits < 2048) warnings.push(`The RSA key is about ${bits} bits. 2048-bit keys are recommended.`);
  }
  const flags = (tags.t ?? "").split(":").map((s) => s.trim()).filter(Boolean);
  return { raw, tags, version: tags.v, keyType, publicKey, revoked, bits, flags, errors, warnings };
}

export function analyseDkim(txts: string[]): DkimAnalysis {
  const records = txts.map((t) => t.trim()).filter((t) => /(^|;)\s*(v=DKIM1|p=|k=)/i.test(t) || t.length > 0);
  if (records.length === 0) return { state: "missing", records };
  const dkim = records.filter((t) => !/^v=spf1/i.test(t));
  if (dkim.length === 0) return { state: "missing", records: [] };
  return { state: dkim.length > 1 ? "multiple" : "found", records: dkim, record: parseDkim(dkim[0]) };
}
