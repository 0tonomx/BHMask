const magic = new Uint8Array([66, 72, 77, 97, 115, 107, 49, 0]);
let privateIndex = null;
function progress(label, percent) {
  self.postMessage({ kind: "progress", label, percent });
}
async function fingerprint(file) {
  const hash = NobleHashes.sha256.create(),
    chunk = 4 * 1024 * 1024;
  try {
    let previous = -1;
    for (let at = 0; at < file.size; at += chunk) {
      const part = new Uint8Array(
        await file.slice(at, at + chunk).arrayBuffer(),
      );
      hash.update(part);
      const pct = Math.floor((100 * (at + part.length)) / file.size);
      if (pct !== previous) {
        progress("Checking ZIP fingerprint", pct);
        previous = pct;
      }
    }
    return Array.from(hash.digest(), (b) =>
      b.toString(16).padStart(2, "0"),
    ).join("");
  } finally {
    hash.destroy();
  }
}
async function unlock(file, archive, passphrase) {
  if (!self.crypto?.subtle)
    throw Error(
      "Open the downloaded HTML file directly in a current browser to use local decryption.",
    );
  const blob = new Uint8Array(await file.arrayBuffer());
  if (blob.length < 52 || !magic.every((b, i) => blob[i] === b))
    throw Error(
      "This file is not an encrypted BHMask map. Choose private.bhmap.",
    );
  const password = new TextEncoder().encode(passphrase);
  let keyBytes, plain, data;
  try {
    let previous = -10;
    keyBytes = await NobleHashes.scryptAsync(password, blob.subarray(8, 24), {
      N: 131072,
      r: 8,
      p: 1,
      dkLen: 32,
      asyncTick: 32,
      onProgress(fraction) {
        const pct = Math.floor(100 * fraction);
        if (pct >= previous + 5) {
          progress("Unlocking private map", pct);
          previous = pct;
        }
      },
    });
    const key = await self.crypto.subtle.importKey(
      "raw",
      keyBytes,
      "AES-GCM",
      false,
      ["decrypt"],
    );
    try {
      plain = new Uint8Array(
        await self.crypto.subtle.decrypt(
          {
            name: "AES-GCM",
            iv: blob.subarray(24, 36),
            additionalData: magic,
            tagLength: 128,
          },
          key,
          blob.subarray(36),
        ),
      );
    } catch {
      throw Error(
        "Could not unlock this map. Check the passphrase and the selected map file.",
      );
    }
    try {
      data = JSON.parse(
        new TextDecoder("utf-8", { fatal: true }).decode(plain),
      );
    } catch {
      throw Error("The unlocked map contains invalid data.");
    }
  } finally {
    password.fill(0);
    keyBytes?.fill(0);
    plain?.fill(0);
    blob.fill(0);
  }
  if (
    !Array.isArray(data?.objects) ||
    !data.references ||
    typeof data.references !== "object" ||
    Array.isArray(data.references) ||
    typeof data.sha256 !== "string" ||
    !/^[a-f0-9]{64}$/i.test(data.sha256)
  ) {
    throw Error(
      "This map format could not be read. Use the private.bhmap created by BHMask.",
    );
  }
  if (archive && (await fingerprint(archive)) !== data.sha256.toLowerCase()) {
    throw Error(
      "ZIP and map belong to different runs. Select the exact test.zip generated with this private.bhmap.",
    );
  }
  progress("Indexing identities", 100);
  privateIndex = createIndex(data);
  return { count: privateIndex.count, verified: !!archive };
}
function demo() {
  const domain = "D7A04C9EF.TEST",
    sid = "S-1-5-21-17001-17002-17003-";
  const records = [
    ["user", "USER-4C8A215D70F1BE", "MIRA", 100123, 1204],
    ["group", "GROUP-7F13E9A2048BD0", "DESIGN REVIEWERS", 100456, 2310],
    ["group", "GROUP-52CF0B36E918A7", "STAFF", 100789, 513],
  ];
  privateIndex = createIndex({
    objects: records.map(([type, name, original, n, o]) => ({
      type,
      test_id: sid + n,
      test_name: name + "@" + domain,
      original_id: "S-1-5-21-58000-58001-58002-" + o,
      original_name: original + "@CEDAR.EXAMPLE",
    })),
    references: {},
  });
  return {
    count: privateIndex.count,
    example: true,
    verified: false,
    sample:
      "Directory membership review\n\nUSER-4C8A215D70F1BE\n  └─ MemberOf → GROUP-7F13E9A2048BD0\n                  └─ MemberOf → GROUP-52CF0B36E918A7",
  };
}
self.onmessage = async (event) => {
  const m = event.data;
  try {
    if (m.op === "unlock" || m.op === "demo") {
      privateIndex = null;
      const result =
        m.op === "demo" ? demo() : await unlock(m.map, m.zip, m.password);
      self.postMessage({ kind: "ready", ...result });
    } else if (m.op === "translate" && privateIndex) {
      const translated = translateFinding(privateIndex, m.source);
      self.postMessage({
        kind: "translated",
        id: m.id,
        ...translated,
        graph: findingGraph(m.source, translated.rows),
      });
    }
  } catch (error) {
    if (m.op !== "translate") privateIndex = null;
    self.postMessage({
      kind: "problem",
      id: m.id,
      message: error?.message || "Could not read the selected data.",
    });
  }
};
