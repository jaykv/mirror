#!/usr/bin/env node
// Check every package in one or more pnpm, bun or npm lockfiles against the npm registry's
// own signatures, before anything from them is bundled.
//
//   node npm_verify.mjs --lockfile a/pnpm-lock.yaml [--lockfile b/...] [--bunlock c/bun.lock]
//        [--npmlock d/package-lock.json]
//        --keys npm-registry-keys.json --out report.json
//        [--extra pnpm@11.28.11 --extra-dir dir]
//
// For each name@version it checks, failing closed on any miss:
//   1. the lockfile entry comes from the npm registry and carries a sha512 integrity;
//   2. the registry's dist.integrity for that version is exactly the lockfile's;
//   3. dist.signatures holds an ECDSA P-256 signature over "name@version:integrity"
//      by one of the registry keys PINNED in npm-registry-keys.json (a key the registry
//      lists but this repo does not pin is ignored);
//   4. a signature by a key that has since expired only counts when that version
//      was published before the key's expiry date (same rule as `npm audit signatures`).
// --extra fetches the named tarballs (e.g. the pnpm release itself), runs the same
// checks and also checks the downloaded bytes against the signed integrity.
//
// Uses only Node's standard library. Run from a directory that holds nothing
// downloaded, with the lockfiles passed as paths.

import { createHash, createPublicKey, verify as cryptoVerify } from 'node:crypto';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';

const REGISTRY = 'https://registry.npmjs.org';

function parseArgs(argv) {
  const a = { lockfile: [], bunlock: [], npmlock: [], extra: [], keys: '', out: '', extraDir: '', concurrency: 16 };
  for (let i = 2; i < argv.length; i++) {
    const k = argv[i];
    const v = argv[++i];
    if (v === undefined) throw new Error(`missing value for ${k}`);
    if (k === '--lockfile') a.lockfile.push(v);
    else if (k === '--bunlock') a.bunlock.push(v);
    else if (k === '--npmlock') a.npmlock.push(v);
    else if (k === '--extra') a.extra.push(v);
    else if (k === '--keys') a.keys = v;
    else if (k === '--out') a.out = v;
    else if (k === '--extra-dir') a.extraDir = v;
    else if (k === '--concurrency') a.concurrency = Number(v);
    else throw new Error(`unknown argument ${k}`);
  }
  if (!a.keys || !a.out || (!a.lockfile.length && !a.bunlock.length && !a.npmlock.length && !a.extra.length))
    throw new Error('need --keys, --out and --lockfile, --bunlock, --npmlock or --extra');
  if (a.extra.length && !a.extraDir) throw new Error('--extra needs --extra-dir');
  return a;
}

// Lockfile v9 `packages:` section: two-space-indented keys, each followed by a
// four-space `resolution: {integrity: ...}` line. Anything else (a tarball, git
// or directory resolution) is refused rather than guessed at.
export function parseLockfile(text) {
  const lines = text.split(/\r?\n/);
  const ver = lines.find((l) => l.startsWith('lockfileVersion:'));
  if (!ver || !/['"]?9\.\d+['"]?\s*$/.test(ver.split(':')[1])) throw new Error(`unsupported lockfile version: ${ver}`);
  const start = lines.indexOf('packages:');
  if (start < 0) throw new Error('lockfile has no packages section');
  const out = [];
  let cur = null;
  for (let i = start + 1; i < lines.length; i++) {
    const l = lines[i];
    if (/^\S/.test(l)) break; // next top-level section
    const key = /^  (\S.*):$/.exec(l);
    if (key) {
      if (cur && !cur.integrity) throw new Error(`no integrity for ${cur.key}`);
      const k = key[1].replace(/^'(.*)'$/, '$1');
      const at = k.lastIndexOf('@');
      if (at <= 0) throw new Error(`cannot parse lockfile key ${k}`);
      cur = { key: k, name: k.slice(0, at), version: k.slice(at + 1) };
      if (!/^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.+-]*)?$/.test(cur.version)) throw new Error(`not a registry version: ${k}`);
      out.push(cur);
      continue;
    }
    const res = /^    resolution: \{(.*)\}$/.exec(l);
    if (res && cur) {
      const m = /^integrity: (sha512-[A-Za-z0-9+/]+={0,2})$/.exec(res[1].trim());
      if (!m) throw new Error(`${cur.key}: resolution is not a plain registry integrity: ${res[1]}`);
      cur.integrity = m[1];
    }
  }
  if (cur && !cur.integrity) throw new Error(`no integrity for ${cur.key}`);
  if (!out.length) throw new Error('lockfile lists no packages');
  return out;
}

// bun.lock (text lockfile v1+): JSON with trailing commas. Each `packages` entry is
// [ "name@version", registry, {meta}, "sha512-..." ] for a registry package, or a
// one-element [ "name@workspace:path" ] for a workspace. Only the default registry
// (empty string) or registry.npmjs.org is accepted; git, tarball, file and link
// entries are refused rather than guessed at. The real package name comes from the
// spec, so aliases ("x": ["typescript@7.0.2", ...]) resolve to what is fetched.
export function stripTrailingCommas(text) {
  let out = '';
  let inStr = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inStr) {
      out += c;
      if (c === '\\') out += text[++i] ?? '';
      else if (c === '"') inStr = false;
      continue;
    }
    if (c === '"') inStr = true;
    if (c === ',') {
      let j = i + 1;
      while (j < text.length && /\s/.test(text[j])) j++;
      if (text[j] === '}' || text[j] === ']') continue;
    }
    out += c;
  }
  return out;
}

export function parseBunLock(text) {
  const j = JSON.parse(stripTrailingCommas(text));
  if (typeof j.lockfileVersion !== 'number' || j.lockfileVersion < 1) throw new Error(`unsupported bun.lock version: ${j.lockfileVersion}`);
  if (!j.packages || typeof j.packages !== 'object') throw new Error('bun.lock has no packages section');
  const out = [];
  for (const [key, ent] of Object.entries(j.packages)) {
    if (!Array.isArray(ent) || typeof ent[0] !== 'string') throw new Error(`cannot parse bun.lock entry ${key}`);
    const spec = ent[0];
    const at = spec.lastIndexOf('@');
    if (at <= 0) throw new Error(`cannot parse bun.lock spec ${spec}`);
    const name = spec.slice(0, at);
    const version = spec.slice(at + 1);
    if (version.startsWith('workspace:') && ent.length === 1) continue;
    if (!/^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.+-]*)?$/.test(version)) throw new Error(`not a registry version: ${key} -> ${spec}`);
    const reg = ent[1];
    if (!(reg === '' || reg === 'https://registry.npmjs.org/' || reg === 'https://registry.npmjs.org')) throw new Error(`${spec}: registry ${JSON.stringify(reg)} is not npmjs`);
    const integrity = ent[3];
    if (typeof integrity !== 'string' || !/^sha512-[A-Za-z0-9+/]+={0,2}$/.test(integrity)) throw new Error(`no sha512 integrity for ${spec}`);
    out.push({ key, name, version, integrity });
  }
  if (!out.length) throw new Error('bun.lock lists no packages');
  return out;
}

// package-lock.json (lockfileVersion 2 or 3): every `packages` entry except the root
// and workspace links must resolve to a registry.npmjs.org tarball and carry a sha512
// integrity. The package name is the entry's own `name` (set for aliases), else the
// path after the last `node_modules/`. Git, file and other tarball sources are refused.
export function parseNpmLock(text) {
  const j = JSON.parse(text);
  if (j.lockfileVersion !== 2 && j.lockfileVersion !== 3) throw new Error(`unsupported package-lock version: ${j.lockfileVersion}`);
  if (!j.packages || typeof j.packages !== 'object') throw new Error('package-lock.json has no packages section');
  const out = [];
  for (const [key, ent] of Object.entries(j.packages)) {
    if (key === '' || ent.link) continue;
    const idx = key.lastIndexOf('node_modules/');
    if (idx < 0) {
      if (!ent.resolved) continue; // a workspace folder
      throw new Error(`${key}: not under node_modules but resolved to ${ent.resolved}`);
    }
    const name = ent.name || key.slice(idx + 'node_modules/'.length);
    const version = ent.version;
    if (!/^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.+-]*)?$/.test(version || '')) throw new Error(`not a registry version: ${key} -> ${version}`);
    let u;
    try {
      u = new URL(ent.resolved || '');
    } catch {
      throw new Error(`${key}: no registry tarball (${ent.resolved})`);
    }
    if (u.protocol !== 'https:' || u.host !== 'registry.npmjs.org') throw new Error(`${key}: ${ent.resolved} is not on registry.npmjs.org`);
    if (typeof ent.integrity !== 'string' || !/^sha512-[A-Za-z0-9+/]+={0,2}$/.test(ent.integrity)) throw new Error(`no sha512 integrity for ${key}`);
    out.push({ key, name, version, integrity: ent.integrity, resolved: ent.resolved });
  }
  if (!out.length) throw new Error('package-lock.json lists no packages');
  return out;
}

async function getJson(url, accept) {
  for (let attempt = 1; ; attempt++) {
    try {
      const r = await fetch(url, { headers: { accept: accept || 'application/json' }, redirect: 'error' });
      if (r.status === 404) return null;
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      return await r.json();
    } catch (e) {
      if (attempt >= 4) throw new Error(`${url}: ${e.message}`);
      await new Promise((res) => setTimeout(res, 1000 * attempt));
    }
  }
}

function pkgUrl(name) {
  return `${REGISTRY}/${name.startsWith('@') ? '@' + encodeURIComponent(name.slice(1)) : encodeURIComponent(name)}`;
}

// Keys come from a pinned file in this repository, never from the registry alone.
// The registry's own key list is read too, and any difference fails the run.
async function loadKeys(pinFile) {
  const pinned = JSON.parse(readFileSync(pinFile, 'utf8')).keys;
  const served = new Map(((await getJson(`${REGISTRY}/-/npm/v1/keys`))?.keys || []).map((k) => [k.keyid, k]));
  const keys = new Map();
  for (const k of pinned) {
    if (k.keytype !== 'ecdsa-sha2-nistp256') throw new Error(`unexpected key type for ${k.keyid}`);
    const s = served.get(k.keyid);
    if (s && s.key !== k.key) throw new Error(`registry serves different key material for pinned key ${k.keyid}`);
    keys.set(k.keyid, {
      key: createPublicKey({ key: Buffer.from(k.key, 'base64'), format: 'der', type: 'spki' }),
      expires: k.expires ? Date.parse(k.expires) : null,
    });
  }
  if (!keys.size) throw new Error('no pinned registry keys');
  return keys;
}

async function pool(items, n, fn) {
  let i = 0;
  const workers = Array.from({ length: n }, async () => {
    while (i < items.length) {
      const item = items[i++];
      await fn(item);
    }
  });
  await Promise.all(workers);
}

async function main() {
  const a = parseArgs(process.argv);
  const keys = await loadKeys(a.keys);

  const wanted = new Map(); // name@version -> entry
  const parsed = [
    ...a.lockfile.map((lf) => parseLockfile(readFileSync(lf, 'utf8'))),
    ...a.bunlock.map((lf) => parseBunLock(readFileSync(lf, 'utf8'))),
    ...a.npmlock.map((lf) => parseNpmLock(readFileSync(lf, 'utf8'))),
  ];
  for (const list of parsed) {
    for (const p of list) {
      const id = `${p.name}@${p.version}`;
      const prev = wanted.get(id);
      if (prev && prev.integrity !== p.integrity) throw new Error(`${id}: lockfiles disagree on integrity`);
      wanted.set(id, { name: p.name, version: p.version, integrity: p.integrity });
    }
  }
  for (const x of a.extra) {
    const at = x.lastIndexOf('@');
    wanted.set(x, { name: x.slice(0, at), version: x.slice(at + 1), integrity: null, extra: true });
  }

  const corgi = new Map();
  const times = new Map();
  const byName = new Map();
  for (const e of wanted.values()) byName.set(e.name, [...(byName.get(e.name) || []), e]);
  const failures = [];
  const results = [];

  await pool([...byName.keys()], a.concurrency, async (name) => {
    let doc;
    try {
      doc = await getJson(pkgUrl(name), 'application/vnd.npm.install-v1+json');
    } catch (e) {
      for (const ent of byName.get(name)) failures.push(`${ent.name}@${ent.version}: ${e.message}`);
      return;
    }
    corgi.set(name, doc);
    for (const ent of byName.get(name)) {
      const id = `${ent.name}@${ent.version}`;
      const v = doc?.versions?.[ent.version];
      if (!v) {
        failures.push(`${id}: not on the registry`);
        continue;
      }
      const dist = v.dist || {};
      if (ent.extra) ent.integrity = dist.integrity;
      if (!ent.integrity || !ent.integrity.startsWith('sha512-')) {
        failures.push(`${id}: no sha512 integrity`);
        continue;
      }
      if (dist.integrity !== ent.integrity) {
        failures.push(`${id}: registry integrity ${dist.integrity} differs from lockfile ${ent.integrity}`);
        continue;
      }
      const msg = Buffer.from(`${ent.name}@${ent.version}:${ent.integrity}`);
      let good = null;
      for (const s of dist.signatures || []) {
        const k = keys.get(s.keyid);
        if (!k) continue;
        if (cryptoVerify('sha256', msg, k.key, Buffer.from(s.sig, 'base64'))) {
          good = { keyid: s.keyid, expires: k.expires };
          break;
        }
      }
      if (!good) {
        failures.push(`${id}: no valid registry signature by a pinned key`);
        continue;
      }
      if (good.expires !== null) {
        // Signed by a key that has expired since: only valid for versions published before.
        let t = times.get(name);
        if (t === undefined) {
          try {
            t = (await getJson(pkgUrl(name)))?.time || {};
          } catch (e) {
            failures.push(`${id}: cannot read publish time: ${e.message}`);
            continue;
          }
          times.set(name, t);
        }
        const published = Date.parse(t[ent.version] || '');
        if (!(published < good.expires)) {
          failures.push(`${id}: signed by ${good.keyid}, which expired before this version was published`);
          continue;
        }
      }
      results.push({
        name: ent.name,
        version: ent.version,
        integrity: ent.integrity,
        tarball: dist.tarball,
        keyid: good.keyid,
        extra: Boolean(ent.extra),
      });
    }
  });

  if (a.extra.length) mkdirSync(a.extraDir, { recursive: true });
  for (const r of results.filter((r) => r.extra)) {
    const u = new URL(r.tarball);
    if (u.protocol !== 'https:' || u.host !== 'registry.npmjs.org') {
      failures.push(`${r.name}@${r.version}: tarball not on registry.npmjs.org`);
      continue;
    }
    const resp = await fetch(r.tarball, { redirect: 'error' });
    if (!resp.ok) {
      failures.push(`${r.name}@${r.version}: tarball HTTP ${resp.status}`);
      continue;
    }
    const buf = Buffer.from(await resp.arrayBuffer());
    const got = 'sha512-' + createHash('sha512').update(buf).digest('base64');
    if (got !== r.integrity) {
      failures.push(`${r.name}@${r.version}: downloaded tarball does not match the signed integrity`);
      continue;
    }
    const file = `${r.name.replace(/^@/, '').replace('/', '-')}-${r.version}.tgz`;
    writeFileSync(join(a.extraDir, file), buf);
    r.file = file;
    r.sha256 = createHash('sha256').update(buf).digest('hex');
  }

  results.sort((x, y) => (x.name + '@' + x.version).localeCompare(y.name + '@' + y.version));
  const keyCounts = {};
  for (const r of results) keyCounts[r.keyid] = (keyCounts[r.keyid] || 0) + 1;
  writeFileSync(
    a.out,
    JSON.stringify({ registry: REGISTRY, checked: results.length, by_key: keyCounts, failures, packages: results }, null, 1) + '\n',
  );
  if (failures.length) {
    console.error(`npm_verify: ${failures.length} package(s) failed:`);
    for (const f of failures.slice(0, 50)) console.error('  ' + f);
    process.exit(1);
  }
  console.log(`npm_verify: ${results.length} packages verified (${JSON.stringify(keyCounts)})`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((e) => {
    console.error(`npm_verify: ${e.message}`);
    process.exit(1);
  });
}
