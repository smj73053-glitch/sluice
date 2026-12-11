import fs from 'node:fs';
import path from 'node:path';
import { stableStringify, sha256, hmac, now, timingSafeStr, randomId } from './util.js';

/**
 * Append-only, hash-chained, HMAC-authenticated audit log.
 * Threat model: an attacker who can run code through the agent cannot rewrite
 * history without the on-disk key; a host-level attacker can (documented).
 * Genesis anchor: a signed initial record written to a separate file prevents
 * head truncation/prepending attacks.
 */
const GENESIS_PREFIX = 'sluice.audit.genesis.v1';

export class AuditLog {
  constructor({ file, key, maxMemory = 5000 }) {
    this.file = file;
    this.key = key;
    this.maxMemory = maxMemory;
    this.events = [];
    this.seq = 0;
    this.prev = 'genesis';
    this.listeners = new Set();
    this.genesisFile = file.replace(/\.jsonl$/, '.genesis');
    this._loadGenesis();
    if (!this.genesisVerified) {
      this._createGenesis();
    }
    this._loadTail();
  }

  _createGenesis() {
    const nonce = randomId(16);
    const body = { type: 'genesis', nonce, ts: now(), version: 1 };
    const hash = sha256(stableStringify(body));
    const mac = hmac(this.key, hash);
    const rec = { ...body, hash, mac };
    fs.writeFileSync(this.genesisFile, JSON.stringify(rec) + '\n', { mode: 0o600 });
    this.prev = hash;
    this.genesisVerified = true;
  }

  _genesisAnchor() {
    try {
      return fs.readFileSync(this.genesisFile, 'utf8').trim();
    } catch { return null; }
  }

  _loadGenesis() {
    const anchor = this._genesisAnchor();
    if (!anchor) return;
    // Verify genesis anchor integrity
    try {
      const rec = JSON.parse(anchor);
      if (rec.type === 'genesis' && rec.nonce && rec.mac) {
        const { mac, hash, ...body } = rec;  // Exclude hash and mac from verification
        if (timingSafeStr(hmac(this.key, sha256(stableStringify(body))), mac)) {
          this.prev = rec.hash;
          this.genesisVerified = true;
          return;
        }
      }
    } catch { /* invalid genesis */ }
    this.genesisVerified = false;
  }

  _ensureGenesis() {
    if (this.genesisVerified) return;
    // Genesis should have been created in constructor; this is a fallback
    this._createGenesis();
  }

  _loadTail() {
    if (!this.file || !fs.existsSync(this.file)) {
      fs.mkdirSync(path.dirname(this.file), { recursive: true });
      return;
    }
    let fd;
    let size;
    try {
      fd = fs.openSync(this.file, 'r');
      size = fs.fstatSync(fd).size;
      const read = Math.min(size, 256 * 1024);
      const buf = Buffer.alloc(read);
      fs.readSync(fd, buf, 0, read, size - read);
      const lines = buf.toString('utf8').trim().split('\n').filter(Boolean);
      const last = JSON.parse(lines[lines.length - 1]);
      if (typeof last.seq === 'number' && typeof last.hash === 'string') {
        this.seq = last.seq;
        this.prev = last.hash;
      }
    } catch {
      // Corrupt tail: start a new chain segment; verify() will flag the break.
      this.seq = 0;
      this.prev = 'genesis';
    } finally {
      if (fd !== undefined) fs.closeSync(fd);
    }
  }

  onEvent(fn) {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  append(type, data = {}) {
    if (type !== 'genesis') this._ensureGenesis();
    this.seq += 1;
    const body = {
      seq: this.seq,
      ts: now(),
      type,
      prev: this.prev,
      data,
    };
    const hash = sha256(stableStringify(body));
    const rec = { ...body, hash, mac: hmac(this.key, hash) };
    this.prev = hash;
    try {
      fs.appendFileSync(this.file, JSON.stringify(rec) + '\n', { mode: 0o600 });
    } catch (err) {
      // Never drop an event silently: surface it to the caller/operator.
      process.stderr.write(`[sluice] audit write failed: ${err.message}\n`);
    }
    this.events.push(rec);
    if (this.events.length > this.maxMemory) this.events.splice(0, this.events.length - this.maxMemory);
    for (const fn of this.listeners) {
      try { fn(rec); } catch { /* listener isolation */ }
    }
    return rec;
  }

  list({ limit = 200, before = null, type = null } = {}) {
    let out = this.events;
    if (type) out = out.filter((e) => e.type === type);
    if (before != null) out = out.filter((e) => e.seq < before);
    return out.slice(-limit);
  }

  /** Full verification of the on-disk chain. */
  verify() {
    if (!this.file || !fs.existsSync(this.file)) return { ok: true, count: 0, macOk: true, genesisOk: this.genesisVerified };
    const lines = fs.readFileSync(this.file, 'utf8').split('\n').filter(Boolean);
    // If genesis anchor exists, the first record's prev should be the genesis hash
    // Otherwise, it should be 'genesis'
    let genesisHash = null;
    if (this.genesisVerified) {
      try {
        const anchor = JSON.parse(this._genesisAnchor());
        genesisHash = anchor.hash;
      } catch { /* ignore */ }
    }
    let prev = genesisHash ?? 'genesis';
    let seq = 0;
    let macOk = true;
    let genesisOk = this.genesisVerified;
    for (let i = 0; i < lines.length; i++) {
      let rec;
      try { rec = JSON.parse(lines[i]); } catch { return { ok: false, count: i, reason: 'unparseable_record', index: i, genesisOk }; }
      if (rec.seq !== seq + 1) return { ok: false, count: i, reason: 'sequence_break', index: i, genesisOk };
      if (rec.prev !== prev) return { ok: false, count: i, reason: 'prev_hash_mismatch', index: i, genesisOk };
      const { hash, mac, ...body } = rec;
      if (sha256(stableStringify(body)) !== hash) return { ok: false, count: i, reason: 'hash_mismatch', index: i, genesisOk };
      if (!timingSafeStr(hmac(this.key, hash), mac)) macOk = false;
      prev = hash;
      seq = rec.seq;
    }
    return { ok: true, count: lines.length, macOk, head: prev, genesisOk };
  }
}
