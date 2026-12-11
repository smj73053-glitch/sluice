import { spawn } from 'node:child_process';
import readline from 'node:readline';
import { EventEmitter } from 'node:events';

/** Minimal MCP stdio client: newline-delimited JSON-RPC 2.0. */
export class McpChild extends EventEmitter {
  constructor({ name, command, args = [], env = {}, cwd = process.cwd(), timeoutMs = 20000 }) {
    super();
    this.name = name;
    this.command = command;
    this.args = args;
    this.env = env;
    this.cwd = cwd;
    this.timeoutMs = timeoutMs;
    this.nextId = 1;
    this.pending = new Map();
    this.proc = null;
    this.stderr = [];
  }

  async start() {
    this.proc = spawn(this.command, this.args, {
      cwd: this.cwd,
      env: { ...process.env, ...this.env },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    const rl = readline.createInterface({ input: this.proc.stdout, crlfDelay: Infinity });
    rl.on('line', (line) => this._onLine(line));
    const erl = readline.createInterface({ input: this.proc.stderr, crlfDelay: Infinity });
    erl.on('line', (line) => {
      this.stderr.push(line);
      if (this.stderr.length > 100) this.stderr.shift();
      this.emit('stderr', line);
    });
    this.proc.on('exit', (code, signal) => {
      for (const { reject, timer } of this.pending.values()) {
        clearTimeout(timer);
        reject(new Error(`server ${this.name} exited (${code ?? signal})`));
      }
      this.pending.clear();
      this.emit('exit', { code, signal });
    });
    this.proc.on('error', (err) => this.emit('error', err));
    const info = await this.request('initialize', {
      protocolVersion: '2025-06-18',
      capabilities: {},
      clientInfo: { name: 'sluice-gateway', version: '1.0.0' },
    });
    this.notify('notifications/initialized', {});
    this.serverInfo = info;
    return info;
  }

  _onLine(line) {
    if (!line.trim()) return;
    let msg;
    try { msg = JSON.parse(line); } catch { return; }
    if (msg.id !== undefined && this.pending.has(msg.id)) {
      const { resolve, reject, timer } = this.pending.get(msg.id);
      clearTimeout(timer);
      this.pending.delete(msg.id);
      if (msg.error) reject(Object.assign(new Error(msg.error.message || 'server error'), { code: msg.error.code, data: msg.error.data }));
      else resolve(msg.result);
      return;
    }
    if (msg.method) this.emit('notification', msg);
  }

  request(method, params) {
    if (!this.proc || this.proc.killed) return Promise.reject(new Error(`server ${this.name} not running`));
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`server ${this.name} timed out on ${method}`));
      }, this.timeoutMs);
      timer.unref?.();
      this.pending.set(id, { resolve, reject, timer });
      this.proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
    });
  }

  notify(method, params) {
    if (!this.proc || this.proc.killed) return;
    this.proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', method, params }) + '\n');
  }

  async listTools() {
    const tools = [];
    let cursor;
    for (let i = 0; i < 10; i++) {
      const res = await this.request('tools/list', cursor ? { cursor } : {});
      tools.push(...(res?.tools ?? []));
      cursor = res?.nextCursor;
      if (!cursor) break;
    }
    return tools;
  }

  async callTool(name, args) {
    return this.request('tools/call', { name, arguments: args ?? {} });
  }

  close() {
    try { this.proc?.kill('SIGTERM'); } catch { /* already gone */ }
  }
}
