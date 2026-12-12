/**
 * Benchmarks the synchronous implementations and the WebCrypto wrappers inside the Cloudflare
 * Workers runtime (workerd). Nothing here is part of the package; wrangler is not a dependency.
 *
 * Usage (from the repository root, no build step needed; wrangler bundles the TypeScript sources):
 *   npx wrangler dev -c benchmark/workers/wrangler.jsonc
 *   curl 'http://localhost:8787/?group=all'      # also: group=noble, group=webcrypto
 *
 * `wrangler dev` runs workerd on the local machine, so absolute numbers reflect local hardware.
 * On the real edge the clock does not advance between a yield and the next read, so in-Worker
 * timing is wrong there. Deploy and time from the outside instead:
 *   npx wrangler deploy -c benchmark/workers/wrangler.jsonc
 *   node benchmark/workers/client.ts https://<worker>.workers.dev
 * `/op?name=<op>&iters=<n>` runs one operation n times and returns when done; client.ts times the
 * round trip against an empty request.
 */
import { ml_kem768 } from '../../src/ml-kem.ts';
import { ml_dsa65 } from '../../src/ml-dsa.ts';
import { slh_dsa_sha2_128f } from '../../src/slh-dsa.ts';
import { falcon512 } from '../../src/falcon.ts';
import { ml_kem768_x25519 } from '../../src/hybrid.ts';
import * as web from '../../src/webcrypto.ts';

// Workers freeze Date.now()/performance.now() during CPU work (Spectre mitigation); the clock
// only advances across I/O. So: run a batch, yield to the scheduler, then read the clock.
const tick = () => (globalThis as any).scheduler?.wait?.(0) ?? new Promise((r) => setTimeout(r, 0));
const now = () => performance.now();

type Row = { name: string; iters: number; us: number };
type Op = () => unknown | Promise<unknown>;
type OpTable = Record<string, { op: Op; budgetMs?: number }>;

async function measure(name: string, fn: Op, budgetMs = 250): Promise<Row> {
  await fn();
  await tick(); // warm-up
  // Workers clocks are ms-granular: calibrate with doubling batches until a batch spans >= 40 ms.
  let n = 1,
    t0 = now(),
    elapsed = 0;
  for (;;) {
    for (let i = 0; i < n; i++) await fn();
    await tick();
    elapsed = now() - t0;
    if (elapsed >= 40 || n >= 20000) break;
    n *= 2;
    t0 = now();
  }
  const iters = Math.min(20000, Math.max(5, Math.round((budgetMs / Math.max(elapsed, 1)) * n)));
  t0 = now();
  for (let i = 0; i < iters; i++) await fn();
  await tick();
  const total = now() - t0;
  return { name, iters, us: (total / iters) * 1000 };
}

const msg = new Uint8Array(32).fill(7);

function nobleOps(): OpTable {
  const kem = ml_kem768.keygen();
  const enc = ml_kem768.encapsulate(kem.publicKey);
  const xw = ml_kem768_x25519.keygen();
  const xenc = ml_kem768_x25519.encapsulate(xw.publicKey);
  const dsa = ml_dsa65.keygen(new Uint8Array(32).fill(1));
  const sig = ml_dsa65.sign(msg, dsa.secretKey);
  const slh = slh_dsa_sha2_128f.keygen();
  const ssig = slh_dsa_sha2_128f.sign(msg, slh.secretKey);
  const fal = falcon512.keygen();
  const fsig = falcon512.sign(msg, fal.secretKey);
  return {
    'noble ML-KEM-768 keygen': { op: () => ml_kem768.keygen() },
    'noble ML-KEM-768 encapsulate': { op: () => ml_kem768.encapsulate(kem.publicKey) },
    'noble ML-KEM-768 decapsulate': {
      op: () => ml_kem768.decapsulate(enc.cipherText, kem.secretKey),
    },
    'noble X-Wing keygen': { op: () => ml_kem768_x25519.keygen() },
    'noble X-Wing encapsulate': { op: () => ml_kem768_x25519.encapsulate(xw.publicKey) },
    'noble X-Wing decapsulate': {
      op: () => ml_kem768_x25519.decapsulate(xenc.cipherText, xw.secretKey),
    },
    'noble ML-DSA-65 keygen': { op: () => ml_dsa65.keygen() },
    'noble ML-DSA-65 sign': { op: () => ml_dsa65.sign(msg, dsa.secretKey) },
    'noble ML-DSA-65 verify': { op: () => ml_dsa65.verify(sig, msg, dsa.publicKey) },
    'noble SLH-DSA-SHA2-128f sign': {
      op: () => slh_dsa_sha2_128f.sign(msg, slh.secretKey),
      budgetMs: 400,
    },
    'noble SLH-DSA-SHA2-128f verify': {
      op: () => slh_dsa_sha2_128f.verify(ssig, msg, slh.publicKey),
    },
    'noble Falcon-512 sign': { op: () => falcon512.sign(msg, fal.secretKey) },
    'noble Falcon-512 verify': { op: () => falcon512.verify(fsig, msg, fal.publicKey) },
  };
}

async function webcryptoOps(): Promise<OpTable> {
  const ops: OpTable = {};
  for (const [title, kem] of [
    ['ML-KEM-768', web.ml_kem768],
    ['X-Wing', web.ml_kem768_x25519],
  ] as const) {
    if (!(await kem.isSupported())) continue;
    const k = await kem.keygen();
    const e = await kem.encapsulate(k.publicKey);
    ops[`webcrypto ${title} keygen`] = { op: () => kem.keygen() };
    ops[`webcrypto ${title} encapsulate`] = { op: () => kem.encapsulate(k.publicKey) };
    ops[`webcrypto ${title} decapsulate`] = {
      op: () => kem.decapsulate(e.cipherText, k.secretKey),
    };
  }
  if (await web.ml_dsa65.isSupported()) {
    const k = await web.ml_dsa65.keygen();
    const s = await web.ml_dsa65.sign(msg, k.secretKey);
    ops['webcrypto ML-DSA-65 keygen'] = { op: () => web.ml_dsa65.keygen() };
    ops['webcrypto ML-DSA-65 sign'] = { op: () => web.ml_dsa65.sign(msg, k.secretKey) };
    ops['webcrypto ML-DSA-65 verify'] = { op: () => web.ml_dsa65.verify(s, msg, k.publicKey) };
  }
  return ops;
}

async function allOps(group: string): Promise<OpTable> {
  const ops: OpTable = {};
  if (group === 'noble' || group === 'all') Object.assign(ops, nobleOps());
  if (group === 'webcrypto' || group === 'all') Object.assign(ops, await webcryptoOps());
  return ops;
}

export async function run(group: string): Promise<Row[]> {
  const rows: Row[] = [];
  for (const [name, { op, budgetMs }] of Object.entries(await allOps(group)))
    rows.push(await measure(name, op, budgetMs));
  return rows;
}

export default {
  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    if (url.pathname === '/ops')
      return Response.json(Object.keys(await allOps(url.searchParams.get('group') ?? 'all')));
    if (url.pathname === '/op') {
      // Externally timed: run one operation `iters` times, reply when done. iters=0 is the baseline.
      const name = url.searchParams.get('name') ?? '';
      const iters = Number(url.searchParams.get('iters') ?? '0');
      const table = await allOps('all');
      const entry = table[name];
      if (!entry || !Number.isInteger(iters) || iters < 0 || iters > 100000)
        return new Response('unknown op or bad iters', { status: 400 });
      for (let i = 0; i < iters; i++) await entry.op();
      return Response.json({ name, iters });
    }
    const group = url.searchParams.get('group') ?? 'all';
    const t0 = Date.now();
    const rows = await run(group);
    await tick();
    const wall = Date.now() - t0;
    const text = rows
      .map((r) => `${r.name.padEnd(36)} ${r.us.toFixed(1).padStart(9)} us/op  (${r.iters} iters)`)
      .join('\n');
    const nav = (globalThis as any).navigator?.userAgent ?? 'unknown';
    return new Response(`runtime: ${nav}\nwall: ${wall} ms\n\n${text}\n`, {
      headers: { 'content-type': 'text/plain' },
    });
  },
};
