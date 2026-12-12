/**
 * Times a deployed benchmark Worker from the outside, see index.ts.
 *
 *   node benchmark/workers/client.ts https://<worker>.workers.dev [budgetMs]
 *
 * For each operation: the round trip of `/op?iters=0` (best of 5) is the baseline; the op then
 * runs in batches sized to roughly `budgetMs` of server time (default 1500), best of 3 batches.
 * Network jitter is a few ms, so per-op error is well under 1% at that batch size.
 */
const base = process.argv[2];
if (!base) throw new Error('usage: node benchmark/workers/client.ts <worker-url> [budgetMs]');
const budgetMs = Number(process.argv[3] ?? '1500');

async function rtt(path: string): Promise<number> {
  const t0 = performance.now();
  const res = await fetch(new URL(path, base));
  if (!res.ok) throw new Error(`${path}: ${res.status} ${await res.text()}`);
  await res.arrayBuffer();
  return performance.now() - t0;
}
const best = async (n: number, f: () => Promise<number>) => {
  let m = Infinity;
  for (let i = 0; i < n; i++) m = Math.min(m, await f());
  return m;
};

const ops: string[] = await (await fetch(new URL('/ops', base))).json();
const q = (name: string, iters: number) => `/op?name=${encodeURIComponent(name)}&iters=${iters}`;
console.log(`target: ${base}`);
for (const name of ops) {
  const baseline = await best(5, () => rtt(q(name, 0)));
  // Calibrate: grow iterations until a batch costs >= 200 ms over baseline. Best of two round
  // trips per step, so one network spike cannot stop the growth early.
  let iters = 1,
    over = 0;
  for (;;) {
    over = (await best(2, () => rtt(q(name, iters)))) - baseline;
    if (over >= 200 || iters >= 50000) break;
    iters *= 4;
  }
  iters = Math.min(100000, Math.max(iters, Math.round((budgetMs / Math.max(over, 1)) * iters)));
  const batch = (await best(3, () => rtt(q(name, iters)))) - baseline;
  console.log(
    `${name.padEnd(36)} ${((batch / iters) * 1000).toFixed(1).padStart(9)} us/op  (${iters} iters, baseline ${baseline.toFixed(0)} ms)`
  );
}
