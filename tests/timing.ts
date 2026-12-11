// Timing assertions that hold on any runner. A bound in absolute milliseconds
// only holds on the machine it was measured on: a shared CI runner, or the same
// code under coverage instrumentation, runs it several times slower. So the
// work under test is measured against a reference workload of the same kind,
// timed on the spot, which slows down by the same factor.

/** The CPU time `fn` takes in this process, in ms: time the OS gives to other processes does not count. */
export function cpuMs(fn: () => unknown): number {
  const before = process.cpuUsage();
  fn();
  const used = process.cpuUsage(before);
  return (used.user + used.system) / 1000;
}

/**
 * The median CPU time of `runs` runs of `fn`, in ms: a run that a garbage
 * collection or a cold JIT slowed down does not move it. `prepare` runs before
 * each run, outside the measurement.
 */
export function medianCpuMs(fn: () => unknown, runs = 5, prepare?: () => void): number {
  const times: number[] = [];
  for (let i = 0; i < runs; i++) {
    prepare?.();
    times.push(cpuMs(fn));
  }
  times.sort((a, b) => a - b);
  return times[Math.floor(runs / 2)]!;
}
