// Placing secretgate's own entry in an agent's list of hook groups for one
// event, without disturbing anyone else's. Codex keys the trust it keeps for
// a hook by the hook's POSITION (`<hooks.json>:<event>:<group>:<handler>`), so
// moving another tool's entry, even by one, silently untrusts it: Codex stops
// running it. So:
//   - secretgate's group is updated where it already is (same index);
//   - it is appended only when there is none yet;
//   - nothing else is reordered, rewritten or dropped (a group of another
//     tool with no handler at all included);
//   - a handler of secretgate's inside another tool's group (put there by
//     hand) is taken out of it, and a second group of secretgate's is
//     dropped: the only changes that can shift other entries. Each shift is
//     reported, so the caller can carry what it keys by position along.

export interface HookGroupLike {
  matcher?: string;
  hooks?: unknown;
  [key: string]: unknown;
}

/** A handler's position: [group index, handler index]. */
export type HookPosition = [number, number];

export interface HookPlacement<G> {
  groups: G[];
  /** Every other handler that changed position: where it was, where it is now. */
  moved: Array<{ from: HookPosition; to: HookPosition }>;
}

const handlersOf = (g: unknown): unknown[] | undefined =>
  g !== null && typeof g === "object" && Array.isArray((g as HookGroupLike).hooks) ? ((g as HookGroupLike).hooks as unknown[]) : undefined;

// Where each handler that is not ours sits, in order.
function foreignPositions(groups: readonly unknown[], ours: (handler: unknown) => boolean): HookPosition[] {
  const out: HookPosition[] = [];
  groups.forEach((g, gi) => {
    handlersOf(g)?.forEach((h, hi) => {
      if (!ours(h)) out.push([gi, hi]);
    });
  });
  return out;
}

/**
 * `groups` with secretgate's entry set to `group` (or taken out, when
 * `group` is undefined), every other entry left where it is.
 */
export function placeOurGroup<G extends object>(groups: unknown, ours: (handler: unknown) => boolean, group: G | undefined): HookPlacement<G> {
  const before: unknown[] = Array.isArray(groups) ? groups : [];
  const after: unknown[] = [];
  let placed = false;
  for (const g of before) {
    const handlers = handlersOf(g);
    const mine = handlers?.filter(ours).length ?? 0;
    if (!handlers || mine === 0) {
      after.push(g);
    } else if (mine === handlers.length) {
      // secretgate's own group: updated in place, once.
      if (group && !placed) {
        after.push(group);
        placed = true;
      }
    } else {
      after.push({ ...(g as HookGroupLike), hooks: handlers.filter((h) => !ours(h)) });
    }
  }
  if (group && !placed) after.push(group);
  const from = foreignPositions(before, ours);
  const to = foreignPositions(after, ours);
  const moved = from.flatMap((f, i) => (f[0] === to[i]![0] && f[1] === to[i]![1] ? [] : [{ from: f, to: to[i]! }]));
  return { groups: after as G[], moved };
}
