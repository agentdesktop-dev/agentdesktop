import { type ConfigurationSet, DEFAULT_CONFIG } from "../configurationSet";

type DiffLine = { kind: "added" | "removed"; text: string };

/** What changed between two sets, one diff per configuration. */
export function ConfigurationSetDiff({
  before,
  after,
}: {
  before: ConfigurationSet;
  after: ConfigurationSet;
}) {
  if (before.assignments.length === 0 && after.assignments.length === 0) {
    return <DiffView before={before.yaml} after={after.yaml} />;
  }
  const previous = new Map(before.assignments.map((item) => [item.name, item]));
  const names = new Set(after.assignments.map(({ name }) => name));
  const changes = [
    ...after.assignments.map((item) => {
      const old = previous.get(item.name);
      return {
        key: item.key,
        name: item.name || "Unnamed",
        status: old ? null : "added",
        before: old ? withSelector(old) : "",
        after: withSelector(item),
      };
    }),
    ...before.assignments
      .filter(({ name }) => !names.has(name))
      .map((item) => ({
        key: `removed:${item.key}`,
        name: item.name,
        status: "removed",
        before: withSelector(item),
        after: "",
      })),
    {
      key: DEFAULT_CONFIG,
      name: DEFAULT_CONFIG,
      status: null,
      before: before.yaml,
      after: after.yaml,
    },
  ].filter((change) => change.before !== change.after);
  // Only configurations in both sets can have changed places.
  const order = sharedNames(after, before);
  const reordered = sharedNames(before, after) !== order;
  return (
    <>
      {reordered && (
        <p className="config-diff-order">
          New order of the existing configurations: {order}
        </p>
      )}
      {changes.map((change) => (
        <section key={change.key} aria-label={`Changes to ${change.name}`}>
          <h4 className="config-diff-name">
            {change.name}
            {change.status && <small>{change.status}</small>}
          </h4>
          <DiffView before={change.before} after={change.after} />
        </section>
      ))}
      {changes.length === 0 && !reordered && (
        <p className="config-diff-empty">No content changes.</p>
      )}
    </>
  );
}

function withSelector({ match, yaml }: { match: string; yaml: string }) {
  return `match: ${match}\n${yaml}`;
}

/** The names in `set` that `other` has too, in the order of `set`. */
function sharedNames(set: ConfigurationSet, other: ConfigurationSet) {
  return set.assignments
    .map(({ name }) => name)
    .filter((name) => other.assignments.some((item) => item.name === name))
    .join(", ");
}

function DiffView({ before, after }: { before: string; after: string }) {
  const lines = lineDiff(before, after);
  const occurrences = new Map<string, number>();
  return lines.length === 0 ? (
    <p className="config-diff-empty">No content changes.</p>
  ) : (
    <pre className="config-diff">
      <code>
        {lines.map((line) => {
          const baseKey = `${line.kind}-${line.text}`;
          const occurrence = occurrences.get(baseKey) ?? 0;
          occurrences.set(baseKey, occurrence + 1);
          return (
            <span className={line.kind} key={`${baseKey}-${occurrence}`}>
              {line.kind === "added" ? "+" : "-"} {line.text}
              {"\n"}
            </span>
          );
        })}
      </code>
    </pre>
  );
}

function lineDiff(before: string, after: string): DiffLine[] {
  if (before === after) return [];
  // An empty side has no lines, not one empty line.
  const oldLines = before === "" ? [] : before.split("\n");
  const newLines = after === "" ? [] : after.split("\n");
  let prefix = 0;
  while (
    prefix < oldLines.length &&
    prefix < newLines.length &&
    oldLines[prefix] === newLines[prefix]
  ) {
    prefix += 1;
  }
  let suffix = 0;
  while (
    suffix < oldLines.length - prefix &&
    suffix < newLines.length - prefix &&
    oldLines[oldLines.length - suffix - 1] ===
      newLines[newLines.length - suffix - 1]
  ) {
    suffix += 1;
  }
  return [
    ...oldLines
      .slice(prefix, oldLines.length - suffix)
      .map((text) => ({ kind: "removed" as const, text })),
    ...newLines
      .slice(prefix, newLines.length - suffix)
      .map((text) => ({ kind: "added" as const, text })),
  ];
}
