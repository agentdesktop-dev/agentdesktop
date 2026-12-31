import type { DaemonConfigAssignment, SaveDaemonConfig } from "./types";

/** Name of the configuration for devices that match no assignment. */
export const DEFAULT_CONFIG = "default";

/** `key` identifies an assignment in the editor while its name is edited. */
export type DraftAssignment = DaemonConfigAssignment & { key: string };

/** The configurations of one revision, as edited together. */
export type ConfigurationSet = {
  yaml: string;
  assignments: DraftAssignment[];
};

type StoredSet = {
  yaml: string | null;
  assignments?: DaemonConfigAssignment[];
};

export function toConfigurationSet(stored: StoredSet): ConfigurationSet {
  return {
    yaml: stored.yaml ?? "",
    assignments: (stored.assignments ?? []).map((assignment) => ({
      ...assignment,
      key: `saved:${assignment.name}`,
    })),
  };
}

function sameSelectors(left: ConfigurationSet, right: ConfigurationSet) {
  return (
    left.assignments.length === right.assignments.length &&
    left.assignments.every(
      ({ name, match }, index) =>
        name === right.assignments[index].name &&
        match === right.assignments[index].match,
    )
  );
}

export function sameConfigurationSet(
  left: ConfigurationSet,
  right: ConfigurationSet,
) {
  return (
    left.yaml === right.yaml &&
    sameSelectors(left, right) &&
    left.assignments.every(
      ({ yaml }, index) => yaml === right.assignments[index].yaml,
    )
  );
}

/**
 * The change from `base` to `draft`. One edited document is saved by name, so
 * the save is authorized and audited for that configuration; anything else
 * replaces the whole set.
 */
export function configurationChange(
  base: ConfigurationSet,
  draft: ConfigurationSet,
): Pick<SaveDaemonConfig, "config" | "yaml" | "assignments"> {
  if (sameSelectors(base, draft)) {
    const edited = draft.assignments.filter(
      ({ yaml }, index) => yaml !== base.assignments[index].yaml,
    );
    if (edited.length === 0) {
      return { config: DEFAULT_CONFIG, yaml: draft.yaml };
    }
    if (edited.length === 1 && draft.yaml === base.yaml) {
      return { config: edited[0].name, yaml: edited[0].yaml };
    }
  }
  return {
    yaml: draft.yaml,
    assignments: draft.assignments.map(({ name, match, yaml }) => ({
      name,
      match,
      yaml,
    })),
  };
}
