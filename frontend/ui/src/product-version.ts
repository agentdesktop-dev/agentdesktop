export const RELEASES_URL =
  "https://github.com/agentdesktop-dev/agentdesktop/releases";

export type ProductVersionKind = "unknown" | "local" | "nightly" | "release";

export interface ProductVersion {
  kind: ProductVersionKind;
  /** Version without a leading `v`; empty when unknown. */
  version: string;
  /** Text to show, with a `v` before a numeric version. */
  label: string;
  /** Release notes for a published release; null otherwise. */
  releaseNotesUrl: string | null;
}

const SEMVER = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const NIGHTLY = /^0\.0\.0-alpha\.g?[0-9a-f]{7,40}$/i;
const LOCAL = /^0\.0\.0(?:-[0-9a-f]{7,40})?$|-(?:\d+-)?g[0-9a-f]{7,40}$/i;

/** Classifies a version string reported by the desktop app or daemon. */
export function parseProductVersion(
  raw: string | null | undefined,
): ProductVersion {
  const trimmed = raw?.trim() ?? "";
  if (!trimmed || trimmed.toLowerCase() === "unknown") {
    return { kind: "unknown", version: "", label: "", releaseNotesUrl: null };
  }
  const version = /^v\d/i.test(trimmed) ? trimmed.slice(1) : trimmed;
  const label = /^\d/.test(version) ? `v${version}` : version;
  const kind: ProductVersionKind = NIGHTLY.test(version)
    ? "nightly"
    : !SEMVER.test(version) || LOCAL.test(version)
      ? "local"
      : "release";
  return {
    kind,
    version,
    label,
    releaseNotesUrl:
      kind === "release" ? `${RELEASES_URL}/tag/v${version}` : null,
  };
}
