import { describe, expect, it } from "vitest";

import { parseProductVersion, RELEASES_URL } from "./product-version";

const cases: Array<
  [raw: string | null | undefined, kind: string, label: string, notes: boolean]
> = [
  [undefined, "unknown", "", false],
  [null, "unknown", "", false],
  ["", "unknown", "", false],
  ["   ", "unknown", "", false],
  ["unknown", "unknown", "", false],
  ["UNKNOWN", "unknown", "", false],
  ["0.8.0", "release", "v0.8.0", true],
  ["v0.8.0", "release", "v0.8.0", true],
  ["V1.2.3", "release", "v1.2.3", true],
  [" 1.2.3 ", "release", "v1.2.3", true],
  ["10.20.30", "release", "v10.20.30", true],
  ["0.0.1-alpha.0", "release", "v0.0.1-alpha.0", true],
  ["1.0.0-rc.1", "release", "v1.0.0-rc.1", true],
  ["0.0.0-alpha.3f9c2ab", "nightly", "v0.0.0-alpha.3f9c2ab", false],
  ["v0.0.0-alpha.g3f9c2ab", "nightly", "v0.0.0-alpha.g3f9c2ab", false],
  ["dev", "local", "dev", false],
  ["0.0.0", "local", "v0.0.0", false],
  ["v0.0.0", "local", "v0.0.0", false],
  ["0.0.0-3f9c2ab", "local", "v0.0.0-3f9c2ab", false],
  ["0.0.0-g3f9c2ab", "local", "v0.0.0-g3f9c2ab", false],
  ["0.8.0-g3f9c2ab", "local", "v0.8.0-g3f9c2ab", false],
  ["v0.8.0-4-g3f9c2ab", "local", "v0.8.0-4-g3f9c2ab", false],
  [
    "0.8.0-12-g3f9c2ab0e1d2c3b4a5f6e7d8c9b0a1f2e3d4c5b6",
    "local",
    "v0.8.0-12-g3f9c2ab0e1d2c3b4a5f6e7d8c9b0a1f2e3d4c5b6",
    false,
  ],
  // Exact `git describe` output embedded by the desktop build script.
  ["0.8.0-3-g50e84d1", "local", "v0.8.0-3-g50e84d1", false],
  ["0.8.0-0-g50e84d1", "local", "v0.8.0-0-g50e84d1", false],
  ["0.0.0-50e84d1", "local", "v0.0.0-50e84d1", false],
  ["custom-build", "local", "custom-build", false],
  ["version", "local", "version", false],
  ["1.2", "local", "v1.2", false],
];

describe("parseProductVersion", () => {
  it.each(cases)("%j is %s", (raw, kind, label, notes) => {
    const parsed = parseProductVersion(raw);
    expect(parsed.kind).toBe(kind);
    expect(parsed.label).toBe(label);
    expect(parsed.releaseNotesUrl).toBe(
      notes ? `${RELEASES_URL}/tag/${label}` : null,
    );
  });

  it("links release notes to the v-prefixed tag", () => {
    expect(parseProductVersion("0.8.0").releaseNotesUrl).toBe(
      "https://github.com/agentdesktop-dev/agentdesktop/releases/tag/v0.8.0",
    );
  });

  it("keeps the version without its v prefix", () => {
    expect(parseProductVersion("v0.8.0").version).toBe("0.8.0");
  });
});
