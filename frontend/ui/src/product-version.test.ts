import { describe, expect, it } from "vitest";

import { parseProductVersion } from "./product-version";

const cases: Array<
  [raw: string | null | undefined, kind: string, label: string]
> = [
  [undefined, "unknown", ""],
  [null, "unknown", ""],
  ["", "unknown", ""],
  ["   ", "unknown", ""],
  ["unknown", "unknown", ""],
  ["UNKNOWN", "unknown", ""],
  ["0.8.0", "release", "v0.8.0"],
  ["v0.8.0", "release", "v0.8.0"],
  ["V1.2.3", "release", "v1.2.3"],
  [" 1.2.3 ", "release", "v1.2.3"],
  ["10.20.30", "release", "v10.20.30"],
  ["0.0.1-alpha.0", "release", "v0.0.1-alpha.0"],
  ["1.0.0-rc.1", "release", "v1.0.0-rc.1"],
  ["0.0.0-alpha.3f9c2ab", "nightly", "v0.0.0-alpha.3f9c2ab"],
  ["v0.0.0-alpha.g3f9c2ab", "nightly", "v0.0.0-alpha.g3f9c2ab"],
  ["dev", "local", "dev"],
  ["0.0.0", "local", "v0.0.0"],
  ["v0.0.0", "local", "v0.0.0"],
  ["0.0.0-3f9c2ab", "local", "v0.0.0-3f9c2ab"],
  ["0.0.0-g3f9c2ab", "local", "v0.0.0-g3f9c2ab"],
  ["0.8.0-g3f9c2ab", "local", "v0.8.0-g3f9c2ab"],
  ["v0.8.0-4-g3f9c2ab", "local", "v0.8.0-4-g3f9c2ab"],
  [
    "0.8.0-12-g3f9c2ab0e1d2c3b4a5f6e7d8c9b0a1f2e3d4c5b6",
    "local",
    "v0.8.0-12-g3f9c2ab0e1d2c3b4a5f6e7d8c9b0a1f2e3d4c5b6",
  ],
  // Exact `git describe` output embedded by the desktop build script.
  ["0.8.0-3-g50e84d1", "local", "v0.8.0-3-g50e84d1"],
  ["0.8.0-0-g50e84d1", "local", "v0.8.0-0-g50e84d1"],
  ["0.0.0-50e84d1", "local", "v0.0.0-50e84d1"],
  ["custom-build", "local", "custom-build"],
  ["version", "local", "version"],
  ["1.2", "local", "v1.2"],
];

describe("parseProductVersion", () => {
  it.each(cases)("%j is %s", (raw, kind, label) => {
    const parsed = parseProductVersion(raw);
    expect(parsed.kind).toBe(kind);
    expect(parsed.label).toBe(label);
  });

  it("keeps the version without its v prefix", () => {
    expect(parseProductVersion("v0.8.0").version).toBe("0.8.0");
  });
});
