import { describe, expect, it } from "vitest";
import { displayVersion, parseVersion, versionRelation } from "./version";

describe("parseVersion", () => {
  it("parses semver with optional patch and prefix", () => {
    expect(parseVersion("v0.4.0")).toEqual({ major: 0, minor: 4, patch: 0 });
    expect(parseVersion("1.2")).toEqual({ major: 1, minor: 2, patch: 0 });
    expect(parseVersion("1.2.3-rc.1")).toEqual({ major: 1, minor: 2, patch: 3 });
    expect(parseVersion("bad")).toBeNull();
    expect(parseVersion(null)).toBeNull();
  });
});

describe("versionRelation", () => {
  it("classifies same, patch, skew and unknown", () => {
    expect(versionRelation("0.4.0", "0.4.0")).toBe("same");
    expect(versionRelation("0.4.0", "0.4.1")).toBe("patch");
    expect(versionRelation("0.4.0", "0.5.0")).toBe("skew");
    expect(versionRelation("1.0.0", "0.9.9")).toBe("skew");
    expect(versionRelation("0.4.0", undefined)).toBe("unknown");
  });
});

describe("displayVersion", () => {
  it("falls back to unknown", () => {
    expect(displayVersion("0.4.0")).toBe("0.4.0");
    expect(displayVersion("")).toBe("unknown");
  });
});
