import { describe, expect, it } from "vitest";
import { formatBps, formatBytes, formatDuration } from "./format";

describe("formatBytes", () => {
  it("scales to units", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(1536)).toBe("1.5 KB");
    expect(formatBytes(1073741824)).toBe("1.0 GB");
  });
});

describe("formatBps", () => {
  it("appends /s", () => {
    expect(formatBps(0)).toBe("0 B/s");
    expect(formatBps(2048)).toBe("2.0 KB/s");
  });
});

describe("formatDuration", () => {
  it("renders d/h/m/s", () => {
    expect(formatDuration(45)).toBe("45s");
    expect(formatDuration(3725)).toBe("1h 2m");
    expect(formatDuration(90000)).toBe("1d 1h");
  });
});
