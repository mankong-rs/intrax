import { describe, expect, it } from "vitest";
import { useAppStore } from "./app";

describe("useAppStore", () => {
  it("stores role", () => {
    useAppStore.getState().setRole("client");
    expect(useAppStore.getState().role).toBe("client");
  });
});
