import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { QuotaBar } from "@/components/QuotaBar";

describe("QuotaBar", () => {
  it("shows unlimited when quota is 0", () => {
    render(<QuotaBar quota={0} used={10} />);
    expect(screen.getByText("∞")).toBeInTheDocument();
  });
  it("shows percentage when quota set", () => {
    render(<QuotaBar quota={100} used={40} />);
    expect(screen.getByText("40%")).toBeInTheDocument();
  });
});
