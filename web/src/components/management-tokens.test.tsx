import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ManagementTokens } from "./management-tokens";

afterEach(() => vi.restoreAllMocks());

describe("Management tokens", () => {
  it("creates an explicitly scoped token and hides the returned secret", async () => {
    const records: unknown[] = [];
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (_input, init) => {
      if (init?.method === "POST") {
        const input = JSON.parse(String(init.body));
        expect(input).toMatchObject({
          name: "ci",
          role: "viewer",
          scope: { services: ["web"], clients: [], domains: [], ports: [] },
        });
        expect(input.expires_at).toBeGreaterThan(Date.now() / 1000);
        const record = { ...input, id: "id-1", revoked: false };
        records.push(record);
        return Response.json({ record, token: "secret-only-once" });
      }
      return Response.json(records);
    });
    const { unmount } = render(<ManagementTokens />);
    const nameLabel = await screen.findByLabelText("名称");
    expect(nameLabel.parentElement).toHaveClass("flex", "flex-col", "gap-2");
    fireEvent.change(nameLabel, { target: { value: "ci" } });
    fireEvent.change(screen.getByLabelText("允许的服务 ID（空表示无权限）"), {
      target: { value: "web" },
    });
    fireEvent.click(screen.getByRole("button", { name: "创建凭据" }));
    expect(await screen.findByDisplayValue("secret-only-once")).toHaveAttribute("type", "password");
    expect(localStorage.getItem("intrax_token")).not.toBe("secret-only-once");
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(3));
    fireEvent.click(screen.getByRole("button", { name: "隐藏明文" }));
    expect(screen.queryByDisplayValue("secret-only-once")).not.toBeInTheDocument();
    unmount();
  });
});
