import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { ManagementBindings } from "./management-bindings";

afterEach(() => vi.restoreAllMocks());
it("retains the original binding list on conflicts and defaults new viewers to an empty scope", async () => {
  const initial = {
    issuer: "https://idp.example.com",
    client_id: "console",
    bindings: [{ name: "ops", role: "admin", subject: null, group: "ops", scope: null }],
  };
  const submit = vi.fn();
  vi.spyOn(globalThis, "fetch").mockImplementation(async (_, init) => {
    if (init?.method === "PUT") {
      submit(JSON.parse(String(init.body)));
      return new Response(null, { status: 409 });
    }
    return Response.json(initial);
  });
  vi.spyOn(window, "confirm").mockReturnValue(true);
  const { unmount } = render(<ManagementBindings session={false} />);
  expect(await screen.findByRole("button", { name: "删除" })).toBeDisabled();
  fireEvent.click(screen.getByRole("button", { name: "添加绑定" }));
  fireEvent.change(screen.getByLabelText("名称"), { target: { value: "alice" } });
  fireEvent.change(screen.getByLabelText("subject"), { target: { value: "sub-1" } });
  fireEvent.click(screen.getByRole("button", { name: "保存" }));
  await waitFor(() =>
    expect(submit).toHaveBeenCalledWith({
      expected: initial,
      bindings: [
        ...initial.bindings,
        {
          name: "alice",
          role: "viewer",
          subject: "sub-1",
          group: null,
          scope: { services: [], clients: [], domains: [], ports: [] },
        },
      ],
    }),
  );
  expect(await screen.findByRole("alert")).toHaveTextContent("保存失败");
  expect(screen.getByDisplayValue("sub-1")).toBeInTheDocument();
  unmount();
});
