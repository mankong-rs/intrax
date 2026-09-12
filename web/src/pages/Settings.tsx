import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardTitle } from "@/components/ui/card";

export function Settings() {
  const [token, setToken] = useState(localStorage.getItem("intrax_token") ?? "");
  const [saved, setSaved] = useState(false);

  return (
    <Card>
      <CardContent className="flex flex-col gap-3">
        <CardTitle>Dashboard token</CardTitle>
        <p className="text-sm text-[var(--muted)]">
          面板绑定非 loopback 时需填写 `dashboard_token`；保存后刷新页面生效。
        </p>
        <input
          type="password"
          className="w-80 rounded-lg border border-[var(--border)] bg-white px-3 py-1.5 text-sm"
          placeholder="Bearer token"
          value={token}
          onChange={(e) => setToken(e.target.value)}
        />
        <div className="flex items-center gap-3">
          <Button
            onClick={() => {
              if (token) localStorage.setItem("intrax_token", token);
              else localStorage.removeItem("intrax_token");
              setSaved(true);
            }}
          >
            保存
          </Button>
          {saved ? <span className="text-sm text-green-700">已保存（刷新后生效）</span> : null}
        </div>
      </CardContent>
    </Card>
  );
}
