import { create } from "zustand";
import type { AuthPrincipal, Meta, Role } from "@/lib/api";

interface AppState {
  role: Role | null;
  meta: Meta | null;
  principal: AuthPrincipal | null;
  setRole: (r: Role) => void;
  setMeta: (m: Meta) => void;
  setPrincipal: (p: AuthPrincipal | null) => void;
}

export const useAppStore = create<AppState>((set) => ({
  role: null,
  meta: null,
  principal: null,
  setRole: (role) => set({ role }),
  setMeta: (meta) => set({ role: meta.role, meta }),
  setPrincipal: (principal) => set({ principal }),
}));
