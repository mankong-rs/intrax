import { create } from "zustand";
import type { Meta, Role } from "@/lib/api";

interface AppState {
  role: Role | null;
  meta: Meta | null;
  setRole: (r: Role) => void;
  setMeta: (m: Meta) => void;
}

export const useAppStore = create<AppState>((set) => ({
  role: null,
  meta: null,
  setRole: (role) => set({ role }),
  setMeta: (meta) => set({ role: meta.role, meta }),
}));
