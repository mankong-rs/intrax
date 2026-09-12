import { create } from "zustand";
import type { Role } from "@/lib/api";

interface AppState {
  role: Role | null;
  setRole: (r: Role) => void;
}

export const useAppStore = create<AppState>((set) => ({
  role: null,
  setRole: (role) => set({ role }),
}));
