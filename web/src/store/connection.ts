import { create } from "zustand";

interface ConnectionState {
  connected: boolean;
  retryIn: number;
  lastError: string | null;
  setConnected: (v: boolean) => void;
  setRetryIn: (n: number) => void;
  setError: (e: string | null) => void;
}

export const useConnectionStore = create<ConnectionState>((set) => ({
  connected: false,
  retryIn: 0,
  lastError: null,
  setConnected: (connected) => set({ connected }),
  setRetryIn: (retryIn) => set({ retryIn }),
  setError: (lastError) => set({ lastError }),
}));
