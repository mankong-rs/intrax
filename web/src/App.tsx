import { BrowserRouter, Route, Routes } from "react-router-dom";
import { Layout } from "@/app/Layout";
import { Clients } from "@/pages/Clients";
import { Overview } from "@/pages/Overview";
import { Traffic } from "@/pages/Traffic";
import { Tunnels } from "@/pages/Tunnels";

export function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route element={<Layout />}>
          <Route index element={<Overview />} />
          <Route path="tunnels" element={<Tunnels />} />
          <Route path="clients" element={<Clients />} />
          <Route path="traffic" element={<Traffic />} />
        </Route>
      </Routes>
    </BrowserRouter>
  );
}
