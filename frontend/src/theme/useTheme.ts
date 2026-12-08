import { useEffect, useState } from "react";

export type ThemePref = "system" | "light" | "dark";

const KEY = "rdsesign.theme";
const query = () => window.matchMedia("(prefers-color-scheme: dark)");

function readPref(): ThemePref {
  const v = localStorage.getItem(KEY);
  return v === "light" || v === "dark" ? v : "system";
}

export function useTheme() {
  const [pref, setPref] = useState<ThemePref>(readPref);
  const [systemDark, setSystemDark] = useState(() => query().matches);

  useEffect(() => {
    const mq = query();
    const onChange = (e: MediaQueryListEvent) => setSystemDark(e.matches);
    mq.addEventListener("change", onChange);
    return () => mq.removeEventListener("change", onChange);
  }, []);

  const resolved: "light" | "dark" = pref === "system" ? (systemDark ? "dark" : "light") : pref;

  useEffect(() => {
    document.documentElement.classList.toggle("dark", resolved === "dark");
    localStorage.setItem(KEY, pref);
  }, [pref, resolved]);

  const cycle = () => setPref((p) => (p === "system" ? "light" : p === "light" ? "dark" : "system"));

  return { pref, setPref, resolved, cycle };
}
