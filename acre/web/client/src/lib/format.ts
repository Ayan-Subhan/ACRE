export const pct = (v: number | null | undefined, digits = 1): string =>
  v === null || v === undefined ? "n/a" : `${(v * 100).toFixed(digits)}%`;

export const num = (v: number): string => v.toLocaleString("en-US");

export const pval = (p: number): string => (p < 0.001 ? p.toExponential(0) : p.toFixed(3));

export const clockTime = (at: number): string =>
  new Date(at * 1000).toLocaleTimeString("en-GB", { hour12: false });
