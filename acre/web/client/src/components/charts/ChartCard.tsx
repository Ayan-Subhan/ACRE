import { useState, type ReactNode } from "react";

interface Props {
  title: string;
  caption?: string;
  wide?: boolean;
  legend?: { label: string; color: string; outline?: boolean }[];
  table: { head: string[]; rows: (string | number)[][] };
  children: ReactNode;
  extra?: ReactNode;
}

/** A chart with its title, legend, and a table view of the same numbers. */
export default function ChartCard({ title, caption, wide, legend, table, children, extra }: Props) {
  const [asTable, setAsTable] = useState(false);
  return (
    <section className={`chart ${wide ? "chart--wide" : ""}`} aria-label={title}>
      <div className="chart__head">
        <div>
          <h2>{title}</h2>
          {caption && <p>{caption}</p>}
        </div>
        <div style={{ display: "flex", gap: 8 }}>
          {extra}
          <button type="button" className="chart__toggle" aria-pressed={asTable} onClick={() => setAsTable((t) => !t)}>
            {asTable ? "Chart" : "Table"}
          </button>
        </div>
      </div>
      {legend && !asTable && (
        <ul className="legend">
          {legend.map((l) => (
            <li key={l.label}>
              <i style={l.outline ? { border: `2px solid ${l.color}` } : { background: l.color }} />
              {l.label}
            </li>
          ))}
        </ul>
      )}
      {asTable ? (
        <table>
          <thead>
            <tr>
              {table.head.map((h, i) => (
                <th key={h} style={i ? { textAlign: "right" } : undefined}>
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {table.rows.map((r, i) => (
              <tr key={i}>
                {r.map((v, j) => (
                  <td key={j} className={j ? "n" : undefined}>
                    {v}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        children
      )}
    </section>
  );
}

export function Tip({ title, rows }: { title: string; rows: { label: string; value: string; color?: string }[] }) {
  return (
    <div className="tip">
      <strong>{title}</strong>
      {rows.map((r) => (
        <div className="tip__row" key={r.label}>
          {r.color && <i style={{ background: r.color }} />}
          {r.label}: <b>{r.value}</b>
        </div>
      ))}
    </div>
  );
}
