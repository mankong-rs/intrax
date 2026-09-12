import type { ReactNode } from "react";
import { Empty } from "@/components/Empty";
import { Table, TBody, TD, TH, THead, TR } from "@/components/ui/table";

export interface Column<T> {
  key: string;
  header: string;
  sortable?: boolean;
  render: (row: T) => ReactNode;
  sortValue?: (row: T) => number | string;
}

function compare(a: number | string, b: number | string) {
  if (typeof a === "number" && typeof b === "number") return a - b;
  return String(a).localeCompare(String(b));
}

export function DataTable<T extends { id: string }>({
  rows,
  columns,
  sort,
  onSort,
  emptyTitle,
}: {
  rows: T[];
  columns: Column<T>[];
  sort?: { key: string; dir: "asc" | "desc" };
  onSort?: (key: string) => void;
  emptyTitle?: string;
}) {
  if (rows.length === 0) return <Empty title={emptyTitle ?? "暂无数据"} />;
  return (
    <Table>
      <THead>
        <TR>
          {columns.map((c) => {
            const active = sort?.key === c.key;
            const ariaSort =
              active && sort ? (sort.dir === "asc" ? "ascending" : "descending") : undefined;
            return (
              <TH key={c.key} aria-sort={ariaSort}>
                {c.sortable ? (
                  <button
                    type="button"
                    className="inline-flex select-none items-center gap-1"
                    onClick={() => onSort?.(c.key)}
                  >
                    {c.header}
                    {active && sort ? (sort.dir === "asc" ? "↑" : "↓") : null}
                  </button>
                ) : (
                  c.header
                )}
              </TH>
            );
          })}
        </TR>
      </THead>
      <TBody>
        {rows.map((row) => (
          <TR key={row.id}>
            {columns.map((c) => (
              <TD key={c.key}>{c.render(row)}</TD>
            ))}
          </TR>
        ))}
      </TBody>
    </Table>
  );
}

export { compare };
