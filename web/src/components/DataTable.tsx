import type { ReactNode } from "react";
import { Empty } from "@/components/Empty";
import { Button } from "@/components/ui/button";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { useI18n } from "@/i18n";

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
  const { t } = useI18n();
  if (rows.length === 0) return <Empty title={emptyTitle ?? t("common.noData")} />;
  return (
    <Table>
      <TableHeader>
        <TableRow>
          {columns.map((c) => {
            const active = sort?.key === c.key;
            const ariaSort =
              active && sort ? (sort.dir === "asc" ? "ascending" : "descending") : undefined;
            return (
              <TableHead key={c.key} aria-sort={ariaSort}>
                {c.sortable ? (
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    className="-ml-2 h-7 gap-1 px-2 text-xs font-medium"
                    onClick={() => onSort?.(c.key)}
                  >
                    {c.header}
                    {active && sort ? (sort.dir === "asc" ? "↑" : "↓") : null}
                  </Button>
                ) : (
                  c.header
                )}
              </TableHead>
            );
          })}
        </TableRow>
      </TableHeader>
      <TableBody>
        {rows.map((row) => (
          <TableRow key={row.id}>
            {columns.map((c) => (
              <TableCell key={c.key}>{c.render(row)}</TableCell>
            ))}
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}

export { compare };
