"use client";

import * as React from "react";

import { Brain, Search, ShieldAlert } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { t } from "@/i18n";

interface BrainFacet {
  name: string;
  count: number;
}

interface BrainOverview {
  total_reports: number;
  classes: BrainFacet[];
  weaknesses: BrainFacet[];
  programs: BrainFacet[];
  severities: Record<string, number>;
}

interface BrainReport {
  id: string;
  title: string;
  vuln_class: string;
  weakness: string;
  program: string;
  severity: string;
  published: string;
  summary: string;
  methodology: string;
  payload_pattern: string;
  remediation: string;
}

function severityVariant(sev: string): "destructive" | "default" | "secondary" | "outline" {
  switch (sev.toLowerCase()) {
    case "critical":
    case "high":
      return "destructive";
    case "medium":
      return "default";
    default:
      return "secondary";
  }
}

export default function BrainPage() {
  const [overview, setOverview] = React.useState<BrainOverview | null>(null);
  const [reports, setReports] = React.useState<BrainReport[]>([]);
  const [selected, setSelected] = React.useState<BrainReport | null>(null);
  const [query, setQuery] = React.useState("");
  const [activeClass, setActiveClass] = React.useState("");
  const [activeSeverity, setActiveSeverity] = React.useState("");
  const [loading, setLoading] = React.useState(true);

  React.useEffect(() => {
    fetch("/api/brain/overview", { credentials: "include" })
      .then((r) => (r.ok ? r.json() : null))
      .then((d: BrainOverview | null) => {
        if (d) setOverview(d);
      })
      .catch(() => setOverview(null));
  }, []);

  React.useEffect(() => {
    const params = new URLSearchParams();
    if (query.trim()) params.set("q", query.trim());
    if (activeClass) params.set("class", activeClass);
    if (activeSeverity) params.set("severity", activeSeverity);
    setLoading(true);
    fetch(`/api/brain/reports?${params.toString()}`, { credentials: "include" })
      .then((r) => (r.ok ? r.json() : { reports: [] }))
      .then((d: { reports?: BrainReport[] }) => {
        const list = d.reports ?? [];
        setReports(list);
        setSelected((prev) => {
          if (prev && list.some((x) => x.id === prev.id)) return prev;
          return list[0] ?? null;
        });
      })
      .catch(() => setReports([]))
      .finally(() => setLoading(false));
  }, [query, activeClass, activeSeverity]);

  return (
    <div className="flex flex-1 flex-col gap-4 p-4 lg:p-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <Brain className="size-6 text-primary" />
          <div>
            <h1 className="font-semibold text-xl tracking-tight">{t("Brain")}</h1>
            <p className="text-muted-foreground text-xs">
              Mapped vulnerability classes, CWE weaknesses, disclosed exploit patterns, and remediation playbooks.
            </p>
          </div>
        </div>
        <div className="relative w-full sm:w-80">
          <Search className="pointer-events-none absolute top-2.5 left-2.5 size-4 text-muted-foreground" />
          <Input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search reports, CWE, program, payload..."
            className="pl-8"
          />
        </div>
      </div>

      {overview && (
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <Card>
            <CardHeader className="pb-2">
              <CardDescription>Mapped Reports</CardDescription>
              <CardTitle className="text-2xl">{overview.total_reports}</CardTitle>
            </CardHeader>
          </Card>
          <Card>
            <CardHeader className="pb-2">
              <CardDescription>Vulnerability Classes</CardDescription>
              <CardTitle className="text-2xl">{overview.classes.length}</CardTitle>
            </CardHeader>
          </Card>
          <Card>
            <CardHeader className="pb-2">
              <CardDescription>CWE Weaknesses</CardDescription>
              <CardTitle className="text-2xl">{overview.weaknesses.length}</CardTitle>
            </CardHeader>
          </Card>
          <Card>
            <CardHeader className="pb-2">
              <CardDescription>Critical / High</CardDescription>
              <CardTitle className="text-2xl">
                {(overview.severities.critical ?? 0) + (overview.severities.high ?? 0)}
              </CardTitle>
            </CardHeader>
          </Card>
        </div>
      )}

      {overview && (
        <div className="flex flex-wrap items-center gap-1.5">
          <Button size="sm" variant={activeClass === "" ? "default" : "outline"} onClick={() => setActiveClass("")}>
            All Classes
          </Button>
          {overview.classes.slice(0, 12).map((c) => (
            <Button
              key={c.name}
              size="sm"
              variant={activeClass === c.name ? "default" : "outline"}
              onClick={() => setActiveClass(activeClass === c.name ? "" : c.name)}
            >
              {c.name} ({c.count})
            </Button>
          ))}
        </div>
      )}

      <div className="flex flex-wrap items-center gap-1.5">
        {["", "critical", "high", "medium", "low"].map((sev) => (
          <Button
            key={sev || "all"}
            size="sm"
            variant={activeSeverity === sev ? "secondary" : "ghost"}
            onClick={() => setActiveSeverity(sev)}
          >
            {sev ? sev.toUpperCase() : "All Severities"}
          </Button>
        ))}
      </div>

      <div className="grid min-h-0 flex-1 gap-4 lg:grid-cols-[1.1fr_1fr]">
        <Card className="flex min-h-[420px] flex-col overflow-hidden">
          <CardHeader className="border-b py-3">
            <CardTitle className="text-sm">
              Disclosed Reports &amp; Exploit Map ({loading ? "..." : reports.length})
            </CardTitle>
          </CardHeader>
          <CardContent className="flex-1 divide-y overflow-y-auto p-0">
            {reports.map((rep) => (
              <button
                key={rep.id}
                type="button"
                onClick={() => setSelected(rep)}
                className={`flex w-full flex-col gap-1.5 p-3.5 text-left transition-colors hover:bg-muted/50 ${
                  selected?.id === rep.id ? "bg-muted/70" : ""
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-muted-foreground text-xs">{rep.id}</span>
                  <div className="flex items-center gap-1.5">
                    <Badge variant="outline">{rep.program}</Badge>
                    <Badge variant={severityVariant(rep.severity)}>{rep.severity.toUpperCase()}</Badge>
                  </div>
                </div>
                <div className="font-medium text-sm leading-snug">{rep.title}</div>
                <div className="text-muted-foreground text-xs">
                  {rep.vuln_class} · {rep.weakness}
                </div>
              </button>
            ))}
            {!loading && reports.length === 0 && (
              <div className="p-8 text-center text-muted-foreground text-sm">
                No mapped reports match the current filter.
              </div>
            )}
          </CardContent>
        </Card>

        <Card className="flex min-h-[420px] flex-col overflow-hidden">
          <CardHeader className="border-b py-3">
            <CardTitle className="flex items-center gap-2 text-sm">
              <ShieldAlert className="size-4 text-primary" />
              {selected ? selected.id : "Report Details"}
            </CardTitle>
          </CardHeader>
          <CardContent className="flex-1 space-y-4 overflow-y-auto p-4">
            {selected ? (
              <>
                <div>
                  <div className="mb-1.5 flex flex-wrap gap-1.5">
                    <Badge variant={severityVariant(selected.severity)}>{selected.severity.toUpperCase()}</Badge>
                    <Badge variant="outline">{selected.vuln_class}</Badge>
                    <Badge variant="secondary">{selected.program}</Badge>
                  </div>
                  <h2 className="font-semibold text-base">{selected.title}</h2>
                  <p className="mt-1 text-muted-foreground text-xs">
                    {selected.weakness} · Published {selected.published}
                  </p>
                </div>
                <div>
                  <h3 className="mb-1 font-medium text-xs uppercase tracking-wider text-muted-foreground">Summary</h3>
                  <p className="text-sm leading-relaxed">{selected.summary}</p>
                </div>
                <div>
                  <h3 className="mb-1 font-medium text-xs uppercase tracking-wider text-muted-foreground">
                    Hunting Methodology
                  </h3>
                  <p className="text-sm leading-relaxed">{selected.methodology}</p>
                </div>
                <div>
                  <h3 className="mb-1 font-medium text-xs uppercase tracking-wider text-muted-foreground">
                    Exploit / Payload Pattern
                  </h3>
                  <pre className="overflow-x-auto rounded-md border bg-muted/40 p-2.5 font-mono text-xs">
                    {selected.payload_pattern}
                  </pre>
                </div>
                <div>
                  <h3 className="mb-1 font-medium text-xs uppercase tracking-wider text-muted-foreground">
                    Remediation
                  </h3>
                  <p className="text-sm leading-relaxed">{selected.remediation}</p>
                </div>
              </>
            ) : (
              <div className="p-8 text-center text-muted-foreground text-sm">
                Select a report from the map to inspect its methodology and exploit pattern.
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
