import { useEffect, useMemo, useState } from "react";
import {
  Activity,
  ShieldAlert,
  AlertTriangle,
  RefreshCw,
  Target,
  ShieldBan,
  Skull,
  TrendingUp,
} from "lucide-react";
import {
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  Tooltip,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  AreaChart,
  Area,
  CartesianGrid,
} from "recharts";
import {
  getSecurityMetrics,
  getThreats,
  recalculateScores,
  getBlocks,
  getGatewayLogs,
  manualBlockIp,
  manualUnblockIp,
  type SecurityMetrics,
  type ThreatScore,
  type ThreatBlock,
  type GatewayLog,
} from "../api/securityAnalytics";
import { getMTDStatus, type MTDStatusResponse } from "../api/mtd";
import { getNotificationLogs, type NotificationLog } from "../api/notifications";
import { getAuditLogs, type AuditLog } from "../api/audit";
import { getApiErrorMessage } from "../api/client";
import { useAuthStore } from "../store/authStore";
import { formatLocalDateTime, formatLocalTime } from "../utils/date";

const SEVERITY_COLORS: Record<string, string> = {
  CRITICAL: "#DF5F67",
  HIGH: "#E5924C",
  MEDIUM: "#E5B94C",
  LOW: "#46A57B",
};

export default function ThreatAnalytics() {
  const user = useAuthStore((state) => state.user);
  const isAdmin = user?.role === "admin";

  const [metrics, setMetrics] = useState<SecurityMetrics | null>(null);
  const [threats, setThreats] = useState<ThreatScore[]>([]);
  const [blocks, setBlocks] = useState<ThreatBlock[]>([]);
  const [gatewayLogs, setGatewayLogs] = useState<GatewayLog[]>([]);
  const [mtdStatus, setMtdStatus] = useState<MTDStatusResponse | null>(null);
  const [notificationLogs, setNotificationLogs] = useState<NotificationLog[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [isRecalculating, setIsRecalculating] = useState<boolean>(false);
  const [recalcMessage, setRecalcMessage] = useState<string | null>(null);

  const fetchData = async () => {
    try {
      setError(null);
      const [metricsData, threatsData, blocksData, gwLogsData, mtdData, logsData, auditData] =
        await Promise.all([
          getSecurityMetrics(),
          getThreats(),
          getBlocks(),
          getGatewayLogs(50).catch(() => []),
          getMTDStatus().catch(() => null),
          isAdmin ? getNotificationLogs().catch(() => []) : Promise.resolve([]),
          isAdmin
            ? getAuditLogs(0, 100).catch(() => ({ items: [], total: 0, skip: 0, limit: 100 }))
            : Promise.resolve({ items: [], total: 0, skip: 0, limit: 100 }),
        ]);
      setMetrics(metricsData);
      setThreats(threatsData);
      setBlocks(blocksData);
      setGatewayLogs(gwLogsData);
      setMtdStatus(mtdData);
      setNotificationLogs(logsData);
      setAuditLogs((auditData as { items: AuditLog[] }).items || []);
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Failed to load threat analytics data from backend."));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
    const interval = setInterval(fetchData, 10000);
    return () => clearInterval(interval);
  }, []);

  const handleRecalculate = async () => {
    if (!isAdmin) return;
    setIsRecalculating(true);
    setRecalcMessage(null);
    try {
      const res = await recalculateScores();
      setRecalcMessage(res.message);
      await fetchData();
    } catch (err: unknown) {
      setError("Failed to recalculate scores: " + getApiErrorMessage(err));
    } finally {
      setIsRecalculating(false);
    }
  };

  const handleBlock = async (ip: string) => {
    if (!isAdmin) return;
    try {
      await manualBlockIp(ip, "Manual admin block", 60);
      await fetchData();
    } catch (err: unknown) {
      setError("Failed to block IP: " + getApiErrorMessage(err));
    }
  };

  const handleUnblock = async (ip: string) => {
    if (!isAdmin) return;
    try {
      await manualUnblockIp(ip);
      await fetchData();
    } catch (err: unknown) {
      setError("Failed to unblock IP: " + getApiErrorMessage(err));
    }
  };

  const severityCounts = useMemo(() => {
    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    threats.forEach((t) => {
      const key = (t.threat_level || "LOW").toUpperCase() as keyof typeof counts;
      if (key in counts) counts[key] += 1;
    });
    return counts;
  }, [threats]);

  const severityChartData = useMemo(
    () =>
      Object.entries(severityCounts)
        .map(([name, value]) => ({ name, value }))
        .filter((d) => d.value > 0),
    [severityCounts]
  );

  const topIpChartData = useMemo(
    () =>
      threats.slice(0, 8).map((t) => ({
        ip: t.ip_address,
        score: Number(t.current_score.toFixed(1)),
      })),
    [threats]
  );

  const eventTrendsData = useMemo(() => {
    const source = gatewayLogs.length > 0 ? gatewayLogs : metrics?.recent_gateway_logs || [];
    const buckets = new Map<string, { time: string; total: number; suspicious: number }>();

    source
      .slice()
      .reverse()
      .forEach((log) => {
        const label = formatLocalTime(log.timestamp, {
          hour: "2-digit",
          minute: "2-digit",
        });
        const existing = buckets.get(label) || { time: label, total: 0, suspicious: 0 };
        existing.total += 1;
        if (
          ["suspicious", "attack", "honeypot", "blocked"].includes(
            (log.classification || "").toLowerCase()
          ) ||
          log.status_code >= 400
        ) {
          existing.suspicious += 1;
        }
        buckets.set(label, existing);
      });

    return Array.from(buckets.values());
  }, [gatewayLogs, metrics]);

  const mtdActivityData = useMemo(() => {
    const history = mtdStatus?.rotation_history || [];
    const active = history.filter((h) => h.status === "active").length;
    const rotated = history.filter((h) => h.status !== "active").length;
    return [
      { category: "Active Routes", count: Object.keys(mtdStatus?.active_routes || {}).length },
      { category: "Rotation History", count: active + rotated },
      { category: "Decoy Traps", count: mtdStatus?.decoy_paths.length || 0 },
      { category: "Honeypot Hits (24h)", count: metrics?.honeypot_hits_24h || 0 },
    ];
  }, [mtdStatus, metrics]);

  const getThreatColor = (level: string) => {
    switch (level.toUpperCase()) {
      case "CRITICAL":
        return "text-red-700 bg-red-50 border-red-200";
      case "HIGH":
        return "text-orange-700 bg-orange-50 border-orange-200";
      case "MEDIUM":
        return "text-amber-700 bg-amber-50 border-amber-200";
      default:
        return "text-emerald-700 bg-emerald-50 border-emerald-200";
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between border-b border-[var(--border)] pb-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-900 tracking-tight">
            Security Analytics &amp; Risk Correlation
          </h1>
          <p className="mt-1 text-xs text-slate-500">
            Visualizations of threat trends, severity breakdown, IP risk scores, and MTD activity.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={fetchData}
            disabled={loading}
            className="flex items-center gap-1.5 rounded-md border border-[var(--border)] bg-[var(--surface)] px-3 py-1.5 text-xs font-medium text-slate-700 hover:border-slate-300 hover:bg-[var(--surface-elevated)] disabled:opacity-50"
          >
            <RefreshCw className="h-3.5 w-3.5 text-slate-500" />
            Refresh
          </button>
          {isAdmin && (
            <button
              onClick={handleRecalculate}
              disabled={isRecalculating || loading}
              className="flex items-center gap-1.5 rounded-md bg-[var(--accent-blue)] px-3.5 py-1.5 text-xs font-medium text-white transition hover:bg-[var(--accent-blue-hover)] disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${isRecalculating ? "animate-spin" : ""}`} />
              Recalculate Scores
            </button>
          )}
        </div>
      </div>

      {/* Notifications */}
      {error && (
        <div
          role="alert"
          className="rounded-xl border border-red-500/30 bg-red-500/10 p-4 text-xs text-red-400 flex items-center gap-2"
        >
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}
      {recalcMessage && (
        <div
          role="status"
          className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-4 text-xs text-emerald-400 flex items-center gap-2"
        >
          <Activity className="h-4 w-4 shrink-0" />
          <span>{recalcMessage}</span>
        </div>
      )}

      {/* KPI Cards */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
        <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Active Blocks
            </span>
            <ShieldBan className="h-4 w-4 text-red-400" />
          </div>
          <p className="mt-3 text-2xl font-bold text-slate-900">
            {loading ? "-" : metrics?.active_blocks ?? 0}
          </p>
          <p className="mt-1 text-xs text-slate-400">Currently blocked IPs</p>
        </div>

        <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Critical Threats
            </span>
            <Skull className="h-4 w-4 text-red-500" />
          </div>
          <p className="mt-3 text-2xl font-bold text-red-400">
            {loading ? "-" : metrics?.critical_threats ?? 0}
          </p>
          <p className="mt-1 text-xs text-slate-400">
            H: {severityCounts.HIGH} · M: {severityCounts.MEDIUM} · L: {severityCounts.LOW}
          </p>
        </div>

        <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Honeypot Hits (24h)
            </span>
            <Target className="h-4 w-4 text-orange-400" />
          </div>
          <p className="mt-3 text-2xl font-bold text-slate-900">
            {loading ? "-" : metrics?.honeypot_hits_24h ?? 0}
          </p>
          <p className="mt-1 text-xs text-slate-400">Decoy interactions</p>
        </div>

        <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Failed Logins (24h)
            </span>
            <ShieldAlert className="h-4 w-4 text-orange-400" />
          </div>
          <p className="mt-3 text-2xl font-bold text-slate-900">
            {loading ? "-" : metrics?.failed_logins_24h ?? 0}
          </p>
          <p className="mt-1 text-xs text-slate-400">Auth brute force attempts</p>
        </div>

        <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Avg Threat Score
            </span>
            <TrendingUp className="h-4 w-4 text-blue-400" />
          </div>
          <p className="mt-3 text-2xl font-bold text-blue-400">
            {loading ? "-" : metrics?.average_threat_score ?? 0}
          </p>
          <p className="mt-1 text-xs text-slate-400">System-wide risk baseline</p>
        </div>
      </div>

      {/* Charts Grid */}
      <div className="grid gap-6 lg:grid-cols-2">
        {/* 1. Security Event Trends Over Time */}
        <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-5">
          <div className="flex items-center justify-between border-b border-[var(--border)] pb-3">
            <h2 className="text-sm font-bold text-slate-900">
              Security Events &amp; Threats Over Time
            </h2>
            <span className="text-[11px] font-mono text-slate-400">GATEWAY TELEMETRY</span>
          </div>
          {eventTrendsData.length === 0 ? (
            <div className="py-16 text-center text-xs text-slate-400">
              No time-series gateway events available yet.
            </div>
          ) : (
            <div className="mt-4 h-64 w-full rounded-lg bg-[#F1F4FA] p-2.5">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={eventTrendsData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#DCE4F0" />
                  <XAxis dataKey="time" stroke="#516079" fontSize={11} />
                  <YAxis stroke="#516079" fontSize={11} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#F8F9FC",
                      borderColor: "#D5DFEC",
                      borderRadius: "8px",
                      fontSize: "12px",
                      color: "#152033",
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="total"
                    name="Total Events"
                    stroke="#5B8DEF"
                    fill="#5B8DEF"
                    fillOpacity={0.22}
                  />
                  <Area
                    type="monotone"
                    dataKey="suspicious"
                    name="Suspicious / Blocked"
                    stroke="#DF5F67"
                    fill="#DF5F67"
                    fillOpacity={0.22}
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        {/* 2. Threat Severity Distribution */}
        <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-5">
          <div className="flex items-center justify-between border-b border-[var(--border)] pb-3">
            <h2 className="text-sm font-bold text-slate-900">
              Threat Severity Distribution
            </h2>
            <span className="text-[11px] font-mono text-slate-400">{threats.length} TRACKED IPS</span>
          </div>
          {severityChartData.length === 0 ? (
            <div className="py-16 text-center text-xs text-slate-400">
              No tracked threat scores recorded yet.
            </div>
          ) : (
            <div className="mt-4 grid grid-cols-1 sm:grid-cols-2 items-center gap-4">
              <div className="h-56 w-full rounded-lg bg-[#F1F4FA] p-2">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={severityChartData}
                      dataKey="value"
                      nameKey="name"
                      cx="50%"
                      cy="50%"
                      innerRadius={48}
                      outerRadius={80}
                      paddingAngle={3}
                    >
                      {severityChartData.map((entry) => (
                        <Cell
                          key={entry.name}
                          fill={SEVERITY_COLORS[entry.name] || "#64748b"}
                        />
                      ))}
                    </Pie>
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#F8F9FC",
                        borderColor: "#D5DFEC",
                        borderRadius: "8px",
                        fontSize: "12px",
                        color: "#152033",
                      }}
                    />
                  </PieChart>
                </ResponsiveContainer>
              </div>
              <div className="space-y-2 text-xs">
                {(["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const).map((lvl) => (
                  <div
                    key={lvl}
                    className="flex items-center justify-between rounded-lg border border-[var(--border)] bg-[var(--background)] px-3 py-2"
                  >
                    <span className="flex items-center gap-2 font-medium text-slate-700">
                      <span
                        className="h-2.5 w-2.5 rounded-full"
                        style={{ backgroundColor: SEVERITY_COLORS[lvl] }}
                      />
                      {lvl}
                    </span>
                    <span className="font-mono font-bold text-slate-900">
                      {severityCounts[lvl]}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* 3. Top Offending IP Risk Scores */}
        <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-5">
          <div className="flex items-center justify-between border-b border-[var(--border)] pb-3">
            <h2 className="text-sm font-bold text-slate-900">Top Client IP Risk Scores</h2>
            <span className="text-[11px] font-mono text-slate-400">SCORE (0–100)</span>
          </div>
          {topIpChartData.length === 0 ? (
            <div className="py-16 text-center text-xs text-slate-400">
              No client risk scores recorded yet.
            </div>
          ) : (
            <div className="mt-4 h-64 w-full rounded-lg bg-[#F1F4FA] p-2.5">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={topIpChartData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#DCE4F0" />
                  <XAxis dataKey="ip" stroke="#516079" fontSize={10} />
                  <YAxis stroke="#516079" fontSize={11} domain={[0, 100]} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#F8F9FC",
                      borderColor: "#D5DFEC",
                      borderRadius: "8px",
                      fontSize: "12px",
                      color: "#152033",
                    }}
                  />
                  <Bar dataKey="score" name="Risk Score" fill="#E5924C" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        {/* 4. MTD Rotation & Defense Activity */}
        <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-5">
          <div className="flex items-center justify-between border-b border-[var(--border)] pb-3">
            <h2 className="text-sm font-bold text-slate-900">
              MTD Rotation &amp; Honeypot Activity
            </h2>
            <span className="text-[11px] font-mono text-slate-400">
              {mtdStatus?.mtd_enabled ? "MTD ACTIVE" : "MTD STANDBY"}
            </span>
          </div>
          <div className="mt-4 h-64 w-full rounded-lg bg-[#F1F4FA] p-2.5">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={mtdActivityData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#DCE4F0" />
                <XAxis dataKey="category" stroke="#516079" fontSize={10} />
                <YAxis stroke="#516079" fontSize={11} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#F8F9FC",
                    borderColor: "#D5DFEC",
                    borderRadius: "8px",
                    fontSize: "12px",
                    color: "#152033",
                  }}
                />
                <Bar dataKey="count" name="Count" fill="#8B7CE8" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Active Threat Scores Table */}
      <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-5 space-y-4">
        <div className="flex items-center justify-between border-b border-[var(--border)] pb-3">
          <div className="flex items-center gap-2">
            <Activity className="h-4 w-4 text-blue-400" />
            <h2 className="text-sm font-bold text-slate-900">Active Threat Scores (All IPs)</h2>
          </div>
          <span className="text-xs text-slate-400 font-mono">{threats.length} TRACKED</span>
        </div>

        {loading ? (
          <p className="text-xs text-slate-400">Loading threat scores...</p>
        ) : threats.length > 0 ? (
          <div className="overflow-x-auto max-h-[420px] overflow-y-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[var(--border)] text-slate-400 font-semibold uppercase text-[11px]">
                  <th className="py-2.5 px-3">IP Address</th>
                  <th className="py-2.5 px-3">Risk Score</th>
                  <th className="py-2.5 px-3">Threat Level</th>
                  <th className="py-2.5 px-3">Status</th>
                  <th className="py-2.5 px-3 text-right">Last Updated</th>
                  {isAdmin && <th className="py-2.5 px-3 text-right">Actions</th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {threats.map((threat) => (
                  <tr key={threat.ip_address} className="hover:bg-slate-50 font-mono">
                    <td className="py-2.5 px-3 text-blue-400 font-bold">{threat.ip_address}</td>
                    <td className="py-2.5 px-3 text-slate-800 font-bold">
                      {threat.current_score.toFixed(2)}
                    </td>
                    <td className="py-2.5 px-3">
                      <span
                        className={`rounded border px-2 py-0.5 text-[10px] font-bold uppercase ${getThreatColor(
                          threat.threat_level
                        )}`}
                      >
                        {threat.threat_level}
                      </span>
                    </td>
                    <td className="py-2.5 px-3">
                      {threat.active_block_id ? (
                        <span className="inline-flex items-center gap-1 rounded bg-red-500/10 px-2 py-0.5 text-[10px] font-bold text-red-400 border border-red-500/25">
                          <ShieldBan className="h-3 w-3" />
                          BLOCKED
                        </span>
                      ) : (
                        <span className="text-[10px] text-slate-400 font-bold">MONITORING</span>
                      )}
                    </td>
                    <td className="py-2.5 px-3 text-right text-slate-500">
                      {formatLocalDateTime(threat.last_updated)}
                    </td>
                    {isAdmin && (
                      <td className="py-2.5 px-3 text-right">
                        {threat.active_block_id ? (
                          <button
                            onClick={() => handleUnblock(threat.ip_address)}
                            className="rounded bg-emerald-500/15 px-2 py-1 text-xs font-semibold text-emerald-400 hover:bg-emerald-500/25"
                          >
                            Unblock
                          </button>
                        ) : (
                          <button
                            onClick={() => handleBlock(threat.ip_address)}
                            className="rounded bg-red-500/15 px-2 py-1 text-xs font-semibold text-red-400 hover:bg-red-500/25"
                          >
                            Block
                          </button>
                        )}
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="text-xs text-slate-400">No active threats tracked.</p>
        )}
      </div>

      {/* Block History Table */}
      <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-5 space-y-4">
        <div className="flex items-center justify-between border-b border-[var(--border)] pb-3">
          <div className="flex items-center gap-2">
            <ShieldBan className="h-4 w-4 text-red-400" />
            <h2 className="text-sm font-bold text-slate-900">IP Blocklist History</h2>
          </div>
          <span className="text-xs text-slate-400 font-mono">{blocks.length} RECORDS</span>
        </div>

        {loading ? (
          <p className="text-xs text-slate-400">Loading blocks...</p>
        ) : blocks.length > 0 ? (
          <div className="overflow-x-auto max-h-[360px] overflow-y-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[var(--border)] text-slate-400 font-semibold uppercase text-[11px]">
                  <th className="py-2.5 px-3">IP Address</th>
                  <th className="py-2.5 px-3">Reason</th>
                  <th className="py-2.5 px-3">Status</th>
                  <th className="py-2.5 px-3 text-right">Expires / Unblocked</th>
                  {isAdmin && <th className="py-2.5 px-3 text-right">Actions</th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {blocks.map((block) => (
                  <tr key={block.id} className="hover:bg-slate-50 font-mono">
                    <td className="py-2.5 px-3 text-red-400 font-bold">{block.ip_address}</td>
                    <td className="py-2.5 px-3 text-slate-400 truncate max-w-[200px]">
                      {block.reason || "N/A"}
                    </td>
                    <td className="py-2.5 px-3">
                      {block.status === "blocked" ? (
                        <span className="rounded bg-red-500/10 px-2 py-0.5 text-[10px] font-bold text-red-400 border border-red-500/25 uppercase">
                          BLOCKED
                        </span>
                      ) : block.status === "expired" ? (
                        <span className="rounded bg-slate-500/10 px-2 py-0.5 text-[10px] font-bold text-slate-400 border border-slate-500/25 uppercase">
                          EXPIRED
                        </span>
                      ) : (
                        <span className="rounded bg-emerald-500/10 px-2 py-0.5 text-[10px] font-bold text-emerald-400 border border-emerald-500/25 uppercase">
                          UNBLOCKED
                        </span>
                      )}
                    </td>
                    <td className="py-2.5 px-3 text-right text-slate-500">
                      {block.status === "blocked" && block.expires_at
                        ? formatLocalDateTime(block.expires_at)
                        : block.status === "unblocked"
                        ? "Manual Unblock"
                        : "N/A"}
                    </td>
                    {isAdmin && (
                      <td className="py-2.5 px-3 text-right">
                        {block.status === "blocked" ? (
                          <button
                            onClick={() => handleUnblock(block.ip_address)}
                            className="rounded bg-emerald-500/15 px-2 py-1 text-xs font-semibold text-emerald-400 hover:bg-emerald-500/25"
                          >
                            Unblock
                          </button>
                        ) : (
                          <button
                            onClick={() => handleBlock(block.ip_address)}
                            className="rounded bg-red-500/15 px-2 py-1 text-xs font-semibold text-red-400 hover:bg-red-500/25"
                          >
                            Block
                          </button>
                        )}
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="text-xs text-slate-400">No blocks recorded.</p>
        )}
      </div>

      {/* Admin Notification & Audit Logs */}
      {isAdmin && (
        <div className="grid gap-6 lg:grid-cols-2">
          <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-5 space-y-3">
            <div className="flex items-center justify-between border-b border-[var(--border)] pb-3">
              <h2 className="text-sm font-bold text-slate-900">Notification Dispatch Logs</h2>
              <span className="text-xs text-slate-400 font-mono">{notificationLogs.length} LOGS</span>
            </div>
            {notificationLogs.length > 0 ? (
              <div className="overflow-x-auto max-h-64 overflow-y-auto">
                <table className="w-full text-left text-xs font-mono">
                  <thead>
                    <tr className="border-b border-[var(--border)] text-slate-400 text-[11px]">
                      <th className="py-2 px-2">Event</th>
                      <th className="py-2 px-2">Channel</th>
                      <th className="py-2 px-2">Status</th>
                      <th className="py-2 px-2 text-right">Time</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {notificationLogs.slice(0, 20).map((log) => (
                      <tr key={log.id}>
                        <td className="py-2 px-2 text-blue-400">{log.event_type}</td>
                        <td className="py-2 px-2 text-slate-700 uppercase">{log.recipient_channel}</td>
                        <td className="py-2 px-2 text-slate-700">{log.status}</td>
                        <td className="py-2 px-2 text-right text-slate-500">
                          {formatLocalTime(log.timestamp)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="text-xs text-slate-400">No dispatch logs recorded.</p>
            )}
          </div>

          <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-5 space-y-3">
            <div className="flex items-center justify-between border-b border-[var(--border)] pb-3">
              <h2 className="text-sm font-bold text-slate-900">Admin Audit Logs</h2>
              <span className="text-xs text-slate-400 font-mono">{auditLogs.length} LOGS</span>
            </div>
            {auditLogs.length > 0 ? (
              <div className="overflow-x-auto max-h-64 overflow-y-auto">
                <table className="w-full text-left text-xs font-mono">
                  <thead>
                    <tr className="border-b border-[var(--border)] text-slate-400 text-[11px]">
                      <th className="py-2 px-2">Action</th>
                      <th className="py-2 px-2">Resource</th>
                      <th className="py-2 px-2">Result</th>
                      <th className="py-2 px-2 text-right">Time</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {auditLogs.slice(0, 20).map((log) => (
                      <tr key={log.id}>
                        <td className="py-2 px-2 text-blue-400 uppercase">{log.action}</td>
                        <td className="py-2 px-2 text-slate-700">{log.resource}</td>
                        <td className="py-2 px-2 text-emerald-400 uppercase">{log.result}</td>
                        <td className="py-2 px-2 text-right text-slate-500">
                          {formatLocalTime(log.timestamp)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="text-xs text-slate-400">No audit logs recorded.</p>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
