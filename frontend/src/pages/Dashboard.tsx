import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import {
  Shield,
  RefreshCw,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  AlertTriangle,
  ArrowUpRight,
  ArrowRight,
  WifiOff,
  Activity,
  CheckCircle2,
  Monitor,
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
} from "recharts";

import StatCard from "../components/dashboard/StatCard";
import DashboardHeader from "../components/dashboard/DashboardHeader";
import RecentAlerts from "../components/dashboard/RecentAlerts";
import { getMTDStatus, type MTDStatusResponse } from "../api/mtd";
import {
  getSecurityMetrics,
  getThreats,
  getBlocks,
  type SecurityMetrics,
  type ThreatScore,
  type ThreatBlock,
  type GatewayLog,
} from "../api/securityAnalytics";
import { getAlerts } from "../api/alerts";
import { getLatestAssessment, type SecurityAssessmentFullResponse } from "../api/securityAssessment";
import type { Alert } from "../types/dashboard";
import { API_BASE_URL } from "../api/client";
import { formatLocalDateTime, formatLocalTime } from "../utils/date";

const SEVERITY_COLORS: Record<string, string> = {
  CRITICAL: "#DF5F67",
  HIGH: "#E5924C",
  MEDIUM: "#E5B94C",
  LOW: "#46A57B",
};

export default function Dashboard() {
  const [mtdStatus, setMtdStatus] = useState<MTDStatusResponse | null>(null);
  const [metrics, setMetrics] = useState<SecurityMetrics | null>(null);
  const [threats, setThreats] = useState<ThreatScore[]>([]);
  const [blocks, setBlocks] = useState<ThreatBlock[]>([]);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [assessment, setAssessment] = useState<SecurityAssessmentFullResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  const apiBaseUrl = API_BASE_URL || "(Relative / same-origin)";
  const pollInterval = Number(import.meta.env.VITE_POLL_INTERVAL_MS) || 8000;

  const fetchDashboardData = async () => {
    try {
      setError(null);
      const [statusData, metricsData, threatsData, blocksData, alertData, assessmentData] =
        await Promise.all([
          getMTDStatus().catch(() => null),
          getSecurityMetrics().catch(() => null),
          getThreats().catch(() => []),
          getBlocks().catch(() => []),
          getAlerts().catch(() => []),
          getLatestAssessment().catch(() => null),
        ]);

      if (!statusData && !metricsData) {
        setError(`Unable to connect to backend API at ${apiBaseUrl}`);
      } else {
        setMtdStatus(statusData);
        setMetrics(metricsData);
        setThreats(threatsData || []);
        setBlocks(blocksData || []);
        setAlerts(alertData || []);
        setAssessment(assessmentData);
      }
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : "Failed to reach server";
      setError(`Backend connection error: ${message}`);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchDashboardData();
    const interval = setInterval(fetchDashboardData, pollInterval);
    return () => clearInterval(interval);
  }, []);

  const criticalAlertsCount = useMemo(
    () => alerts.filter((a) => a.severity === "critical" && a.status !== "resolved").length,
    [alerts]
  );

  const activeAlertsCount = useMemo(
    () => alerts.filter((a) => a.status !== "resolved").length,
    [alerts]
  );

  const severityDistribution = useMemo(() => {
    const counts: Record<string, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    threats.forEach((t) => {
      const lvl = (t.threat_level || "LOW").toUpperCase();
      counts[lvl] = (counts[lvl] || 0) + 1;
    });
    return Object.entries(counts)
      .map(([name, value]) => ({ name, value }))
      .filter((item) => item.value > 0);
  }, [threats]);

  const gatewayTrafficChart = useMemo(() => {
    const logs = metrics?.recent_gateway_logs || [];
    return logs
      .slice(0, 8)
      .reverse()
      .map((log) => ({
        time: formatLocalTime(log.timestamp, { hour: "2-digit", minute: "2-digit", second: "2-digit" }),
        latency: Number((log.response_time_ms || 0).toFixed(1)),
        risk: Number((log.risk_score || 0).toFixed(1)),
      }));
  }, [metrics]);

  const getThreatBadge = (level?: string) => {
    switch (level?.toUpperCase()) {
      case "CRITICAL":
        return "bg-red-50 text-red-700 border-red-200";
      case "HIGH":
        return "bg-orange-50 text-orange-700 border-orange-200";
      case "MEDIUM":
        return "bg-amber-50 text-amber-700 border-amber-200";
      default:
        return "bg-emerald-50 text-emerald-700 border-emerald-200";
    }
  };

  const getLogBadge = (classification: string, status: number) => {
    if (status === 403 || classification === "blocked") {
      return "bg-red-50 text-red-700 border-red-200";
    }
    if (status === 400 || classification === "suspicious" || classification === "attack") {
      return "bg-orange-50 text-orange-700 border-orange-200";
    }
    if (status === 404 && classification === "honeypot") {
      return "bg-blue-50 text-blue-700 border-blue-200";
    }
    return "bg-emerald-50 text-emerald-700 border-emerald-200";
  };

  return (
    <div className="space-y-6">
      <DashboardHeader
        onRefresh={fetchDashboardData}
        mtdEnabled={!!mtdStatus?.mtd_enabled}
        systemRiskLevel={metrics?.current_system_risk_level || "LOW"}
      />

      {/* Backend Error / Disconnected Banner */}
      {error && (
        <div
          role="alert"
          className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-xl border border-red-500/30 bg-red-500/10 p-4 text-xs text-red-300"
        >
          <div className="flex items-center gap-3">
            <WifiOff className="h-5 w-5 text-red-400 shrink-0" />
            <div>
              <p className="font-semibold text-red-200">Backend API Disconnected</p>
              <p className="text-[11px] text-red-400 mt-0.5">{error}</p>
            </div>
          </div>
          <button
            onClick={fetchDashboardData}
            className="rounded-lg bg-red-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-red-500 transition self-start sm:self-auto"
          >
            Retry Connection
          </button>
        </div>
      )}

      {/* Top 4 Primary Live KPI Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard
          tone="blue"
          title="Monitored Client Nodes"
          value={loading ? "..." : threats.length}
          subtitle={
            metrics
              ? `${metrics.total_gateway_requests} gateway requests logged`
              : "Awaiting telemetry..."
          }
          trend={metrics && metrics.total_gateway_requests > 0 ? "Telemetry Active" : "Standby"}
          trendPositive={true}
          icon={<Monitor className="h-4.5 w-4.5" />}
        />

        <StatCard
          tone="amber"
          title="Active Threats"
          value={loading ? "..." : metrics?.threat_events_recorded ?? 0}
          subtitle={
            metrics?.suspicious_requests
              ? `${metrics.suspicious_requests} suspicious payloads detected`
              : "No anomalous payloads"
          }
          trend={
            metrics && metrics.critical_threats > 0
              ? `${metrics.critical_threats} Critical`
              : "Zero Critical"
          }
          trendPositive={!metrics || metrics.critical_threats === 0}
          icon={<ShieldAlert className="h-4.5 w-4.5" />}
        />

        <StatCard
          tone="rose"
          title="Critical & Active Alerts"
          value={loading ? "..." : activeAlertsCount}
          subtitle={`${criticalAlertsCount} critical · ${alerts.length} total logged`}
          trend={criticalAlertsCount > 0 ? "Action Required" : "Nominal"}
          trendPositive={criticalAlertsCount === 0}
          icon={<AlertTriangle className="h-4.5 w-4.5" />}
        />

        <StatCard
          tone="sage"
          title="MTD Protected Routes"
          value={loading ? "..." : mtdStatus ? Object.keys(mtdStatus.active_routes).length : 0}
          subtitle={
            mtdStatus?.mtd_enabled
              ? `${metrics?.mtd_rotations_count ?? 0} rotations · ${mtdStatus.rotation_interval_seconds}s cycle`
              : "MTD Inactive"
          }
          trend={mtdStatus?.mtd_enabled ? "MTD Active" : "Standby"}
          trendPositive={!!mtdStatus?.mtd_enabled}
          icon={<RefreshCw className="h-4.5 w-4.5" />}
        />
      </div>

      {/* Secondary System Security Status Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 rounded-xl border border-[#D6CFF0] bg-[var(--surface-lavender)] p-4 text-xs shadow-[var(--shadow-card)]">
        <div className="rounded-lg bg-[var(--surface)]/80 border border-[var(--border)] px-3 py-2">
          <span className="text-[var(--text-secondary)] block text-[11px] font-medium">System Security Status</span>
          <span
            className={`inline-block mt-1 font-mono font-semibold px-2 py-0.5 rounded border text-[10px] ${getThreatBadge(
              metrics?.current_system_risk_level
            )}`}
          >
            {metrics?.current_system_risk_level || "LOW"} RISK
          </span>
        </div>
        <div className="rounded-lg bg-[var(--surface)]/80 border border-[var(--border)] px-3 py-2">
          <span className="text-[var(--text-secondary)] block text-[11px] font-medium">Active IP Blocks</span>
          <span className="font-mono font-semibold text-[#B92B36] text-sm mt-0.5 block tabular-nums">
            {metrics?.active_blocks ?? blocks.filter((b) => b.status === "blocked").length}
          </span>
        </div>
        <div className="rounded-lg bg-[var(--surface)]/80 border border-[var(--border)] px-3 py-2">
          <span className="text-[var(--text-secondary)] block text-[11px] font-medium">Peak Risk Score</span>
          <span className="font-mono font-semibold text-[var(--brand-navy)] text-sm mt-0.5 block tabular-nums">
            {metrics?.current_highest_risk_score ? metrics.current_highest_risk_score.toFixed(1) : "0.0"}
          </span>
        </div>
        <div className="rounded-lg bg-[var(--surface)]/80 border border-[var(--border)] px-3 py-2">
          <span className="text-[var(--text-secondary)] block text-[11px] font-medium">Honeypot Hits (24h)</span>
          <span className="font-mono font-semibold text-[#5B52B8] text-sm mt-0.5 block tabular-nums">
            {metrics?.honeypot_hits_24h ?? 0}
          </span>
        </div>
        <div className="rounded-lg bg-[var(--surface)]/80 border border-[var(--border)] px-3 py-2">
          <span className="text-[var(--text-secondary)] block text-[11px] font-medium">Avg Gateway Latency</span>
          <span className="font-mono font-semibold text-[#236B4D] text-sm mt-0.5 block tabular-nums">
            {metrics?.avg_gateway_latency_ms ? `${metrics.avg_gateway_latency_ms} ms` : "0.0 ms"}
          </span>
        </div>
      </div>

      {/* Charts Row: Threat Severity Distribution & Gateway Latency / Risk Trend */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <div className="lg:col-span-5 rounded-xl border border-[var(--border)] bg-[var(--surface)] p-5 shadow-[var(--shadow-card)]">
          <div className="flex items-center justify-between border-b border-[var(--border)] pb-3">
            <h2 className="text-sm font-semibold text-[var(--brand-navy)]">Threat Severity Distribution</h2>
            <Link to="/threats" className="text-xs font-medium text-[var(--accent-blue)] hover:underline">
              Full Analytics
            </Link>
          </div>
          {severityDistribution.length === 0 ? (
            <div className="py-12 text-center text-xs text-[var(--text-secondary)]">
              No tracked threat scores recorded yet.
            </div>
          ) : (
            <div className="mt-4 flex flex-col sm:flex-row items-center gap-4">
              <div className="h-48 w-full sm:w-1/2 rounded-lg bg-[#F1F4FA] p-2">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={severityDistribution}
                      dataKey="value"
                      nameKey="name"
                      cx="50%"
                      cy="50%"
                      innerRadius={42}
                      outerRadius={70}
                      paddingAngle={3}
                    >
                      {severityDistribution.map((entry) => (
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
              <div className="w-full sm:w-1/2 space-y-2 text-xs">
                {severityDistribution.map((item) => (
                  <div
                    key={item.name}
                    className="flex items-center justify-between rounded-lg border border-[var(--border)] bg-[var(--surface-elevated)] px-3 py-2"
                  >
                    <span className="flex items-center gap-2 font-medium text-[var(--brand-navy)]">
                      <span
                        className="h-2.5 w-2.5 rounded-full"
                        style={{ backgroundColor: SEVERITY_COLORS[item.name] || "#64748b" }}
                      />
                      {item.name}
                    </span>
                    <span className="font-mono font-semibold text-[var(--brand-navy)]">{item.value}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        <div className="lg:col-span-7 rounded-xl border border-[var(--border)] bg-[var(--surface)] p-5 shadow-[var(--shadow-card)]">
          <div className="flex items-center justify-between border-b border-[var(--border)] pb-3">
            <h2 className="text-sm font-semibold text-[var(--brand-navy)]">Recent Gateway Risk & Latency</h2>
            <span className="text-[11px] font-mono text-[var(--text-secondary)] tabular-nums">
              {gatewayTrafficChart.length} RECENT REQUESTS
            </span>
          </div>
          {gatewayTrafficChart.length === 0 ? (
            <div className="py-12 text-center text-xs text-[var(--text-secondary)]">
              No gateway request telemetry available yet.
            </div>
          ) : (
            <div className="mt-4 h-48 w-full rounded-lg bg-[#F1F4FA] p-2">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={gatewayTrafficChart}>
                  <XAxis dataKey="time" stroke="#516079" fontSize={10} />
                  <YAxis stroke="#516079" fontSize={10} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#F8F9FC",
                      borderColor: "#D5DFEC",
                      borderRadius: "8px",
                      fontSize: "12px",
                      color: "#152033",
                    }}
                  />
                  <Bar dataKey="risk" name="Risk Score" fill="#E5924C" radius={[4, 4, 0, 0]} />
                  <Bar dataKey="latency" name="Latency (ms)" fill="#5B8DEF" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </div>

      {/* Security Assessment Summary Card */}
      <div className="rounded-xl border border-[#C9DAF5] bg-[var(--surface-blue)]/65 p-5 shadow-[var(--shadow-card)]">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between pb-3.5 border-b border-[#C9DAF5] gap-3">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-[#DCE7FA] text-[#2B54A3] border border-[#BFD3F5]">
              <ShieldCheck className="h-4.5 w-4.5" />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-[var(--brand-navy)]">Security Assessment Posture</h3>
              <p className="text-xs text-[var(--text-secondary)] mt-0.5">
                Defensive security posture & compliance evaluation
              </p>
            </div>
          </div>

          <Link
            to="/security-assessment"
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#BFD3F5] bg-[var(--surface)] px-3 py-1.5 text-xs font-medium text-[var(--brand-navy)] hover:bg-[#DCE7FA] transition-colors self-start sm:self-auto shadow-2xs"
          >
            <span>View Assessment</span>
            <ArrowRight className="h-3.5 w-3.5" />
          </Link>
        </div>

        <div className="grid grid-cols-2 md:grid-cols-5 gap-3 mt-4">
          <div className="p-3 bg-[var(--surface)] rounded-lg border border-[var(--border)]">
            <span className="text-[11px] text-[var(--text-secondary)]">Last Assessment</span>
            <p className="text-xs font-mono font-semibold text-[var(--brand-navy)] mt-1 truncate">
              {assessment?.completed_at
                ? formatLocalDateTime(assessment.completed_at)
                : "Not Assessed"}
            </p>
          </div>
          <div className="p-3 bg-[var(--surface-sage)] rounded-lg border border-[#C4DDD3]">
            <span className="text-[11px] text-[#236B4D]">Status</span>
            <p className="text-xs font-semibold text-[#236B4D] mt-1">
              {assessment ? "Completed" : "Not Assessed"}
            </p>
          </div>
          <div className="p-3 bg-[var(--surface-lavender)] rounded-lg border border-[#D6CFF0]">
            <span className="text-[11px] text-[#5B52B8]">Findings</span>
            <p className="text-xs font-semibold text-[#3B3486] mt-1 tabular-nums">
              {assessment?.summary.findings_count ?? 0}
            </p>
          </div>
          <div className="p-3 bg-[var(--surface-amber)] rounded-lg border border-[#EAD7BB]">
            <span className="text-[11px] text-[#B86A1B]">Warnings</span>
            <p className="text-xs font-semibold text-[#B86A1B] mt-1 tabular-nums">
              {assessment?.summary.warning_checks ?? 0}
            </p>
          </div>
          <div className="p-3 bg-[var(--surface-rose)] rounded-lg border border-[#F0C8CE]">
            <span className="text-[11px] text-[#B92B36]">Failed Checks</span>
            <p className="text-xs font-semibold text-[#B92B36] mt-1 tabular-nums">
              {assessment?.summary.failed_checks ?? 0}
            </p>
          </div>
        </div>
      </div>

      {/* Recent Security Alerts */}
      {alerts.length > 0 && <RecentAlerts alerts={alerts} />}

      {/* Two-Column Telemetry Panels */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Gateway Security Event Feed */}
        <div className="lg:col-span-7 rounded-lg border border-[var(--border)] bg-[var(--surface)] p-4">
          <div className="flex items-center justify-between border-b border-[var(--border)] pb-3">
            <div className="flex items-center gap-2">
              <Activity className="h-4 w-4 text-[var(--accent-blue)]" />
              <h2 className="text-sm font-semibold text-slate-900">Recent Security Events (Gateway Stream)</h2>
            </div>
            <span className="inline-flex items-center gap-1.5 text-[11px] font-medium text-emerald-700">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-600" />
              Polling
            </span>
          </div>

          {loading && !metrics ? (
            <div className="py-12 text-center text-xs text-slate-500">
              Loading telemetry stream...
            </div>
          ) : !metrics?.recent_gateway_logs || metrics.recent_gateway_logs.length === 0 ? (
            <div className="py-12 text-center text-xs text-slate-500">
              <Shield className="h-8 w-8 mx-auto mb-2 text-slate-300" />
              <p className="font-medium text-slate-700">No Gateway Traffic Recorded Yet</p>
              <p className="text-[11px] text-slate-500 mt-1">
                Requests through <code className="bg-slate-100 px-1.5 py-0.5 rounded font-mono text-slate-700">/gateway/secureshop/...</code> will appear here.
              </p>
            </div>
          ) : (
            <div className="mt-3 overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[var(--border)] text-slate-500 text-[11px]">
                    <th className="pb-2 font-medium">Time</th>
                    <th className="pb-2 font-medium">Source IP</th>
                    <th className="pb-2 font-medium">Method & Endpoint</th>
                    <th className="pb-2 font-medium">Latency</th>
                    <th className="pb-2 font-medium text-right">Result</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 font-mono text-[11px]">
                  {metrics.recent_gateway_logs.slice(0, 8).map((log: GatewayLog) => (
                    <tr key={log.id} className="hover:bg-slate-50 transition-colors">
                      <td className="py-2.5 text-slate-500">
                        {formatLocalTime(log.timestamp)}
                      </td>
                      <td className="py-2.5 text-slate-800 font-medium">{log.ip_address}</td>
                      <td className="py-2.5 max-w-[220px] truncate text-slate-700">
                        <span className="font-semibold text-[var(--accent-blue)] mr-1.5">{log.method}</span>
                        <span>{log.endpoint}</span>
                      </td>
                      <td className="py-2.5 text-slate-500">
                        {log.response_time_ms ? `${log.response_time_ms.toFixed(1)}ms` : "-"}
                      </td>
                      <td className="py-2.5 text-right">
                        <span
                          className={`rounded px-1.5 py-0.5 text-[10px] font-semibold border ${getLogBadge(
                            log.classification,
                            log.status_code
                          )}`}
                        >
                          {log.status_code} {log.classification.toUpperCase()}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Right Column: Monitored Client IPs & Active Blocks */}
        <div className="lg:col-span-5 space-y-4">
          <div className="rounded-lg border border-[var(--border)] bg-[var(--surface)] p-4">
            <div className="flex items-center justify-between border-b border-[var(--border)] pb-3">
              <div className="flex items-center gap-2">
                <ShieldAlert className="h-4 w-4 text-amber-600" />
                <h2 className="text-sm font-semibold text-slate-900">Monitored Client Threat Scores</h2>
              </div>
              <Link
                to="/security"
                className="flex items-center gap-1 text-[11px] font-medium text-[var(--accent-blue)] hover:underline"
              >
                Manage <ArrowUpRight className="h-3 w-3" />
              </Link>
            </div>

            {threats.length === 0 ? (
              <div className="py-8 text-center text-xs text-slate-500">
                <CheckCircle2 className="h-7 w-7 mx-auto mb-1 text-emerald-600" />
                <p className="font-medium text-slate-700">No Elevated Threat IPs</p>
                <p className="text-[11px] text-slate-500 mt-0.5">
                  All monitored client nodes have clean threat profiles.
                </p>
              </div>
            ) : (
              <div className="mt-2 divide-y divide-slate-100">
                {threats.slice(0, 5).map((threat) => (
                  <div key={threat.ip_address} className="flex items-center justify-between py-2.5 text-xs">
                    <div>
                      <span className="font-mono font-medium text-slate-900">{threat.ip_address}</span>
                      <p className="text-[11px] text-slate-500">
                        Score: {threat.current_score.toFixed(1)} / 100
                      </p>
                    </div>
                    <span
                      className={`rounded px-2 py-0.5 text-[10px] font-semibold border ${getThreatBadge(
                        threat.threat_level
                      )}`}
                    >
                      {threat.threat_level}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="rounded-lg border border-[var(--border)] bg-[var(--surface)] p-4">
            <div className="flex items-center justify-between border-b border-[var(--border)] pb-3">
              <div className="flex items-center gap-2">
                <ShieldBan className="h-4 w-4 text-red-600" />
                <h2 className="text-sm font-semibold text-slate-900">Active Perimeter Blocks</h2>
              </div>
              <span className="text-[10px] font-mono text-slate-500">
                {blocks.filter((b) => b.status === "blocked").length} ACTIVE
              </span>
            </div>

            {blocks.filter((b) => b.status === "blocked").length === 0 ? (
              <div className="py-6 text-center text-xs text-slate-500">
                <CheckCircle2 className="h-6 w-6 mx-auto mb-1 text-emerald-600" />
                <p className="font-medium text-slate-700">No Blocked IPs</p>
                <p className="text-[11px] text-slate-500 mt-0.5">
                  Threshold enforcement ready (≥ 50.0).
                </p>
              </div>
            ) : (
              <div className="mt-2 divide-y divide-slate-100">
                {blocks
                  .filter((b) => b.status === "blocked")
                  .slice(0, 4)
                  .map((block) => (
                    <div key={block.id} className="flex items-center justify-between py-2 text-xs">
                      <div>
                        <span className="font-mono font-semibold text-red-700 text-[11px]">
                          {block.ip_address}
                        </span>
                        <p className="text-[10px] text-slate-500 mt-0.5 line-clamp-1">
                          {block.reason || "Autonomous threshold"}
                        </p>
                      </div>
                      <span className="text-[10px] font-mono text-slate-500">
                        {block.blocked_at ? formatLocalTime(block.blocked_at) : "Recent"}
                      </span>
                    </div>
                  ))}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* MTD Dynamic Route Mappings Table */}
      <div className="rounded-lg border border-[var(--border)] bg-[var(--surface)] p-4">
        <div className="flex items-center justify-between border-b border-[var(--border)] pb-3">
          <div className="flex items-center gap-2">
            <RefreshCw className="h-4 w-4 text-emerald-600" />
            <div>
              <h2 className="text-sm font-semibold text-slate-900">
                Moving Target Defense (MTD) Dynamic Route Mappings
              </h2>
              <p className="text-[11px] text-slate-500">
                Dynamic SHA-256 aliases masking protected endpoints from external discovery.
              </p>
            </div>
          </div>
          <Link
            to="/security"
            className="flex items-center gap-1 text-[11px] font-medium text-[var(--accent-blue)] hover:underline"
          >
            MTD Console <ArrowUpRight className="h-3 w-3" />
          </Link>
        </div>

        {!mtdStatus || Object.keys(mtdStatus.active_routes).length === 0 ? (
          <div className="py-8 text-center text-xs text-slate-500">
            <AlertTriangle className="h-7 w-7 mx-auto mb-2 text-slate-300" />
            <p className="font-medium text-slate-700">No Dynamic Routes Active</p>
            <p className="text-[11px] text-slate-500 mt-1">
              MTD engine is idle or waiting for route registration.
            </p>
          </div>
        ) : (
          <div className="mt-3 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[var(--border)] text-slate-500 text-[11px]">
                  <th className="pb-2 font-medium">Internal Protected Target</th>
                  <th className="pb-2 font-medium">Active Dynamic Public Alias</th>
                  <th className="pb-2 font-medium text-right">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {Object.entries(mtdStatus.active_routes).map(([alias, real]) => (
                  <tr key={alias} className="hover:bg-slate-50">
                    <td className="py-2.5 font-mono text-slate-700">{real}</td>
                    <td className="py-2.5 font-mono font-medium text-[var(--accent-blue)]">{alias}</td>
                    <td className="py-2.5 text-right">
                      <span className="rounded bg-emerald-50 px-2 py-0.5 text-[10px] font-semibold text-emerald-700 border border-emerald-200">
                        ROUTING ACTIVE
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
