import { describe, it, expect, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import Dashboard from "../pages/Dashboard";
import * as mtdApi from "../api/mtd";
import * as secApi from "../api/securityAnalytics";
import * as alertsApi from "../api/alerts";
import * as assessmentApi from "../api/securityAssessment";

vi.mock("../api/mtd");
vi.mock("../api/securityAnalytics");
vi.mock("../api/alerts");
vi.mock("../api/securityAssessment");

describe("Dashboard Rendering & API Connectivity", () => {
  it("renders dashboard KPIs and telemetry from backend APIs", async () => {
    vi.mocked(mtdApi.getMTDStatus).mockResolvedValue({
      mtd_enabled: true,
      current_seed: "seed-abc",
      active_routes: { "/api/v1/d/a1b2c3": "/api/v1/auth/me" },
      decoy_paths: ["/api/v1/admin/debug"],
      rotation_interval_seconds: 60,
      last_rotation: new Date().toISOString(),
      next_rotation_in_seconds: 45,
      rotation_history: [],
    });

    vi.mocked(secApi.getSecurityMetrics).mockResolvedValue({
      active_blocks: 1,
      critical_threats: 1,
      honeypot_hits_24h: 3,
      failed_logins_24h: 2,
      average_threat_score: 42.5,
      top_offending_ips: [],
      total_gateway_requests: 120,
      successful_requests: 110,
      failed_requests: 10,
      suspicious_requests: 4,
      threat_events_recorded: 5,
      requests_blocked: 1,
      current_system_risk_level: "HIGH",
      current_highest_risk_score: 85.0,
      mtd_rotations_count: 6,
      avg_gateway_latency_ms: 12.4,
      recent_gateway_logs: [],
    });

    vi.mocked(secApi.getThreats).mockResolvedValue([
      {
        ip_address: "192.168.1.55",
        current_score: 85,
        threat_level: "CRITICAL",
        last_updated: new Date().toISOString(),
        active_block_id: 1,
      },
    ]);

    vi.mocked(secApi.getBlocks).mockResolvedValue([]);
    vi.mocked(alertsApi.getAlerts).mockResolvedValue([
      {
        id: "1",
        title: "Honeypot Triggered",
        timestamp: "2026-12-05 12:00:00",
        rawTimestamp: 1700000000,
        severity: "critical",
        status: "active",
        description: "Decoy path accessed",
      },
    ]);
    vi.mocked(assessmentApi.getLatestAssessment).mockResolvedValue(null as never);

    render(
      <MemoryRouter>
        <Dashboard />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText(/Adaptive Cyber Defense Command/i)).toBeInTheDocument();
      expect(screen.getByText(/192\.168\.1\.55/)).toBeInTheDocument();
      expect(screen.getByText(/\/api\/v1\/d\/a1b2c3/)).toBeInTheDocument();
      expect(screen.getByText(/Honeypot Triggered/i)).toBeInTheDocument();
    });
  });

  it("displays an error banner with retry button when backend is unreachable", async () => {
    vi.mocked(mtdApi.getMTDStatus).mockRejectedValue(new Error("Network Error"));
    vi.mocked(secApi.getSecurityMetrics).mockRejectedValue(new Error("Network Error"));
    vi.mocked(secApi.getThreats).mockResolvedValue([]);
    vi.mocked(secApi.getBlocks).mockResolvedValue([]);
    vi.mocked(alertsApi.getAlerts).mockResolvedValue([]);
    vi.mocked(assessmentApi.getLatestAssessment).mockRejectedValue(new Error("Network Error"));

    render(
      <MemoryRouter>
        <Dashboard />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent(/Backend API Disconnected/i);
      expect(screen.getByRole("button", { name: /Retry Connection/i })).toBeInTheDocument();
    });
  });
});
