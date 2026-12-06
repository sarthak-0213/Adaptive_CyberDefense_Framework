# Adaptive Cyber Defense Framework (ACDF) — Frontend

The **Adaptive Cyber Defense Framework (ACDF)** frontend is a React + TypeScript + Vite Security Operations Center (SOC) dashboard that integrates with the FastAPI backend to monitor threats, visualize security analytics, manage alerts, and control Moving Target Defense (MTD) route rotation.

---

## 1. Installation & Setup

### Prerequisites
- **Node.js 18+** (or 20+)
- **npm**
- Running **ACDF FastAPI Backend** on `http://127.0.0.1:8000` (see root [README.md](../README.md))

### Local Development
```bash
cd frontend
npm install
cp .env.example .env.local
npm run dev
```
Open **http://localhost:5173** in your browser.

---

## 2. Environment Variables

Configure variables in `frontend/.env.local` (see [`.env.example`](./.env.example)):

| Variable | Default | Description |
| :--- | :--- | :--- |
| `VITE_API_URL` | `""` (set `http://127.0.0.1:8000` locally) | Base URL of the FastAPI backend. Leave empty when served behind Nginx reverse proxy in Docker. |
| `VITE_POLL_INTERVAL_MS` | `8000` | Telemetry polling interval in milliseconds for dashboard updates. |

> **Security Note:** Never commit `.env` or `.env.local` files containing secrets. Passwords are never stored in `localStorage`; only JWT `access_token`, `refresh_token`, and basic user profile metadata (`id`, `email`, `role`) are persisted in `authStore.ts`.

---

## 3. Frontend–Backend Integration

- **HTTP Client:** Centralized Axios instance in `src/api/client.ts` with:
  - `baseURL` from `import.meta.env.VITE_API_URL`
  - `15000ms` request timeout
  - Automatic JWT `Authorization: Bearer <token>` header injection
  - Automatic `401` token refresh via `POST /api/v1/auth/refresh`
  - Normalized error parsing (`getApiErrorMessage`) for network failures, timeouts, and FastAPI `detail` errors
- **CORS:** The FastAPI backend (`backend/app/main.py`) configures `CORSMiddleware` using `BACKEND_CORS_ORIGINS`. Ensure `http://localhost:5173` (or `*` in development) is allowed.
- **MTD Dynamic Route Resolution:** Protected auth endpoints (`/api/v1/auth/me`, `/api/v1/auth/logout`) are resolved dynamically via `GET /api/v1/mtd/status` (`resolveDynamicRoute` in `src/api/auth.ts`).

---

## 4. API Integration Reference

All endpoints below are verified against `backend/app/routers/`:

| Module | Endpoint | Method | Purpose |
| :--- | :--- | :--- | :--- |
| Auth | `/api/v1/auth/login` | `POST` | Authenticate & obtain JWT access/refresh tokens |
| Auth | `/api/v1/auth/register` | `POST` | Register a new user (`email`, `password`, `role`) |
| Auth | `/api/v1/auth/refresh` | `POST` | Refresh expired access token |
| Auth | `/api/v1/auth/me` *(MTD dynamic)* | `GET` | Fetch current authenticated user profile |
| Auth | `/api/v1/auth/logout` *(MTD dynamic)* | `POST` | Blacklist access & refresh tokens |
| MTD | `/api/v1/mtd/status` | `GET` | Fetch MTD status, active dynamic routes, decoys, history |
| MTD | `/api/v1/mtd/rotate` | `POST` | Manually trigger MTD route rotation (admin) |
| MTD | `/api/v1/mtd/honeypot/logs` | `GET` | Fetch honeypot decoy trigger telemetry |
| Analytics | `/api/v1/security/metrics` | `GET` | Aggregated KPIs, system risk level, gateway logs |
| Analytics | `/api/v1/security/threats` | `GET` | Tracked client IP risk scores |
| Analytics | `/api/v1/security/blocks` | `GET` | IP blocklist history |
| Analytics | `/api/v1/security/gateway-logs` | `GET` | Raw gateway request telemetry |
| Analytics | `/api/v1/security/recalculate` | `POST` | Recalculate risk scores (admin) |
| Analytics | `/api/v1/security/blocks/{ip}/block` | `POST` | Manually block IP (admin) |
| Analytics | `/api/v1/security/blocks/{ip}/unblock` | `POST` | Manually unblock IP (admin) |
| Alerts | `/api/v1/alerts` | `GET` | List security alerts |
| Alerts | `/api/v1/alerts/{id}/resolve` | `PUT` | Acknowledge (`investigating`) or resolve (`resolved`) alert |
| Notifications | `/api/v1/notifications/config` | `GET` | View email/Slack dispatch configuration (admin) |
| Notifications | `/api/v1/notifications/logs` | `GET` | View notification dispatch logs (admin) |
| Audit | `/api/v1/audit/logs` | `GET` | Paginated admin audit logs |
| Assessment | `/api/v1/security-assessment/*` | `GET`/`POST` | Run and view security posture assessments |
| Reports | `/api/v1/reports/*` | `GET`/`POST` | Generate and export compliance/incident reports |
| Settings | `/api/v1/settings` | `GET`/`PUT` | Read and update system/MTD/notification preferences |

### Known Missing Backend Dependencies
1. **Dedicated Hardware/Camera Device Inventory (`/api/v1/devices` or `/api/v1/cameras`):** Not implemented in the backend. The Dashboard and Threat Monitoring pages use real client IP threat scores (`/api/v1/security/threats`) and gateway logs (`/api/v1/security/gateway-logs`) to represent monitored nodes, and clearly note this dependency in the UI.
2. **Persistent Alert Read/Unread State (`is_read`):** `AlertResponse` only persists `status` (`active`, `investigating`, `resolved`). Unread/read state is tracked per browser session in the UI, while Acknowledge (`investigating`) and Resolve (`resolved`) persist to the backend.

---

## 5. Frontend Modules

- `src/pages/Login.tsx` & `src/pages/Register.tsx` — Dark SOC authentication screens with client-side validation, password visibility toggles, role selection, and API error feedback.
- `src/pages/Dashboard.tsx` — Main SOC command overview: KPI cards, system risk status, Threat Severity Distribution chart, Recent Gateway Risk/Latency chart, Security Assessment summary, Recent Alerts, Gateway Event Stream, Monitored Client Nodes, Active Blocks, and MTD Dynamic Route Mappings.
- `src/pages/Security.tsx` — Threat Monitoring & MTD Command: Monitored client node telemetry, MTD status KPIs, manual route rotation (`POST /api/v1/mtd/rotate`), active dynamic route registry, decoy trap list, rotation history, and honeypot intrusion logs.
- `src/pages/ThreatAnalytics.tsx` — Security Analytics Visualization (Recharts): Security Events Over Time (`AreaChart`), Threat Severity Distribution (`PieChart`), Top Client IP Risk Scores (`BarChart`), MTD & Honeypot Activity (`BarChart`), plus IP threat/block management and admin logs.
- `src/pages/Alerts.tsx` — Alert triage console with search, severity/status filters, Acknowledge (`investigating`) and Resolve (`resolved`) actions, session read indicators, and notification dispatch status.
- `src/pages/SecurityAssessment.tsx`, `src/pages/Reports.tsx`, `src/pages/Settings.tsx` — Assessment runner, compliance report generator/exporter, and system configuration.
- `src/layouts/DashboardLayout.tsx` — Responsive dark SOC sidebar navigation, mobile drawer, command palette (`Ctrl+K`), and active alerts badge.

---

## 6. Testing

Frontend unit and integration tests use **Vitest** + **React Testing Library** + **jsdom**.

```bash
cd frontend

# Run all tests once
npm test

# Watch mode during development
npm run test:watch

# TypeScript check + production build
npm run build

# ESLint check
npm run lint
```

Test suites in `src/test/`:
- `App.test.tsx` — Startup routing & protected route redirects
- `Auth.test.tsx` — Login/Registration validation, password toggle, token storage
- `Dashboard.test.tsx` — KPI/telemetry rendering and backend disconnected error/retry state
- `Alerts.test.tsx` — Alert rendering, severity filtering, and resolve API action
- `SecurityAndAnalytics.test.tsx` — MTD status display, `POST /api/v1/mtd/rotate`, and Recharts analytics rendering

---

## 7. Screenshots (Capture Checklist for Evaluation)

Run the backend and frontend (`npm run dev`), then capture screenshots from `http://localhost:5173`:
1. `login-register.png` — Login (`/login`) and Registration (`/register`) screens
2. `dashboard-overview.png` — Main SOC Dashboard (`/`)
3. `threat-monitoring-mtd.png` — Threat Monitoring & MTD Command (`/security`)
4. `security-analytics-charts.png` — Security Analytics Visualizations (`/threats`)
5. `alerts-triage.png` — Alerts & Notifications Console (`/alerts`)
