# Adaptive Cyber Defense Framework (ACDF)
## Presentation Slide Deck Content (Frontend & Integration)

---

### Slide 1: Project Introduction
- **Title:** Adaptive Cyber Defense Framework (ACDF)
- **Subtitle:** Proactive Threat Mitigation using Moving Target Defense (MTD) & Real-Time SOC Analytics
- **Role Focus (Person 2):** Frontend Development, Backend API Integration, Security Visualization & Testing
- **Goal:** Provide security analysts and administrators with a unified, responsive pastel light-themed SOC dashboard to monitor threats, triage alerts, and control dynamic MTD defenses.

---

### Slide 2: Problem Statement
- **Static Attack Surfaces:** Traditional web and API servers expose fixed, predictable endpoints (`/api/v1/auth/me`, `/admin`), giving attackers unlimited time to scan and exploit them.
- **Delayed Visibility:** Security teams often lack real-time visibility into gateway anomalies, honeypot triggers, and escalating IP risk scores.
- **Fragmented Operations:** Disconnected authentication, alerting, and defense controls slow down incident response.

---

### Slide 3: Proposed Solution
- **Moving Target Defense (MTD):** Dynamically rotates sensitive API route aliases at configurable intervals and deploys honeypot decoy traps to detect reconnaissance.
- **Adaptive Risk Engine:** Correlates gateway requests, failed logins, and honeypot hits into real-time IP risk scores and automated perimeter blocks.
- **Unified Pastel Light SOC Frontend:** A React + TypeScript dashboard connected to FastAPI that visualizes threat trends, manages alerts, and allows one-click MTD route rotation.

---

### Slide 4: System Architecture
- **Client Layer (React + TypeScript + Vite):**
  - Role-based SOC Dashboard, Threat Monitoring, Analytics Charts, Alert Triage, Security Assessment, Reports, Settings, and Auth UI (public registration with email/password enforcing standard `user` role).
  - Centralized Axios client with JWT Bearer injection, timeout handling, and automatic refresh token rotation.
- **API & Defense Layer (Python FastAPI):**
  - MTD Middleware (dynamic path translation + honeypot trap interception).
  - Global IP Threat Blocker Middleware.
  - REST APIs (`/api/v1/auth/*`, `/api/v1/mtd/*`, `/api/v1/security/*`, `/api/v1/alerts/*`, `/api/v1/reports/*`, `/api/v1/security-assessment/*`, `/api/v1/settings/*`).
- **Persistence Layer:**
  - SQLite (local development) / PostgreSQL (production) via SQLAlchemy + Alembic.

---

### Slide 5: Technology Stack
- **Frontend:** React 19, TypeScript, Vite 8, Tailwind CSS v4, Zustand (auth state), Axios, React Router v7, Recharts (data visualization), Lucide React (icons), Sonner (toasts).
- **Testing:** Vitest, React Testing Library, `@testing-library/user-event`, jsdom.
- **Backend (Team Integration):** Python FastAPI, SQLAlchemy, JWT (`PyJWT`), SlowAPI rate limiting.

---

### Slide 6: Dashboard Features
- **Pastel Light SOC Design:** Clean light surfaces (`#E9EDF3` background, `#F8F9FC` cards, `#E4EAF4` sidebar) with soft pastel accents (blue `#EAF1FB`, lavender `#EEEAF8`, sage `#E8F1EE`, amber `#FAF3E8`, rose `#FBEFEF`), brand navy typography (`#1B2B48`), and semantic status colors (`#3B6FD8` blue, `#D1434B` danger, `#D4832A` warning, `#2E8B63` success).
- **Live KPI Cards:** Monitored Client Nodes, Active Threats, Critical & Active Alerts, MTD Protected Routes.
- **System Security Strip:** System Risk Level, Active IP Blocks, Peak Risk Score, 24h Honeypot Hits, Avg Gateway Latency.
- **Telemetry Tables & Charts:** Threat Severity Distribution, Recent Gateway Risk/Latency, Security Assessment summary, Recent Alerts, and Active MTD Route Mappings.
- **Resilient States:** Clear loading indicators, empty states, and a Backend Disconnected retry banner.

---

### Slide 7: Threat Monitoring
- **Monitored Client Nodes Table:** Displays tracked client IPs, block/monitored status, risk score (0–100), severity badge, MTD protection status, and last activity timestamps.
- **Honeypot Intrusion Telemetry:** Lists decoy paths triggered, attacker IP, User-Agent, and timestamp.
- **Manual Refresh & Polling:** Supports both periodic polling and on-demand refresh without faking real-time events.
- **Transparent Dependency Tracking:** Explicitly documents that hardware/camera inventory (`/api/v1/devices`) is a pending backend endpoint, using live `/api/v1/security/threats` and `/api/v1/security/gateway-logs` in the interim.

---

### Slide 8: Security Analytics
- **Interactive Recharts Visualizations (Driven by Real API Data):**
  1. **Security Events & Threats Over Time** (`AreaChart` comparing total vs. suspicious/blocked gateway requests).
  2. **Threat Severity Distribution** (`PieChart` + breakdown counts for Critical, High, Medium, Low).
  3. **Top Client IP Risk Scores** (`BarChart` highlighting highest-risk IPs).
  4. **MTD Rotation & Honeypot Activity** (`BarChart` summarizing active routes, rotation history, decoy traps, and 24h hits).
- **Admin Controls:** Score recalculation (`POST /api/v1/security/recalculate`) and manual IP block/unblock actions.

---

### Slide 9: Moving Target Defense (MTD) Integration
- **Dynamic Route Resolution (`resolveDynamicRoute`):**
  - Before calling protected endpoints like `/api/v1/auth/me` or `/api/v1/auth/logout`, the frontend queries `GET /api/v1/mtd/status` to look up the active randomized alias.
- **MTD Command Console (`/security`):**
  - Displays MTD enabled status, current seed, rotation interval, countdown to next rotation, active dynamic route mappings, decoy traps, and rotation history.
  - **Manual Rotation:** Admin users can trigger immediate address-space shuffling via `POST /api/v1/mtd/rotate`.

---

### Slide 10: Testing & Verification
- **Automated Frontend Test Suite (Vitest + React Testing Library):**
  - **App Startup & Routing:** Unauthenticated redirect to `/login`, `/register` rendering.
  - **Authentication:** Empty field & email validation, password length/mismatch checks, password visibility toggle, token storage.
  - **Dashboard:** Telemetry rendering + backend disconnected error/retry state.
  - **Alerts:** Severity filtering and `PUT /api/v1/alerts/{id}/resolve`.
  - **MTD & Analytics:** `GET /api/v1/mtd/status`, `POST /api/v1/mtd/rotate`, and Recharts analytics rendering.
- **Build Verification:** `tsc -b && vite build` and `npm test` pass with zero errors.

---

### Slide 11: Future Scope
- **Dedicated IoT / Camera Device Registry:** Integrate `/api/v1/devices` backend endpoints for per-camera health and video stream status.
- **Persistent Alert Read/Unread State:** Add `is_read` field in backend `AlertResponse` for cross-device triage synchronization.
- **WebSocket / SSE Streaming:** Upgrade from HTTP polling to push-based WebSocket telemetry for sub-second SOC updates.
- **Code Splitting & Performance:** Split heavy vendor chunks (`recharts`, `three`) via dynamic `import()` for faster initial page loads.
