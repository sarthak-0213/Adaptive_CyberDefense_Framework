import type { ReactNode } from "react";

type CardTone = "default" | "blue" | "lavender" | "sage" | "amber" | "rose";

interface StatCardProps {
  title: string;
  value: string | number;
  subtitle?: string;
  icon: ReactNode;
  trend?: string;
  trendPositive?: boolean;
  delay?: number;
  tone?: CardTone;
}

const TONE_STYLES: Record<CardTone, { card: string; icon: string }> = {
  default: {
    card: "bg-[var(--surface)] border-[var(--border)] hover:border-[var(--border-strong)]",
    icon: "bg-[var(--surface-elevated)] border-[var(--border)] text-[#4E5D78]",
  },
  blue: {
    card: "bg-[var(--surface-blue)] border-[#C9DAF5] hover:border-[#AEC8F0]",
    icon: "bg-[#DCE7FA] border-[#BFD3F5] text-[#2B54A3]",
  },
  lavender: {
    card: "bg-[var(--surface-lavender)] border-[#D6CFF0] hover:border-[#C2B8E8]",
    icon: "bg-[#E2DCF6] border-[#CCC3EE] text-[#5B52B8]",
  },
  sage: {
    card: "bg-[var(--surface-sage)] border-[#C4DDD3] hover:border-[#AAD0C2]",
    icon: "bg-[#D7E8E1] border-[#B6D7CA] text-[#236B4D]",
  },
  amber: {
    card: "bg-[var(--surface-amber)] border-[#EAD7BB] hover:border-[#DEC299]",
    icon: "bg-[#F5E6CF] border-[#E7CCA4] text-[#B86A1B]",
  },
  rose: {
    card: "bg-[var(--surface-rose)] border-[#F0C8CE] hover:border-[#E5B0B8]",
    icon: "bg-[#F7DADF] border-[#EBBAC2] text-[#B92B36]",
  },
};

export default function StatCard({
  title,
  value,
  subtitle,
  icon,
  trend,
  trendPositive = true,
  tone = "default",
}: StatCardProps) {
  const styles = TONE_STYLES[tone];

  return (
    <div
      className={`rounded-xl border p-4.5 shadow-[var(--shadow-card)] transition-all hover:shadow-[var(--shadow-card-hover)] flex flex-col justify-between min-h-[116px] h-full ${styles.card}`}
    >
      <div className="flex items-start justify-between gap-3 min-w-0">
        <div className="min-w-0 flex-1">
          <p className="text-[11px] font-semibold uppercase tracking-wider text-[var(--text-secondary)] truncate">
            {title}
          </p>

          <div className="mt-1.5 flex flex-wrap items-baseline gap-2 min-w-0">
            <h2 className="text-2xl font-semibold text-[var(--brand-navy)] tracking-tight tabular-nums">
              {value}
            </h2>
            {trend && (
              <span
                className={`inline-flex shrink-0 items-center rounded-md px-1.5 py-0.5 text-[10px] font-semibold leading-tight whitespace-nowrap border ${
                  trendPositive
                    ? "bg-[#E3F1EB] text-[#236B4D] border-[#B6D7CA]"
                    : "bg-[#FBE5E7] text-[#B92B36] border-[#F2B8BE]"
                }`}
              >
                {trend}
              </span>
            )}
          </div>

          {subtitle && (
            <p className="mt-1.5 text-xs text-[var(--text-secondary)] break-words">
              {subtitle}
            </p>
          )}
        </div>

        <div className={`shrink-0 flex h-9 w-9 items-center justify-center rounded-lg border ${styles.icon}`}>
          {icon}
        </div>
      </div>
    </div>
  );
}
