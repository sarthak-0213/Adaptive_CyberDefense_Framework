import type { ReactNode } from "react";

interface AnimatedCardProps {
  children: ReactNode;
  delay?: number;
  className?: string;
}

export function AnimatedCard({ children, className = "" }: AnimatedCardProps) {
  return <div className={className}>{children}</div>;
}
