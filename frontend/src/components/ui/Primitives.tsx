import type { ButtonHTMLAttributes, InputHTMLAttributes, ReactNode } from "react";

export function Panel({
  children,
  className = "",
}: {
  children: ReactNode;
  className?: string;
}) {
  return <div className={`ui-panel work-panel ${className}`}>{children}</div>;
}

export function RaisedPanel({
  children,
  className = "",
}: {
  children: ReactNode;
  className?: string;
}) {
  return (
    <div className={`ui-panel ui-panel-raised work-panel work-panel-raised ${className}`}>
      {children}
    </div>
  );
}

type BadgeTone = "neutral" | "cyan" | "violet" | "success" | "warn" | "danger";

const TONE_MAP: Record<BadgeTone, string> = {
  neutral: "ui-badge-neutral",
  cyan: "ui-badge-cyan",
  violet: "ui-badge-violet",
  success: "ui-badge-success",
  warn: "ui-badge-warn",
  danger: "ui-badge-danger",
};

export function Badge({
  children,
  tone = "neutral",
  className = "",
}: {
  children: ReactNode;
  tone?: BadgeTone;
  className?: string;
}) {
  return <span className={`ui-badge work-badge ${TONE_MAP[tone]} ${className}`}>{children}</span>;
}

type ButtonVariant = "primary" | "secondary" | "ghost" | "danger";

const BTN_MAP: Record<ButtonVariant, string> = {
  primary: "ui-btn-primary",
  secondary: "ui-btn-secondary",
  ghost: "ui-btn-ghost",
  danger: "ui-btn-danger",
};

export function Button({
  variant = "secondary",
  className = "",
  children,
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: ButtonVariant }) {
  return (
    <button {...props} className={`ui-btn work-button ${BTN_MAP[variant]} ${className}`}>
      {children}
    </button>
  );
}

export function Input({
  className = "",
  ...props
}: InputHTMLAttributes<HTMLInputElement>) {
  return <input {...props} className={`ui-input work-input ${className}`} />;
}

export function EmptyState({
  icon,
  title,
  description,
  action,
}: {
  icon: ReactNode;
  title: string;
  description: string;
  action?: ReactNode;
}) {
  return (
    <div className="ui-empty work-empty">
      <div className="ui-empty-icon">{icon}</div>
      <h3 className="text-sm font-semibold" style={{ color: "var(--ink-primary)" }}>
        {title}
      </h3>
      <p className="mt-1 max-w-md text-xs leading-relaxed" style={{ color: "var(--ink-secondary)" }}>
        {description}
      </p>
      {action ? <div className="mt-4">{action}</div> : null}
    </div>
  );
}

export function Skeleton({ className = "h-4 w-full" }: { className?: string }) {
  return <div className={`ui-skeleton ${className}`} />;
}
