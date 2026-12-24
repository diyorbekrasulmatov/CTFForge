import { useState, type FormEvent } from "react";
import { AlertTriangle, Lock, ShieldAlert } from "lucide-react";
import { ApiClientError, api } from "../../api/client";
import type { User } from "../../types/api";
import { Button, Input, Panel } from "../../components/ui/Primitives";

export function LoginView({
  onSuccess,
  sessionNotice = null,
  onClearSessionNotice,
}: {
  onSuccess: (user: User) => void;
  sessionNotice?: string | null;
  onClearSessionNotice?: () => void;
}) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await api.login(username.trim(), password);
      onClearSessionNotice?.();
      onSuccess(res.user);
    } catch (err) {
      if (err instanceof ApiClientError) {
        setError(err.message);
      } else {
        setError("Authentication request failed");
      }
    } finally {
      setLoading(false);
    }
  }

  return (
    <div
      className="flex min-h-screen items-center justify-center px-4"
      style={{ background: "var(--surface-canvas)", color: "var(--ink-primary)" }}
    >
      <Panel className="w-full max-w-md p-6 sm:p-7">
        <div className="mb-6 flex items-center gap-3.5">
          <div
            className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg border"
            style={{
              borderColor: "var(--border-default)",
              background: "var(--surface-elevated)",
              color: "var(--accent-secondary)",
            }}
          >
            <Lock className="h-4.5 w-4.5" />
          </div>
          <div>
            <h1 className="text-base font-semibold tracking-tight" style={{ color: "var(--ink-primary)" }}>
              CTFForge Security Workbench
            </h1>
            <p className="text-xs" style={{ color: "var(--ink-muted)" }}>
              Session cookie &amp; CSRF protected local access.
            </p>
          </div>
        </div>

        {sessionNotice ? (
          <div
            role="alert"
            className="ui-alert ui-alert-warn mb-4 flex items-start gap-2 px-3 py-2.5 text-xs"
          >
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
            <span>{sessionNotice}</span>
          </div>
        ) : null}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label
              htmlFor="login-username"
              className="mb-1.5 block text-xs font-medium"
              style={{ color: "var(--ink-secondary)" }}
            >
              Username
            </label>
            <Input
              id="login-username"
              autoComplete="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="admin"
              required
            />
          </div>
          <div>
            <label
              htmlFor="login-password"
              className="mb-1.5 block text-xs font-medium"
              style={{ color: "var(--ink-secondary)" }}
            >
              Password
            </label>
            <Input
              id="login-password"
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="••••••••••••"
              required
            />
          </div>

          {error ? (
            <div
              role="alert"
              className="ui-alert ui-alert-danger flex items-center gap-2 px-3 py-2 text-xs"
            >
              <ShieldAlert className="h-4 w-4 shrink-0" />
              <span>{error}</span>
            </div>
          ) : null}

          <Button type="submit" variant="primary" disabled={loading} className="w-full py-2">
            {loading ? "Verifying Argon2id credentials..." : "Authenticate"}
          </Button>
        </form>
      </Panel>
    </div>
  );
}
