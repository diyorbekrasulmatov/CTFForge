import { useEffect, useRef, useState, type FormEvent } from "react";
import { RotateCw, Save } from "lucide-react";
import { ApiClientError, api } from "../../api/client";
import type { SettingItem, User } from "../../types/api";
import { Badge, Button, Input, Panel, Skeleton } from "../../components/ui/Primitives";
import { SingleFlightOperationGuard } from "../challenges/challengeManagementState";
import { isRbacForbiddenError } from "../auth/sessionExpiryState";
import { ProviderCredentialSettings } from "./ProviderCredentialSettings";
import {
  executeSettingSaveFlow,
  extractSettingApiError,
} from "./settingsState";

export function SettingsView({
  user,
  onRbacForbidden,
}: {
  user: User;
  onRbacForbidden?: () => void;
}) {
  const mountedRef = useRef<boolean>(true);
  const saveGuardRef = useRef<SingleFlightOperationGuard>(new SingleFlightOperationGuard());
  const [items, setItems] = useState<SettingItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [keyInput, setKeyInput] = useState("");
  const [valueInput, setValueInput] = useState("");
  const [isSecret, setIsSecret] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function refresh(options?: { throwOnError?: boolean }) {
    setLoading(true);
    try {
      const res = await api.listSettings();
      if (!mountedRef.current) return;
      setItems(res.items);
      setError(null);
    } catch (err) {
      if (options?.throwOnError) {
        throw err;
      }
      if (mountedRef.current) {
        setError(err instanceof ApiClientError ? err.message : "Failed to load settings");
      }
    } finally {
      if (mountedRef.current) {
        setLoading(false);
      }
    }
  }

  useEffect(() => {
    mountedRef.current = true;
    const guard = saveGuardRef.current;
    void refresh();
    return () => {
      mountedRef.current = false;
      guard.reset();
    };
  }, []);

  async function handleSave(e: FormEvent) {
    e.preventDefault();
    await executeSettingSaveFlow({
      draft: {
        key: keyInput,
        value: valueInput,
        isSecret,
      },
      guard: saveGuardRef.current,
      upsertSettingApi: async (payload) => {
        try {
          return await api.upsertSetting(payload);
        } catch (err) {
          if (isRbacForbiddenError(err)) {
            onRbacForbidden?.();
          }
          throw err;
        }
      },
      refreshSettings: () => refresh({ throwOnError: true }),
      onSavingChange: setSaving,
      onStatusChange: setStatusMsg,
      onErrorChange: (msg) => setError(msg ? extractSettingApiError({ message: msg }, msg) : null),
      onDraftReset: () => {
        setKeyInput("");
        setValueInput("");
        setIsSecret(false);
      },
    });
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-slate-100">Settings</h1>
        <p className="text-xs text-slate-400">
          Secret settings are encrypted via MultiFernet and never returned through read APIs.
        </p>
      </div>

      {user.role === "admin" ? (
        <Panel className="p-5">
          <h2 className="mb-3 text-sm font-semibold text-slate-200">Upsert Setting</h2>
          <form onSubmit={handleSave} noValidate className="grid grid-cols-1 gap-3 md:grid-cols-4">
            <Input
              placeholder="setting_key"
              value={keyInput}
              disabled={saving}
              onChange={(e) => {
                setKeyInput(e.target.value);
                if (error) setError(null);
              }}
              required
            />
            <Input
              placeholder={isSecret ? "Secret value *" : "Value"}
              type={isSecret ? "password" : "text"}
              value={valueInput}
              disabled={saving}
              onChange={(e) => {
                setValueInput(e.target.value);
                if (error) setError(null);
              }}
              required={isSecret}
            />
            <label className="flex items-center gap-2 rounded-md border border-slate-800 bg-[#06090E] px-3 py-2 text-xs text-slate-300">
              <input
                type="checkbox"
                checked={isSecret}
                disabled={saving}
                onChange={(e) => {
                  setIsSecret(e.target.checked);
                  if (error) setError(null);
                }}
                className="accent-cyan-400"
              />
              Encrypt as secret
            </label>
            <Button type="submit" variant="primary" disabled={saving}>
              <Save className="h-3.5 w-3.5" />
              {saving ? "Saving..." : "Save Setting"}
            </Button>
          </form>
          {statusMsg ? (
            <p role="status" className="mt-2 text-xs text-emerald-300">
              {statusMsg}
            </p>
          ) : null}
        </Panel>
      ) : null}

      {user.is_active && user.role === "admin" ? (
        <ProviderCredentialSettings key={user.id} actorId={user.id} onRbacForbidden={onRbacForbidden} />
      ) : null}

      {error ? (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-rose-500/30 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-200"
        >
          <span>{error}</span>
          <Button
            variant="secondary"
            disabled={loading || saving}
            onClick={() => void refresh()}
            className="px-3 py-1 text-xs"
          >
            <RotateCw className="h-3.5 w-3.5" />
            Retry
          </Button>
        </div>
      ) : null}

      <Panel className="overflow-hidden">
        <div className="border-b border-slate-800 px-5 py-3 text-sm font-semibold text-slate-200">
          Non-Secret Configuration ({items.length})
        </div>
        {loading ? (
          <div className="p-5">
            <Skeleton className="h-8 w-full" />
          </div>
        ) : items.length === 0 && !error ? (
          <div className="p-6 text-xs text-slate-500">No non-secret settings stored yet.</div>
        ) : items.length === 0 ? (
          <div className="p-6 text-xs text-rose-300/80">Settings could not be loaded. Use Retry above.</div>
        ) : (
          <div className="divide-y divide-slate-800/70">
            {items.map((item) => (
              <div key={item.key} className="flex items-center justify-between px-5 py-3 text-xs">
                <span className="font-mono text-cyan-300">{item.key}</span>
                <div className="flex items-center gap-3">
                  <span className="font-mono text-slate-300">{JSON.stringify(item.value)}</span>
                  <Badge tone="neutral">public</Badge>
                </div>
              </div>
            ))}
          </div>
        )}
      </Panel>
    </div>
  );
}
