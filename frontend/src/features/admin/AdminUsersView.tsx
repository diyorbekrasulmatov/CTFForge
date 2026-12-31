import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { AlertTriangle, RotateCw, UserPlus, Users } from "lucide-react";
import { ApiClientError, api } from "../../api/client";
import type { User } from "../../types/api";
import { Badge, Button, EmptyState, Input, Panel, Skeleton } from "../../components/ui/Primitives";
import { isRbacForbiddenError } from "../auth/sessionExpiryState";
import {
  ADMIN_USERS_PAGE_SIZE,
  computeUsersPageSummary,
  toUsersListQueryParams,
  validateAdminUserDraft,
} from "./adminUsersState";

export function AdminUsersView({
  onRbacForbidden,
}: {
  onRbacForbidden?: () => void;
} = {}) {
  const [users, setUsers] = useState<User[]>([]);
  const [totalUsers, setTotalUsers] = useState(0);
  const [pageIndex, setPageIndex] = useState(0);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [createError, setCreateError] = useState<string | null>(null);

  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<"member" | "admin">("member");
  const [submitting, setSubmitting] = useState(false);

  const requestSeqRef = useRef(0);
  const mountedRef = useRef(true);

  const refresh = useCallback(
    async (targetPage: number) => {
      const reqId = ++requestSeqRef.current;
      setLoading(true);
      setLoadError(null);
      try {
        const res = await api.listUsers(toUsersListQueryParams(targetPage, ADMIN_USERS_PAGE_SIZE));
        if (!mountedRef.current || reqId !== requestSeqRef.current) {
          return;
        }
        setUsers(res.items);
        setTotalUsers(res.meta.total);
      } catch (err) {
        if (!mountedRef.current || reqId !== requestSeqRef.current) {
          return;
        }
        if (isRbacForbiddenError(err)) {
          onRbacForbidden?.();
        }
        setLoadError(err instanceof ApiClientError ? err.message : "Failed to load users");
      } finally {
        if (mountedRef.current && reqId === requestSeqRef.current) {
          setLoading(false);
        }
      }
    },
    [onRbacForbidden],
  );

  useEffect(() => {
    mountedRef.current = true;
    void refresh(pageIndex);
    return () => {
      mountedRef.current = false;
      requestSeqRef.current += 1;
    };
  }, [pageIndex, refresh]);

  async function handleCreate(e: FormEvent) {
    e.preventDefault();
    if (submitting) {
      return;
    }
    const validated = validateAdminUserDraft({ username, email, password, role });
    if (!validated.ok) {
      setCreateError(validated.error);
      return;
    }

    setSubmitting(true);
    setCreateError(null);
    try {
      await api.createUser(validated.payload);
      if (!mountedRef.current) {
        return;
      }
      setUsername("");
      setEmail("");
      setPassword("");
      setPageIndex(0);
      await refresh(0);
    } catch (err) {
      if (!mountedRef.current) {
        return;
      }
      if (isRbacForbiddenError(err)) {
        onRbacForbidden?.();
      }
      setCreateError(err instanceof ApiClientError ? err.message : "Failed to create user");
    } finally {
      if (mountedRef.current) {
        setSubmitting(false);
      }
    }
  }

  const pageSummary = computeUsersPageSummary(
    totalUsers,
    users.length,
    pageIndex,
    ADMIN_USERS_PAGE_SIZE,
  );

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">User Management</h1>
          <p className="text-xs text-slate-400">
            Public registration is disabled. Only administrators may provision new operator
            accounts.
          </p>
        </div>
        <Button
          type="button"
          variant="secondary"
          disabled={loading}
          onClick={() => void refresh(pageIndex)}
          className="text-xs"
        >
          <RotateCw className="h-3.5 w-3.5" />
          {loading ? "Refreshing..." : "Refresh"}
        </Button>
      </div>

      <Panel className="p-5">
        <h2 className="mb-3 flex items-center gap-2 text-sm font-semibold text-slate-200">
          <UserPlus className="h-4 w-4 text-cyan-400" />
          Provision New Account
        </h2>
        <form onSubmit={handleCreate} noValidate className="grid grid-cols-1 gap-3 md:grid-cols-5">
          <Input
            placeholder="Username"
            value={username}
            disabled={submitting}
            onChange={(e) => {
              setUsername(e.target.value);
              if (createError) setCreateError(null);
            }}
            required
          />
          <Input
            placeholder="Email (optional)"
            type="email"
            value={email}
            disabled={submitting}
            onChange={(e) => {
              setEmail(e.target.value);
              if (createError) setCreateError(null);
            }}
          />
          <Input
            placeholder="Password (min 8 chars)"
            type="password"
            value={password}
            disabled={submitting}
            onChange={(e) => {
              setPassword(e.target.value);
              if (createError) setCreateError(null);
            }}
            required
            minLength={8}
          />
          <select
            aria-label="Role"
            value={role}
            disabled={submitting}
            onChange={(e) => setRole(e.target.value as "member" | "admin")}
            className="rounded-md border border-slate-700/80 bg-[#06090E] px-3 py-2 text-sm text-slate-100 focus:border-cyan-400/70 focus:outline-none disabled:cursor-not-allowed disabled:opacity-60"
          >
            <option value="member">member</option>
            <option value="admin">admin</option>
          </select>
          <Button type="submit" variant="primary" disabled={submitting}>
            {submitting ? "Creating..." : "Create User"}
          </Button>
        </form>
        {createError ? (
          <p role="alert" className="mt-3 text-xs text-rose-300">
            {createError}
          </p>
        ) : null}
      </Panel>

      {loadError ? (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-xs text-rose-200"
        >
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 shrink-0 text-rose-400" />
            <span>{loadError}</span>
          </div>
          <Button
            type="button"
            variant="secondary"
            disabled={loading}
            onClick={() => void refresh(pageIndex)}
            className="px-3 py-1 text-xs"
          >
            <RotateCw className="h-3.5 w-3.5" />
            Retry
          </Button>
        </div>
      ) : null}

      <Panel className="overflow-hidden">
        <div className="border-b border-slate-800 px-5 py-3 text-sm font-semibold text-slate-200">
          Registered Operators ({totalUsers})
        </div>
        {loading && users.length === 0 ? (
          <div className="space-y-2 p-5">
            <Skeleton className="h-8 w-full" />
            <Skeleton className="h-8 w-full" />
          </div>
        ) : users.length === 0 && !loadError ? (
          <div className="p-4">
            <EmptyState
              icon={<Users className="h-5 w-5" />}
              title="No users returned"
              description="Provision an operator account above to get started."
            />
          </div>
        ) : users.length === 0 ? (
          <div className="p-5 text-xs text-rose-300/80">
            Users could not be loaded. Use Retry above.
          </div>
        ) : (
          <>
            <div className="overflow-x-auto" role="region" aria-label="Users table" tabIndex={0}>
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 bg-[#121A26] text-slate-400">
                  <tr>
                    <th className="px-4 py-2.5">Username</th>
                    <th className="px-4 py-2.5">Email</th>
                    <th className="px-4 py-2.5">Role</th>
                    <th className="px-4 py-2.5">Status</th>
                    <th className="px-4 py-2.5">Created</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {users.map((u) => (
                    <tr key={u.id} className="hover:bg-[#121A26]/60">
                      <td className="px-4 py-2.5 font-mono text-slate-200">{u.username}</td>
                      <td className="px-4 py-2.5 font-mono text-slate-400">{u.email ?? "-"}</td>
                      <td className="px-4 py-2.5">
                        <Badge tone={u.role === "admin" ? "cyan" : "neutral"}>{u.role}</Badge>
                      </td>
                      <td className="px-4 py-2.5">
                        <Badge tone={u.is_active ? "success" : "danger"}>
                          {u.is_active ? "active" : "disabled"}
                        </Badge>
                      </td>
                      <td className="px-4 py-2.5 font-mono text-slate-400">
                        {new Date(u.created_at).toLocaleString()}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800 px-4 py-2.5 text-xs text-slate-400">
              <span>
                Showing {pageSummary.startIndex}–{pageSummary.endIndex} of {pageSummary.total} (Page{" "}
                {pageSummary.pageIndex + 1} of {pageSummary.totalPages})
              </span>
              <div className="flex items-center gap-2">
                <Button
                  type="button"
                  variant="secondary"
                  disabled={loading || !pageSummary.canPrevious}
                  onClick={() => setPageIndex((prev) => Math.max(0, prev - 1))}
                  className="px-2.5 py-1 text-xs"
                >
                  Previous
                </Button>
                <Button
                  type="button"
                  variant="secondary"
                  disabled={loading || !pageSummary.canNext}
                  onClick={() => setPageIndex((prev) => prev + 1)}
                  className="px-2.5 py-1 text-xs"
                >
                  Next
                </Button>
              </div>
            </div>
          </>
        )}
      </Panel>
    </div>
  );
}
