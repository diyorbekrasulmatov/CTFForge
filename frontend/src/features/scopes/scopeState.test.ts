import { currentStatus, validMinutes, validTarget } from "./scopeState";

function check(ok: boolean, message: string) {
  if (!ok) throw new Error(message);
}

for (const value of ["192.0.2.1", "198.51.100.2", "203.0.113.3", "2001:DB8::1", "2001:db8:0:0:0:0:0:2"]) {
  check(validTarget(value), "Allow documentation literals");
}
for (const value of [
  "", "example.invalid", "192.0.2.1:80", "192.0.2.0/24", "https://192.0.2.1",
  "192.0.2.1 ", "192.0.2.1\n", "0192.0.2.1", "192.0.2.256", "192.2", "0.0.0.0",
  "127.0.0.1", "10.1.1.1", "172.16.1.1", "172.31.1.1", "192.168.1.1", "100.64.0.1",
  "169.254.1.1", "198.18.0.1", "224.0.0.1", "255.255.255.255", "::1", "2::1",
  "fe80::1", "fc00::1", "fd00::1", "::ffff:127.0.0.1", "2001:db8::1%1", "[2001:db8::1]",
  "2001:db8::1::2", "2001:db8::/32", "2001:db8:1", "2002::1",
]) check(!validTarget(value), "Reject malformed or non-public targets");

for (const value of ["1", "60", "1440"]) check(validMinutes(value), "Accept valid duration");
for (const value of ["", "0", "01", "1.1", "-60", "1e3", "1441"]) {
  check(!validMinutes(value), "Reject invalid duration");
}

const scope = { status: "active", expires_at: "2026-12-16T17:10:00+05:00", revoked_at: null } as const;
const expiry = Date.parse("2026-12-16T12:10:00Z");
check(currentStatus(scope, expiry - 1) === "active", "Keep active until expiry");
check(currentStatus(scope, expiry) === "expired", "Expire at the exact deadline");
check(currentStatus({ ...scope, revoked_at: scope.expires_at }, expiry) === "revoked", "Respect revocation");
check(currentStatus({ ...scope, expires_at: "" }, expiry) === "unavailable", "Avoid unknown deadlines");
for (const status of ["expired", "revoked", "unavailable"] as const) {
  check(currentStatus({ ...scope, status }, expiry - 1) === status, "Never upgrade server status");
}
