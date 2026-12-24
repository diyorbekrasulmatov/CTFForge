import { CryptoBootstrapRequest, idleCryptoBootstrapStatus } from "./cryptoBootstrapState";

function check(condition: boolean, message: string): void {
  if (!condition) throw new Error(message);
}

function resource() {
  const states = [idleCryptoBootstrapStatus];
  const request = new CryptoBootstrapRequest((status) => states.push(status));
  const calls: { key: string; succeed: () => void; fail: () => void }[] = [];
  const commits: string[] = [];
  const start = (key: string) =>
    request.run(
      () =>
        new Promise<string>((resolve, reject) => {
          calls.push({ key, succeed: () => resolve(key), fail: () => reject(new Error()) });
        }),
      (value) => commits.push(value),
    );
  const status = () => states[states.length - 1]!;
  const latest = () => calls[calls.length - 1]!;
  return { request, states, calls, commits, start, status, latest };
}

async function testCompletionOrders() {
  for (const failure of ["catalog", "list"] as const) {
    for (const failureFirst of [true, false]) {
      const resources = { catalog: resource(), list: resource() };
      const failed = resources[failure];
      const other = resources[failure === "list" ? "catalog" : "list"];
      const failedLoad = failed.start(failure);
      const otherLoad = other.start("other");
      if (failureFirst) {
        failed.latest().fail();
        await failedLoad;
        other.latest().succeed();
        await otherLoad;
      } else {
        other.latest().succeed();
        await otherLoad;
        failed.latest().fail();
        await failedLoad;
      }
      check(Boolean(failed.status().retry), `${failure} lost its retry`);
      check(other.status().retry === null && other.commits.length === 1, "Success was lost");
    }
  }
}

async function testIndependentRetries() {
  const catalog = resource();
  const list = resource();
  const pin = resource();
  const page = "query=sample&include_archived=true&offset=100";
  const pending = [catalog.start("catalog"), list.start(page), pin.start("bound")];
  for (const item of [catalog, list, pin]) item.latest().fail();
  await Promise.all(pending);

  const retry = list.status().retry!;
  const retrying = retry();
  await retry();
  check(list.status().loading && Boolean(list.status().retry), "Keep the alert during retry");
  check(list.calls.length === 2 && list.latest().key === page, "Retry the failed page only once");
  list.latest().succeed();
  await retrying;
  check(list.status().retry === null && list.commits.join() === page, "Page did not recover");
  for (const item of [catalog, pin]) {
    check(item.calls.length === 1 && Boolean(item.status().retry), "Retry affected another load");
  }

  const retryPin = pin.status().retry!();
  pin.latest().fail();
  await retryPin;
  const nextRetry = pin.status().retry!();
  pin.latest().succeed();
  await nextRetry;
  check(pin.commits.join() === "bound" && !pin.status().retry, "Pinned retry did not recover");
  check(Boolean(catalog.status().retry), "Pinned retry cleared the catalog failure");
}

async function testSupersededRequests() {
  const list = resource();
  const first = list.start("old search");
  const stale = list.latest();
  const next = list.start("new search");
  stale.fail();
  await first;
  check(list.status().loading && !list.status().retry, "Stale rejection ended the new search");
  list.latest().succeed();
  await next;
  check(list.commits.join() === "new search", "Only the current page should commit");

  const pin = resource();
  const old = pin.start("first");
  pin.latest().fail();
  await old;
  const retry = pin.status().retry!;
  const pendingRetry = retry();
  const oldCall = pin.latest();
  const current = pin.start("second");
  pin.latest().fail();
  await current;
  oldCall.succeed();
  await pendingRetry;
  await retry();
  check(!pin.commits.length && Boolean(pin.status().retry), "Old pin displaced the current error");
  check(pin.calls.length === 3, "Stale retry started another lookup");

  const superseded = pin.status().retry!();
  pin.request.clear(); // The selected challenge appeared on the new page.
  pin.latest().fail();
  await superseded;
  check(!pin.status().loading && !pin.status().retry, "Cleared lookup restored a stale error");

  for (const outcome of ["succeed", "fail"] as const) {
    const catalog = resource();
    const load = catalog.start("catalog");
    catalog.request.invalidate();
    const before = catalog.states.length;
    catalog.latest()[outcome]();
    await load;
    check(!catalog.commits.length && catalog.states.length === before, "Update after unmount");
  }
}

void (async () => {
  await testCompletionOrders();
  await testIndependentRetries();
  await testSupersededRequests();
})();
