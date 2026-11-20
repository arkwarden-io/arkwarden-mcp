import assert from "node:assert/strict";
import { test } from "node:test";
import { bootOrExit } from "../src/boot.ts";
import { loadConfig } from "../src/config.ts";
import { SHUTDOWN_DEADLINE_MS, shutdownGracefully } from "../src/shutdown.ts";

class Exited extends Error {
  constructor(readonly code: number) {
    super(`exit ${code}`);
  }
}
const exit = (code: number): never => {
  throw new Exited(code);
};

test("bootOrExit returns the step's value", () => {
  assert.equal(
    bootOrExit("x", () => 7, exit),
    7,
  );
});

test("bootOrExit turns a bad INFRAWEAVER_API_URL into exit 1, not an uncaught exception", () => {
  assert.throws(
    () => bootOrExit("invalid configuration", () => loadConfig({ INFRAWEAVER_API_URL: "nope" }), exit),
    (e: unknown) => e instanceof Exited && e.code === 1,
  );
});

function fakeServer() {
  const calls: string[] = [];
  let onClose: (() => void) | undefined;
  return {
    calls,
    finish: () => onClose?.(),
    server: {
      close: (cb?: () => void) => {
        calls.push("close");
        onClose = cb;
      },
      closeIdleConnections: () => void calls.push("closeIdle"),
      closeAllConnections: () => void calls.push("closeAll"),
    } as never,
  };
}

test("shutdown exits 0 once the server has drained, and drops idle connections at once", async () => {
  const f = fakeServer();
  const codes: number[] = [];
  shutdownGracefully({
    server: f.server,
    release: async () => void f.calls.push("release"),
    signal: "SIGTERM",
    exit: (c) => void codes.push(c),
  });
  assert.deepEqual(f.calls, ["close", "closeIdle"]);
  f.finish();
  await new Promise((r) => setTimeout(r, 10));
  assert.deepEqual(f.calls, ["close", "closeIdle", "release"]);
  assert.deepEqual(codes, [0]);
});

test("shutdown cuts in-flight requests and exits 1 when they outlast the deadline", async () => {
  const f = fakeServer();
  const codes: number[] = [];
  shutdownGracefully({
    server: f.server,
    release: async () => void f.calls.push("release"),
    signal: "SIGTERM",
    deadlineMs: 20,
    exit: (c) => void codes.push(c),
  });
  await new Promise((r) => setTimeout(r, 80));
  assert.deepEqual(f.calls, ["close", "closeIdle", "closeAll", "release"]);
  assert.deepEqual(codes, [1]);
  assert.ok(SHUTDOWN_DEADLINE_MS < 10_000, "inside Docker's 10 s stop grace");
});

test("shutdown still exits when release() never settles", async () => {
  const f = fakeServer();
  const codes: number[] = [];
  shutdownGracefully({
    server: f.server,
    release: () => new Promise<void>(() => {}),
    signal: "SIGTERM",
    releaseDeadlineMs: 20,
    exit: (c) => void codes.push(c),
  });
  f.finish();
  await new Promise((r) => setTimeout(r, 80));
  assert.deepEqual(codes, [0]);
});
