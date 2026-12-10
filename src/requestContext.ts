/**
 * The MCP request a tool call belongs to, so work started for it can be stopped when the caller
 * cancels it or hangs up. The SDK hands a handler its request's abort signal; every Cloud call a
 * handler makes is far down the call chain, so the signal travels in async local storage instead
 * of through every tool's arguments. `guard` sets it, the Cloud client reads it.
 */

import { AsyncLocalStorage } from "node:async_hooks";

const callerSignal = new AsyncLocalStorage<AbortSignal>();

/** Run `work` with `signal` as the caller's abort signal (no change when there is none). */
export function withCallerSignal<T>(signal: AbortSignal | undefined, work: () => T): T {
  return signal ? callerSignal.run(signal, work) : work();
}

/** The abort signal of the MCP request being served, if there is one. */
export function currentCallerSignal(): AbortSignal | undefined {
  return callerSignal.getStore();
}
