import assert from "node:assert/strict";
import type { TestContext } from "node:test";

/**
 * The cross-repo contract tests read a sibling repository checked out beside this
 * one. Locally a missing sibling skips the test; CI sets CROSS_REPO_REQUIRED=1
 * once it can check the siblings out, and then a missing sibling is a failure,
 * so the comparison can never go quiet there.
 */
export function siblingMissing(t: TestContext, message: string): void {
  if (/^(1|true)$/i.test(process.env.CROSS_REPO_REQUIRED ?? "")) {
    assert.fail(
      `${message}, and CROSS_REPO_REQUIRED is set: fix the sibling checkout in CI rather than unset the flag`,
    );
  }
  t.skip(`${message} (CROSS_REPO_REQUIRED=1 makes this a failure)`);
}
