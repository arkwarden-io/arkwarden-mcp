/**
 * arkwarden_verify_keyless — the tool wrapper around `verifyEvidenceBundle`.
 *
 * Every test injects a stand-in signature verifier, so the suite neither waits for nor depends on the
 * Sigstore CDN; what is tested is what the wrapper decides: the tight input schema, which expectations
 * it forwards (and the ref it defaults to), how it words a verdict, that a bundle which does not verify
 * comes back as a result and an unusable directory as an error result, never a throw through the
 * transport, and that a hosted server does not offer it at all.
 */
import assert from "node:assert/strict";
import { mkdirSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, beforeEach, describe, it } from "node:test";
import type { McpServer } from "@modelcontextprotocol/server";
import type { z } from "zod";
import { KeylessUnavailableError } from "../src/evidence/keylessVerify.ts";
import type { BundleDeps } from "../src/evidence/verifyBundle.ts";
import { registerAllTools } from "../src/tools/index.ts";
import { registerVerifyKeyless } from "../src/tools/verifyKeyless.ts";
import {
  acceptingVerifier,
  REPOSITORY,
  signerFacts,
  tempDir,
  WORKFLOW_FILE,
  writeBundle,
} from "./bundleFixture.ts";

type Handler = (args: Record<string, unknown>) => Promise<{
  content: Array<{ type: "text"; text: string }>;
  structuredContent?: Record<string, unknown>;
  isError?: boolean;
}>;

interface Registered {
  run: Handler;
  config: { annotations?: Record<string, unknown>; inputSchema: z.ZodType; outputSchema: z.ZodType; description: string };
}

function setup(given: BundleDeps = { verifySignature: acceptingVerifier() }): Registered {
  // The tool reads only under a root; the tests' root is their own temporary directory.
  const deps: BundleDeps = { ...(tmp ? { root: tmp.dir } : {}), ...given };
  let registered: Registered | undefined;
  const server = {
    registerTool: (name: string, config: Registered["config"], run: Handler) => {
      assert.equal(name, "arkwarden_verify_keyless");
      registered = { run, config };
    },
  } as unknown as McpServer;
  registerVerifyKeyless(server, deps);
  assert.ok(registered);
  return registered;
}

let tmp: ReturnType<typeof tempDir>;
beforeEach(() => {
  tmp = tempDir();
});
afterEach(() => tmp.cleanup());

describe("arkwarden_verify_keyless confines the directory to its root", () => {
  it("refuses a directory outside the root without naming anything in it", async () => {
    const outside = tempDir();
    try {
      writeFileSync(join(outside.dir, "secret-name.txt"), "x");
      writeBundle(tmp.dir);
      const { run } = setup();
      const result = await run({ directory: outside.dir, repository: REPOSITORY });
      assert.equal(result.isError, true);
      assert.match(result.content[0]!.text, /outside/);
      assert.doesNotMatch(JSON.stringify(result), /secret-name/);
    } finally {
      outside.cleanup();
    }
  });

  it("answers an absent path outside the root like a present one, so it is no existence oracle", async () => {
    const { run } = setup();
    const absent = await run({ directory: join(tmp.dir, "..", "x"), repository: REPOSITORY });
    const absent2 = await run({ directory: "/nonexistent-dir-for-test", repository: REPOSITORY });
    const present = await run({ directory: "/", repository: REPOSITORY });
    assert.equal(absent2.content[0]!.text, present.content[0]!.text);
    assert.equal(absent.isError, true);
  });

  it("refuses the filesystem root as the bundle root, so a server started in / lists nothing", async () => {
    const { run } = setup({ verifySignature: acceptingVerifier(), root: "/" });
    for (const directory of ["/", "/etc", tmp.dir]) {
      const result = await run({ directory, repository: REPOSITORY });
      assert.equal(result.isError, true, directory);
      assert.match(result.content[0]!.text, /filesystem root/, directory);
    }
  });

  it("refuses a root that is a link to the filesystem root", async () => {
    symlinkSync("/", join(tmp.dir, "slash"));
    const { run } = setup({ verifySignature: acceptingVerifier(), root: join(tmp.dir, "slash") });
    const result = await run({ directory: join(tmp.dir, "slash", "etc"), repository: REPOSITORY });
    assert.equal(result.isError, true);
    assert.match(result.content[0]!.text, /filesystem root/);
  });

  it("refuses a UNC or device path before touching the file system", async () => {
    const { run } = setup();
    for (const directory of ["\\\\attacker\\share\\bundle", "//attacker/share/bundle", "\\\\?\\C:\\bundle", "\\\\.\\pipe\\x"]) {
      const result = await run({ directory, repository: REPOSITORY });
      assert.equal(result.isError, true, directory);
      assert.match(result.content[0]!.text, /network share or device/, directory);
    }
  });

  it("refuses a directory under the root that is reached through a link out of it", async () => {
    const outside = tempDir();
    try {
      mkdirSync(join(tmp.dir, "inner"));
      symlinkSync(outside.dir, join(tmp.dir, "inner", "via"));
      const { run } = setup();
      const result = await run({ directory: join(tmp.dir, "inner", "via", "."), repository: REPOSITORY });
      assert.equal(result.isError, true);
      const through = await run({ directory: join(tmp.dir, "inner", "via"), repository: REPOSITORY });
      assert.equal(through.isError, true);
    } finally {
      outside.cleanup();
    }
  });

  it("answers every path behind a link out of the root alike, whatever is there", async () => {
    const outside = tempDir();
    try {
      writeFileSync(join(outside.dir, "file"), "x");
      mkdirSync(join(outside.dir, "folder"));
      symlinkSync(outside.dir, join(tmp.dir, "via"));
      const { run } = setup();
      const answers = new Set<string>();
      for (const rest of ["missing", "file", "file/child", "folder", "folder/missing"]) {
        const result = await run({ directory: join(tmp.dir, "via", rest), repository: REPOSITORY });
        assert.equal(result.isError, true, rest);
        answers.add(result.content[0]!.text);
      }
      assert.equal(answers.size, 1, [...answers].join(" | "));
    } finally {
      outside.cleanup();
    }
  });

  it("lists no sub-directory or link names when there is no SHA256SUMS", async () => {
    mkdirSync(join(tmp.dir, "client-folder"));
    symlinkSync("client-folder", join(tmp.dir, "link-name"));
    const { run } = setup();
    const result = await run({ directory: tmp.dir, repository: REPOSITORY });
    const files = result.structuredContent?.files as { unsafe: string[]; extra: string[] };
    assert.deepEqual([files.unsafe, files.extra], [[], []]);
    assert.doesNotMatch(JSON.stringify(result), /client-folder|link-name/);
  });

  it("lists no file names when there is no SHA256SUMS to compare them with", async () => {
    writeFileSync(join(tmp.dir, "just-a-file.txt"), "x");
    const { run } = setup();
    const result = await run({ directory: tmp.dir, repository: REPOSITORY });
    assert.deepEqual((result.structuredContent?.files as { extra: string[] } | undefined)?.extra, []);
  });
});

describe("arkwarden_verify_keyless", () => {
  it("is read-only and open-world (it may reach the Sigstore TUF root)", () => {
    const { config } = setup();
    assert.equal(config.annotations?.readOnlyHint, true);
    assert.equal(config.annotations?.openWorldHint, true);
  });

  it("describes the signed evidence bundle and no longer the per-file attestation", () => {
    const { config } = setup();
    assert.match(config.description, /signed evidence bundle/);
    assert.match(config.description, /DSSE attestation is refused/);
    assert.doesNotMatch(config.description, /in-toto|\.sigstore\.json the engine emits/);
  });

  it("verifies a good bundle: a structured result that matches the output schema, and a VERIFIED verdict", async () => {
    writeBundle(tmp.dir);
    const { run, config } = setup();
    const result = await run({ directory: tmp.dir, repository: REPOSITORY });
    assert.equal(result.isError, undefined);
    const s = result.structuredContent!;
    assert.equal(s.verified, true);
    assert.equal(config.outputSchema.safeParse(s).success, true);
    assert.match(result.content[0]!.text, /^VERIFIED — signed by https:\/\/github\.com\/acme\/core\//);
    assert.match(result.content[0]!.text, /commit 0123456789abcdef0123456789abcdef01234567 and workflow run 4242; 3 file\(s\) match/);
    // the old per-file fields are gone
    for (const gone of ["bound", "digestMatches", "attestedDigest", "artifactDigest", "predicateType", "repoMatches", "identityAsserted"]) {
      assert.ok(!(gone in s), gone);
    }
  });

  it("returns a failed verification as a result with the issues, never an error", async () => {
    writeBundle(tmp.dir);
    writeFileSync(join(tmp.dir, "report.md"), "changed");
    const { run, config } = setup();
    const result = await run({ directory: tmp.dir, repository: REPOSITORY });
    assert.equal(result.isError, undefined, "a failed verification is a verdict, not a tool error");
    assert.equal(result.structuredContent?.verified, false);
    assert.equal(config.outputSchema.safeParse(result.structuredContent).success, true);
    assert.match(result.content[0]!.text, /^NOT VERIFIED — see issues\. Issues: .*do not match the signed digest/);
  });

  it("answers a signature from another repository as not verified", async () => {
    writeBundle(tmp.dir);
    const verifier = acceptingVerifier(
      signerFacts({ identity: `https://github.com/acme/core-secrets/${WORKFLOW_FILE}@refs/heads/main` }),
    );
    const { run } = setup({ verifySignature: verifier });
    const result = await run({ directory: tmp.dir, repository: REPOSITORY });
    assert.equal(result.structuredContent?.verified, false);
    assert.equal(result.structuredContent?.identityMatches, false);
  });

  it("pins the workflow file, with the default branch as the ref unless one is given", async () => {
    writeBundle(tmp.dir);
    const { run } = setup();
    const onMain = await run({ directory: tmp.dir, repository: REPOSITORY, workflow: WORKFLOW_FILE });
    assert.equal(onMain.structuredContent?.verified, true);

    const onDev = acceptingVerifier(
      signerFacts({
        identity: `https://github.com/${REPOSITORY}/${WORKFLOW_FILE}@refs/heads/develop`,
        binding: { sourceRef: "refs/heads/develop" },
      }),
    );
    const other = setup({ verifySignature: onDev });
    const refused = await other.run({ directory: tmp.dir, repository: REPOSITORY, workflow: WORKFLOW_FILE });
    assert.equal(refused.structuredContent?.verified, false);
    assert.match(refused.content[0]!.text, /ran on refs\/heads\/develop, not refs\/heads\/main/);
    const allowed = await other.run({
      directory: tmp.dir,
      repository: REPOSITORY,
      workflow: WORKFLOW_FILE,
      ref: "refs/heads/develop",
    });
    assert.equal(allowed.structuredContent?.verified, true);

    // a ref without a workflow pins the ref alone
    const refOnly = await other.run({ directory: tmp.dir, repository: REPOSITORY, ref: "refs/heads/main" });
    assert.equal(refOnly.structuredContent?.verified, false);
  });

  it("returns an unusable directory as an error result", async () => {
    const { run } = setup();
    const missing = await run({ directory: join(tmp.dir, "nope"), repository: REPOSITORY });
    assert.equal(missing.isError, true);
    assert.match(missing.content[0]!.text, /could not be read: ENOENT/);
    assert.equal(missing.structuredContent, undefined);

    writeBundle(tmp.dir);
    const link = join(tmp.dir, "link");
    symlinkSync(tmp.dir, link);
    const linked = await run({ directory: link, repository: REPOSITORY });
    assert.equal(linked.isError, true);
    assert.match(linked.content[0]!.text, /symbolic link/);
    const dots = await run({ directory: `${tmp.dir}/../x`, repository: REPOSITORY });
    assert.equal(dots.isError, true);
    assert.match(dots.content[0]!.text, /'\.\.' segment/);
  });

  it("says a Node that cannot load Sigstore is why, as an error result", async () => {
    writeBundle(tmp.dir);
    const { run } = setup({
      verifySignature: async () => {
        throw new KeylessUnavailableError("Keyless (Sigstore) verification is unavailable on Node v18");
      },
    });
    const result = await run({ directory: tmp.dir, repository: REPOSITORY });
    assert.equal(result.isError, true);
    assert.match(result.content[0]!.text, /unavailable on Node v18/);
  });
});

describe("the input schema is tight", () => {
  const { config } = setup();
  const parse = (input: unknown) => config.inputSchema.safeParse(input).success;
  const good = { directory: "/tmp/bundle", repository: "acme/core" };

  it("takes a directory and a repository, and an optional workflow and ref", () => {
    assert.equal(parse(good), true);
    assert.equal(parse({ ...good, workflow: ".github/workflows/arkwarden.yml", ref: "refs/heads/main" }), true);
    assert.equal(parse({ ...good, ref: "refs/tags/v1.2.3" }), true);
  });

  it("refuses a missing directory or repository, and keys it does not know", () => {
    assert.equal(parse({ repository: "acme/core" }), false);
    assert.equal(parse({ directory: "/tmp/bundle" }), false);
    assert.equal(parse({ ...good, bundle: "{}" }), false, "the old inline bundle is gone");
    assert.equal(parse({ ...good, artifact: "x" }), false);
    assert.equal(parse({ ...good, owner: "acme" }), false);
    assert.equal(parse({ ...good, expectedIdentityUri: "x" }), false);
  });

  it("refuses a repository that is not owner/name", () => {
    for (const repository of ["acme", "acme/", "/core", "acme/core/extra", "acme/core ", "https://github.com/acme/core", "acme/co*", ""]) {
      assert.equal(parse({ ...good, repository }), false, JSON.stringify(repository));
    }
  });

  it("refuses a workflow that is not a workflow file path, and a ref that is not a branch or tag", () => {
    for (const workflow of ["arkwarden.yml", ".github/workflows/", ".github/workflows/../x.yml", ".github/workflows/a/b.yml", ".github/workflows/a.txt", "/.github/workflows/a.yml"]) {
      assert.equal(parse({ ...good, workflow }), false, workflow);
    }
    for (const ref of ["main", "refs/pull/1/merge", "refs/heads/", "refs/heads/a b", "heads/main", ""]) {
      assert.equal(parse({ ...good, ref }), false, JSON.stringify(ref));
    }
  });

  it("refuses an empty or huge directory", () => {
    assert.equal(parse({ ...good, directory: "" }), false);
    assert.equal(parse({ ...good, directory: "x".repeat(4097) }), false);
  });
});

describe("a hosted server", () => {
  const registered = (hosted: boolean | undefined): string[] => {
    const names: string[] = [];
    const server = { registerTool: (name: string) => void names.push(name) } as unknown as McpServer;
    registerAllTools(server, {} as never, { enableWriteTools: false, ...(hosted === undefined ? {} : { hosted }) });
    return names;
  };

  it("does not offer the tool that reads the server machine's own directories", () => {
    assert.ok(!registered(true).includes("arkwarden_verify_keyless"));
  });

  it("offers it to the local server", () => {
    assert.ok(registered(false).includes("arkwarden_verify_keyless"));
    assert.ok(registered(undefined).includes("arkwarden_verify_keyless"));
  });
});
