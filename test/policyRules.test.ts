import assert from "node:assert/strict";
import { test } from "node:test";
import type { McpServer } from "@modelcontextprotocol/server";
import type { arkwardenClient } from "../src/api/client.ts";
import { describeApiFailure } from "../src/api/errors.ts";
import { registerPolicyRules } from "../src/tools/policyRules.ts";

type Result = {
  content: Array<{ type: "text"; text: string }>;
  structuredContent?: Record<string, unknown>;
  isError?: boolean;
};
type Rule = Record<string, unknown> & { requirement: string };

const rule = (over: Record<string, unknown> = {}) => ({
  id: "ORG-S3-001",
  title: "Buckets are encrypted with KMS",
  source_requirement: "All storage must use customer managed keys.",
  resource_type: "aws_s3_bucket",
  attribute: "sse.algorithm",
  operator: "equals",
  value: "aws:kms",
  when_absent: "violation",
  severity: "high",
  theme: "encryption",
  message: "Use aws:kms.",
  example_compliant: "aws:kms",
  example_violating: "AES256",
  ...over,
});

async function call(body: unknown, args: Record<string, unknown> = {}): Promise<Result & { path: string }> {
  let handler: ((a: Record<string, unknown>) => Promise<Result>) | undefined;
  let path = "";
  const server = {
    registerTool: (_name: string, _cfg: unknown, h: typeof handler) => {
      handler = h;
    },
  } as unknown as McpServer;
  const client = {
    getJson: async (options: { path: string }) => {
      path = options.path;
      return body;
    },
  } as unknown as arkwardenClient;
  registerPolicyRules(server, client);
  return { ...(await handler!({ owner: "acme", repo: "core", ...args })), path };
}
const rulesOf = (r: Result) => r.structuredContent?.rules as Rule[];

test("returns each rule with its check in words, and repeats the words in message", async () => {
  const r = await call({ policyRules: [rule()], policyRulesOnPlan: true });
  assert.equal(r.isError, undefined);
  assert.equal(r.structuredContent?.status, "rules");
  assert.equal(
    rulesOf(r)[0]!.requirement,
    'aws_s3_bucket: sse.algorithm must equal "aws:kms"; leaving it unset breaks the rule.',
  );
  assert.equal(rulesOf(r)[0]!.exampleViolating, "AES256");
  assert.equal(r.structuredContent?.message, r.content[0]!.text);
  assert.match(r.content[0]!.text, /\[high\] ORG-S3-001: aws_s3_bucket/);
  assert.match(r.path, /\/run-context\?fix_memory=0$/);
});

test("words every operator, with no operand where there is none", async () => {
  const words = async (over: Record<string, unknown>) => rulesOf(await call({ policyRules: [rule(over)] }))[0]!.requirement;
  assert.equal(
    await words({ operator: "is_true", value: undefined, attribute: "a", when_absent: "compliant" }),
    "aws_s3_bucket: a must be true; leaving it unset is allowed.",
  );
  assert.equal(await words({ operator: "absent", value: null, attribute: "acl", when_absent: "compliant" }), "aws_s3_bucket: acl must not be set.");
  assert.match(await words({ operator: "in", value: ["eu-west-2", 3] }), /must be one of \["eu-west-2",3\]/);
  for (const operator of ["not_equals", "not_in", "present", "is_false", "matches", "gte", "lte", "non_empty"])
    assert.doesNotMatch(await words({ operator }), new RegExp(`\\b${operator}\\b`));
});

test("says not on this plan, no rules and unknown apart, and never as an empty list alone", async () => {
  const off = await call({ policyRules: [], policyRulesOnPlan: false });
  assert.equal(off.structuredContent?.status, "not_on_plan");
  assert.match(off.content[0]!.text, /NOT INCLUDE custom policy rules/);
  const none = await call({ policyRules: [], policyRulesOnPlan: true });
  assert.equal(none.structuredContent?.status, "none");
  assert.match(none.content[0]!.text, /no approved policy rules/);
  const old = await call({ policyRules: [] });
  assert.equal(old.structuredContent?.status, "unknown");
  assert.match(old.content[0]!.text, /unknown, not "no rules"/);
});

test("filters by resource type, and says what is covered when nothing matches", async () => {
  const body = { policyRules: [rule(), rule({ id: "ORG-DB-1", resource_type: "aws_db_instance" })], policyRulesOnPlan: true };
  const one = await call(body, { resourceType: "aws_db_instance" });
  assert.deepEqual(rulesOf(one).map((r) => r.id), ["ORG-DB-1"]);
  assert.equal(one.structuredContent?.organisationTotal, 2);
  const miss = await call(body, { resourceType: "aws_vpc" });
  assert.equal(miss.structuredContent?.status, "rules");
  assert.equal(miss.structuredContent?.total, 0);
  assert.match(miss.content[0]!.text, /None of the organisation's 2 .* aws_vpc.*aws_db_instance, aws_s3_bucket/);
});

test("pages, and says when more follow or the page is past the end", async () => {
  const policyRules = Array.from({ length: 5 }, (_, i) => rule({ id: `R-${i}` }));
  const first = await call({ policyRules }, { limit: 2 });
  assert.equal(first.structuredContent?.nextOffset, 2);
  assert.match(first.content[0]!.text, /MORE FOLLOW: call again with offset 2/);
  const last = await call({ policyRules }, { limit: 2, offset: 4 });
  assert.deepEqual(rulesOf(last).map((r) => r.id), ["R-4"]);
  assert.equal(last.structuredContent?.truncated, false);
  assert.match((await call({ policyRules }, { offset: 9 })).content[0]!.text, /past the last one/);
  const full = await call({ policyRules: Array.from({ length: 500 }, () => rule()) });
  assert.match(full.content[0]!.text, /at most 500 rules/);
});

test("cleans rule text, and marks an operand it had to cut", async () => {
  const tag = String.fromCodePoint(0xe0041);
  const r = await call({
    policyRules: [rule({ title: `KMS${tag} [x](https://evil.example)`, message: "a\u202eb", value: "z".repeat(5_000) })],
  });
  assert.doesNotMatch(JSON.stringify(r.structuredContent), /\u{e0041}|\u202e|\]\(/u);
  assert.equal(rulesOf(r)[0]!.cut, true);
  assert.match(r.content[0]!.text, /cut: true/);
  const list = await call({ policyRules: [rule({ operator: "in", value: Array.from({ length: 300 }, (_, i) => i) })] });
  assert.equal(rulesOf(list)[0]!.cut, true);
});

test("never passes on the secrets in the same body", async () => {
  const r = await call({ policyRules: [rule()], apiToken: "akw_secret", moduleCredentials: { registryToken: "tok_secret" } });
  assert.doesNotMatch(JSON.stringify(r), /_secret/);
});

test("fails on a body or a rule it cannot read, rather than reporting fewer rules", async () => {
  for (const body of [null, {}, { policyRules: "x" }, { policyRules: [rule(), { id: "half" }] }]) {
    const r = await call(body);
    assert.equal(r.isError, true);
    assert.match(r.content[0]!.text, /unrecognised policy-rules response/);
  }
});

test("a token without the read scope is told which scope is missing", () => {
  const err = describeApiFailure(403, { error: "missing_scope" }, { path: "/api/repo/acme/core/run-context?fix_memory=0" });
  assert.match(err.message, /arkwarden_policy_rules need an org token carrying the read scope/);
});
