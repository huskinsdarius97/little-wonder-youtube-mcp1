import assert from "node:assert/strict";
import { test } from "node:test";
import { checkAllowlist, checkPrivacyChange, parseAllowedEmails } from "../src/policy.ts";

test("parses commas, spaces, newlines and mixed case", () => {
	const set = parseAllowedEmails(" A@Example.com, b@example.com\nc@example.com;d@example.com ");
	assert.deepEqual([...set].sort(), ["a@example.com", "b@example.com", "c@example.com", "d@example.com"]);
	assert.equal(parseAllowedEmails(undefined).size, 0);
	assert.equal(parseAllowedEmails("  ").size, 0);
});

test("new sign-ins are refused when no allowlist is set", () => {
	assert.deepEqual(checkAllowlist("owner@example.com", undefined, true), {
		allowed: false,
		reason: "not_configured",
	});
	assert.deepEqual(checkAllowlist("owner@example.com", "", true), {
		allowed: false,
		reason: "not_configured",
	});
});

test("existing sessions keep working until an allowlist is set", () => {
	assert.deepEqual(checkAllowlist("owner@example.com", undefined, false), { allowed: true });
});

test("listed accounts pass, case-insensitively", () => {
	assert.deepEqual(checkAllowlist("Owner@Example.com", "owner@example.com", true), { allowed: true });
	assert.deepEqual(checkAllowlist("owner@example.com", "x@example.com, owner@example.com", false), {
		allowed: true,
	});
});

test("unlisted or missing emails are refused once an allowlist is set", () => {
	assert.deepEqual(checkAllowlist("stranger@example.com", "owner@example.com", true), {
		allowed: false,
		reason: "not_listed",
	});
	assert.deepEqual(checkAllowlist("stranger@example.com", "owner@example.com", false), {
		allowed: false,
		reason: "not_listed",
	});
	assert.deepEqual(checkAllowlist("", "owner@example.com", false), { allowed: false, reason: "no_email" });
	assert.deepEqual(checkAllowlist(undefined, "owner@example.com", true), {
		allowed: false,
		reason: "no_email",
	});
});

test("making a private video public or unlisted is blocked", () => {
	assert.match(checkPrivacyChange("public", "private") ?? "", /^Blocked/);
	assert.match(checkPrivacyChange("unlisted", "private") ?? "", /^Blocked/);
	assert.match(checkPrivacyChange("PUBLIC", "private") ?? "", /^Blocked/);
	assert.match(checkPrivacyChange("public", "unlisted") ?? "", /^Blocked/);
	assert.match(checkPrivacyChange("public", undefined) ?? "", /^Blocked/);
});

test("safe privacy requests are allowed", () => {
	assert.equal(checkPrivacyChange(undefined, "private"), null); // privacy not touched
	assert.equal(checkPrivacyChange("private", "public"), null); // hiding is always fine
	assert.equal(checkPrivacyChange("private", "private"), null);
	assert.equal(checkPrivacyChange("public", "public"), null); // already public: no change
});
