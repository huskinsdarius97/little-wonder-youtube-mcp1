/**
 * Server-side safety rules for the Little Wonder Crew connector.
 *
 * These checks run on the server, so they hold even if a model ignores a
 * tool description or is tricked by content it has read.
 */

/** Parses a comma-, space- or newline-separated list of emails into a lowercase set. */
export function parseAllowedEmails(raw: string | undefined | null): Set<string> {
	const emails = (raw ?? "")
		.split(/[\s,;]+/)
		.map((email) => email.trim().toLowerCase())
		.filter((email) => email.length > 0);
	return new Set(emails);
}

export type AllowlistDecision =
	| { allowed: true }
	| { allowed: false; reason: "not_configured" | "not_listed" | "no_email" };

/**
 * Decides whether a Google account may use the connector.
 *
 * When `failClosed` is true (new sign-ins), a missing allowlist refuses everyone.
 * When false (existing sessions), a missing allowlist lets existing grants keep
 * working, so deploying this change cannot lock out the live connector before
 * the ALLOWED_EMAILS secret is set.
 */
export function checkAllowlist(
	email: string | undefined | null,
	rawAllowlist: string | undefined | null,
	failClosed: boolean,
): AllowlistDecision {
	const allowed = parseAllowedEmails(rawAllowlist);
	if (allowed.size === 0) {
		return failClosed ? { allowed: false, reason: "not_configured" } : { allowed: true };
	}
	const normalized = (email ?? "").trim().toLowerCase();
	if (!normalized) return { allowed: false, reason: "no_email" };
	return allowed.has(normalized) ? { allowed: true } : { allowed: false, reason: "not_listed" };
}

export function allowlistMessage(reason: "not_configured" | "not_listed" | "no_email"): string {
	switch (reason) {
		case "not_configured":
			return "New sign-ins are switched off until the ALLOWED_EMAILS secret is set on this Worker.";
		case "not_listed":
			return "This Google account is not allowed to use the Little Wonder Crew connector.";
		case "no_email":
			return "Google did not return an email address for this account, so access was refused.";
	}
}

/** Privacy values that make a video visible to people other than the owner. */
const VISIBLE_PRIVACY = new Set(["public", "unlisted"]);

/**
 * Refuses any request that would make a video visible. Until approvals exist on
 * the platform, publishing is done by the owner in YouTube Studio.
 * Returns an error message, or null when the change is allowed.
 */
export function checkPrivacyChange(
	requested: string | undefined,
	current: string | undefined,
): string | null {
	if (requested === undefined) return null;
	const next = requested.toLowerCase();
	if (!VISIBLE_PRIVACY.has(next)) return null;
	if ((current ?? "").toLowerCase() === next) return null; // no change in visibility
	return `Blocked: this connector cannot make a video ${next}. Publishing needs the owner's approval, so change the visibility yourself in YouTube Studio.`;
}
