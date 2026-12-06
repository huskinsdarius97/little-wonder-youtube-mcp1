
import type { AuthRequest, OAuthHelpers } from "@cloudflare/workers-oauth-provider";
import { Hono } from "hono";
import {
	fetchUpstreamAuthToken,
	getUpstreamAuthorizeUrl,
	type Props,
} from "./utils";
import {
	addApprovedClient,
	bindStateToSession,
	createOAuthState,
	generateCSRFProtection,
	isClientApproved,
	OAuthError,
	renderApprovalDialog,
	validateCSRFToken,
	validateOAuthState,
} from "./workers-oauth-utils";
import { allowlistMessage, checkAllowlist } from "./policy";

const app = new Hono<{ Bindings: Env & { OAUTH_PROVIDER: OAuthHelpers } }>();

app.get("/authorize", async (c) => {
	const oauthReqInfo = await c.env.OAUTH_PROVIDER.parseAuthRequest(c.req.raw);
	const { clientId } = oauthReqInfo;

	if (!clientId) {
		return c.text("Invalid request", 400);
	}

	if (await isClientApproved(c.req.raw, clientId, c.env.COOKIE_ENCRYPTION_KEY)) {
		const { stateToken } = await createOAuthState(oauthReqInfo, c.env.OAUTH_KV);
		const { setCookie: sessionBindingCookie } = await bindStateToSession(stateToken);

		return redirectToGoogle(c.req.raw, c.env, stateToken, {
			"Set-Cookie": sessionBindingCookie,
		});
	}

	const { token: csrfToken, setCookie } = generateCSRFProtection();

	return renderApprovalDialog(c.req.raw, {
		client: await c.env.OAUTH_PROVIDER.lookupClient(clientId),
		csrfToken,
		server: {
			description: "Little Wonder Crew YouTube MCP connector.",
			name: "Little Wonder Crew",
		},
		setCookie,
		state: { oauthReqInfo },
	});
});

app.post("/authorize", async (c) => {
	try {
		const formData = await c.req.raw.formData();

		validateCSRFToken(formData, c.req.raw);

		const encodedState = formData.get("state");

		if (!encodedState || typeof encodedState !== "string") {
			return c.text("Missing state in form data", 400);
		}

		let state: { oauthReqInfo?: AuthRequest };

		try {
			state = JSON.parse(atob(encodedState));
		} catch {
			return c.text("Invalid state data", 400);
		}

		if (!state.oauthReqInfo || !state.oauthReqInfo.clientId) {
			return c.text("Invalid request", 400);
		}

		const approvedClientCookie = await addApprovedClient(
			c.req.raw,
			state.oauthReqInfo.clientId,
			c.env.COOKIE_ENCRYPTION_KEY,
		);

		const { stateToken } = await createOAuthState(
			state.oauthReqInfo,
			c.env.OAUTH_KV,
		);

		const { setCookie: sessionBindingCookie } = await bindStateToSession(
			stateToken,
		);

		const headers = new Headers();
		headers.append("Set-Cookie", approvedClientCookie);
		headers.append("Set-Cookie", sessionBindingCookie);

		return redirectToGoogle(c.req.raw, c.env, stateToken, headers);
	} catch (error: any) {
		console.error("POST /authorize error:", error);

		if (error instanceof OAuthError) {
			return error.toResponse();
		}

		return c.text("Internal server error", 500);
	}
});

async function redirectToGoogle(
	request: Request,
	env: Env,
	stateToken: string,
	extraHeaders: HeadersInit = {},
) {
	const headers = new Headers(extraHeaders);

	headers.set(
		"Location",
		getUpstreamAuthorizeUrl({
			clientId: env.GOOGLE_CLIENT_ID,
			hostedDomain: env.HOSTED_DOMAIN,
			redirectUri: new URL("/callback", request.url).href,
			scope: [
				"openid",
				"email",
				"profile",
				"https://www.googleapis.com/auth/youtube.upload",
				"https://www.googleapis.com/auth/youtube.readonly",
				"https://www.googleapis.com/auth/youtube.force-ssl",
				"https://www.googleapis.com/auth/yt-analytics.readonly",
			].join(" "),
			state: stateToken,
			upstreamUrl: "https://accounts.google.com/o/oauth2/v2/auth",
		}),
	);

	return new Response(null, {
		status: 302,
		headers,
	});
}

/**
 * Google OAuth callback.
 * Validates the state and browser session, exchanges the authorization code,
 * retrieves the Google account identity, and completes MCP authorization.
 */
app.get("/callback", async (c) => {
	let oauthReqInfo: AuthRequest;
	let clearSessionCookie: string;

	try {
		const result = await validateOAuthState(c.req.raw, c.env.OAUTH_KV);
		oauthReqInfo = result.oauthReqInfo;
		clearSessionCookie = result.clearCookie;
	} catch (error: any) {
		if (error instanceof OAuthError) {
			return error.toResponse();
		}

		console.error("OAuth state validation failed:", error);
		return c.text("Internal server error", 500);
	}

	if (!oauthReqInfo.clientId) {
		return c.text("Invalid OAuth request data", 400);
	}

	const googleError = c.req.query("error");

	if (googleError) {
		return c.text(`Google authorization failed: ${googleError}`, 400);
	}

	const code = c.req.query("code");

	if (!code) {
		return c.text("Missing authorization code", 400);
	}

	const [tokens, googleErrResponse] = await fetchUpstreamAuthToken({
		clientId: c.env.GOOGLE_CLIENT_ID,
		clientSecret: c.env.GOOGLE_CLIENT_SECRET,
		code,
		grantType: "authorization_code",
		redirectUri: new URL("/callback", c.req.url).href,
		upstreamUrl: "https://oauth2.googleapis.com/token",
	});

	if (googleErrResponse) {
		return googleErrResponse;
	}
	if (!tokens) {
		return c.text("Failed to get tokens from Google", 500);
	}

	if (!tokens.refresh_token) {
		return c.text(
			"Google did not provide a refresh token. Revoke this app's access in your Google Account and authorize again.",
			400,
		);
	}

	const accessToken = tokens.access_token;

	const userResponse = await fetch(
		"https://www.googleapis.com/oauth2/v2/userinfo",
		{
			headers: {
				Authorization: `Bearer ${accessToken}`,
			},
		},
	);

	if (!userResponse.ok) {
		console.error(
			"Google user information request failed:",
			await userResponse.text(),
		);

		return c.text("Failed to retrieve Google account information", 500);
	}

	const { id, name, email } = (await userResponse.json()) as {
		id: string;
		name: string;
		email: string;
	};

	if (!id || !name || !email) {
		return c.text("Google account information was incomplete", 500);
	}

	const access = checkAllowlist(email, c.env.ALLOWED_EMAILS, true);
	if (!access.allowed) {
		console.warn("Sign-in refused by allowlist:", access.reason);
		return c.text(allowlistMessage(access.reason), 403);
	}

	const { redirectTo } =
		await c.env.OAUTH_PROVIDER.completeAuthorization({
			metadata: {
				label: name,
			},
			props: {
				accessToken,
				refreshToken: tokens.refresh_token,
				email,
				name,
			} as Props,
			request: oauthReqInfo,
			scope: oauthReqInfo.scope,
			userId: id,
		});

	const headers = new Headers({
		Location: redirectTo,
	});

	if (clearSessionCookie) {
		headers.append("Set-Cookie", clearSessionCookie);
	}

	return new Response(null, {
		status: 302,
		headers,
	});
});

export { app as GoogleHandler };
