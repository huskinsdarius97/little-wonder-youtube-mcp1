
/**
 * Builds Google's OAuth authorization URL.
 */
export function getUpstreamAuthorizeUrl({
  upstreamUrl,
  clientId,
  scope,
  redirectUri,
  state,
  hostedDomain,
}: {
  upstreamUrl: string;
  clientId: string;
  scope: string;
  redirectUri: string;
  state?: string;
  hostedDomain?: string;
}) {
  const upstream = new URL(upstreamUrl);

  upstream.searchParams.set("client_id", clientId);
  upstream.searchParams.set("redirect_uri", redirectUri);
  upstream.searchParams.set("scope", scope);
  upstream.searchParams.set("response_type", "code");
  upstream.searchParams.set("access_type", "offline");
  upstream.searchParams.set("prompt", "consent");
  upstream.searchParams.set("include_granted_scopes", "true");

  if (state) upstream.searchParams.set("state", state);
  if (hostedDomain) upstream.searchParams.set("hd", hostedDomain);

  return upstream.href;
}

/**
 * Exchanges Google's authorization code for OAuth tokens.
 */
export interface GoogleTokenResponse {
  access_token: string;
  refresh_token?: string;
  expires_in?: number;
  token_type?: string;
  scope?: string;
}

export async function fetchUpstreamAuthToken({
  clientId,
  clientSecret,
  code,
  redirectUri,
  upstreamUrl,
  grantType,
}: {
  code: string | undefined;
  upstreamUrl: string;
  clientSecret: string;
  redirectUri: string;
  clientId: string;
  grantType: string;
}): Promise<[GoogleTokenResponse, null] | [null, Response]> {
  if (!code) {
    return [null, new Response("Missing authorization code", {
      status: 400,
    })];
  }

  const response = await fetch(upstreamUrl, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: new URLSearchParams({
      client_id: clientId,
      client_secret: clientSecret,
      code,
      grant_type: grantType,
      redirect_uri: redirectUri,
    }).toString(),
  });

  if (!response.ok) {
    console.error("Google token exchange failed:", await response.text());

    return [null, new Response("Google token exchange failed", {
      status: 500,
    })];
  }

  const body = await response.json() as GoogleTokenResponse;

  if (!body.access_token) {
    return [null, new Response("Missing Google access token", {
      status: 400,
    })];
  }

  return [body, null];
}

/**
 * Encrypted properties passed to the MCP client.
 */
export type Props = {
  name: string;
  email: string;
  accessToken: string;
  refreshToken: string;
};
