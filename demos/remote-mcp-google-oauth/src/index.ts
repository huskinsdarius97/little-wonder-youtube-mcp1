
import { env } from "cloudflare:workers";
import OAuthProvider from "@cloudflare/workers-oauth-provider";
import { McpServer } from "@modelcontextprotocol/server";
import {
	createMcpHandler,
	getMcpAuthContext,
} from "agents/mcp/server";
import type { Props } from "./utils";
import { GoogleHandler } from "./google-handler";

function createServer() {
	const server = new McpServer({
		name: "Little Wonder Crew YouTube",
		version: "1.0.0",
	});

	const auth = getMcpAuthContext();
	const props = auth?.props as Props | undefined;

	server.registerTool(
		"get_youtube_connection",
		{
			description:
				"Check which Google account is connected to Little Wonder Crew. Never reveal access tokens or refresh tokens.",
		},
		async () => {
			if (!props?.accessToken || !props?.refreshToken) {
				return {
					isError: true,
					content: [
						{
							type: "text",
							text: "Google account is not connected. Complete OAuth authorization first.",
						},
					],
				};
			}

			return {
				content: [
					{
						type: "text",
						text: JSON.stringify({
							connected: true,
							accountName: props.name,
							accountEmail: props.email,
							youtubeAccess: "OAuth credentials present",
						}),
					},
				],
			};
		},
	);

	return server;
}

const mcpHandler = createMcpHandler(createServer);

export default new OAuthProvider<Env>({
	apiHandler: {
		fetch(request: Request, env: Env, ctx: ExecutionContext) {
			return mcpHandler(request, env, ctx);
		},
	},
	apiRoute: "/mcp",
	authorizeEndpoint: "/authorize",
	clientRegistrationEndpoint: "/register",
	defaultHandler: GoogleHandler as any,
	tokenEndpoint: "/token",
	resourceMetadata: {
		resource: env.MCP_RESOURCE,
	},
});
