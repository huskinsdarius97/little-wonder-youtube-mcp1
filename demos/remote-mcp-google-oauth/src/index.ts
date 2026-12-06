import { env } from "cloudflare:workers";
import OAuthProvider from "@cloudflare/workers-oauth-provider";
import { McpServer } from "@modelcontextprotocol/server";
import { createMcpHandler, getMcpAuthContext } from "agents/mcp/server";
import { z } from "zod";
import type { Props } from "./utils";
import { GoogleHandler } from "./google-handler";
import { allowlistMessage, checkAllowlist, checkPrivacyChange } from "./policy";

const YT_API = "https://www.googleapis.com/youtube/v3";
const YT_ANALYTICS_API = "https://youtubeanalytics.googleapis.com/v2/reports";

type ToolResult = {
	content: { type: "text"; text: string }[];
	isError?: boolean;
};

function ok(data: unknown): ToolResult {
	return { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] };
}

function fail(message: string): ToolResult {
	return { isError: true, content: [{ type: "text", text: message }] };
}

class YouTubeApiError extends Error {
	constructor(
		public status: number,
		message: string,
	) {
		super(message);
	}
}

/** Exchanges the stored refresh token for a fresh Google access token. */
async function refreshGoogleAccessToken(refreshToken: string): Promise<string> {
	const workerEnv = env as unknown as Env;
	const response = await fetch("https://oauth2.googleapis.com/token", {
		method: "POST",
		headers: { "Content-Type": "application/x-www-form-urlencoded" },
		body: new URLSearchParams({
			client_id: workerEnv.GOOGLE_CLIENT_ID,
			client_secret: workerEnv.GOOGLE_CLIENT_SECRET,
			refresh_token: refreshToken,
			grant_type: "refresh_token",
		}),
	});
	if (!response.ok) {
		throw new YouTubeApiError(
			response.status,
			"Google sign-in has expired. Reconnect the Little Wonder Crew connector.",
		);
	}
	const data = (await response.json()) as { access_token?: string };
	if (!data.access_token) {
		throw new YouTubeApiError(500, "Google did not return a new access token.");
	}
	return data.access_token;
}

/**
 * Small Google API client. Retries once with a refreshed token on 401, and
 * never exposes tokens in errors.
 */
function createGoogleClient(props: Props) {
	let accessToken = props.accessToken;

	async function request<T>(url: string, init: RequestInit = {}): Promise<T> {
		const send = (token: string) =>
			fetch(url, {
				...init,
				headers: {
					...(init.headers as Record<string, string> | undefined),
					Authorization: `Bearer ${token}`,
					Accept: "application/json",
				},
			});

		let response = await send(accessToken);
		if (response.status === 401 && props.refreshToken) {
			accessToken = await refreshGoogleAccessToken(props.refreshToken);
			response = await send(accessToken);
		}

		if (!response.ok) {
			let reason = response.statusText;
			try {
				const body = (await response.json()) as {
					error?: { message?: string; errors?: { reason?: string }[] };
				};
				const detail = body.error?.errors?.[0]?.reason;
				reason = [body.error?.message, detail].filter(Boolean).join(" | ") || reason;
			} catch {
				// Body was not JSON; keep the status text.
			}
			throw new YouTubeApiError(response.status, `Google API error ${response.status}: ${reason}`);
		}
		return (await response.json()) as T;
	}

	return {
		get: <T>(path: string, params: Record<string, string>) =>
			request<T>(`${YT_API}/${path}?${new URLSearchParams(params)}`),
		put: <T>(path: string, params: Record<string, string>, body: unknown) =>
			request<T>(`${YT_API}/${path}?${new URLSearchParams(params)}`, {
				method: "PUT",
				headers: { "Content-Type": "application/json" },
				body: JSON.stringify(body),
			}),
		analytics: <T>(params: Record<string, string>) =>
			request<T>(`${YT_ANALYTICS_API}?${new URLSearchParams(params)}`),
	};
}

type GoogleClient = ReturnType<typeof createGoogleClient>;

type ChannelResponse = {
	items?: {
		id: string;
		snippet?: { title?: string; customUrl?: string; publishedAt?: string };
		statistics?: {
			viewCount?: string;
			subscriberCount?: string;
			hiddenSubscriberCount?: boolean;
			videoCount?: string;
		};
		contentDetails?: { relatedPlaylists?: { uploads?: string } };
	}[];
};

type VideoResource = {
	id: string;
	snippet?: {
		title?: string;
		description?: string;
		tags?: string[];
		categoryId?: string;
		publishedAt?: string;
		defaultLanguage?: string;
		defaultAudioLanguage?: string;
	};
	status?: {
		privacyStatus?: string;
		uploadStatus?: string;
		madeForKids?: boolean;
		selfDeclaredMadeForKids?: boolean;
		containsSyntheticMedia?: boolean;
		embeddable?: boolean;
		license?: string;
		publicStatsViewable?: boolean;
		publishAt?: string;
	};
	statistics?: { viewCount?: string; likeCount?: string; commentCount?: string };
	contentDetails?: { duration?: string };
};

type VideoListResponse = { items?: VideoResource[] };

async function getMyChannel(yt: GoogleClient) {
	const data = await yt.get<ChannelResponse>("channels", {
		part: "snippet,statistics,contentDetails",
		mine: "true",
	});
	const channel = data.items?.[0];
	if (!channel) {
		throw new YouTubeApiError(404, "No YouTube channel found for the connected Google account.");
	}
	return channel;
}

function toNumber(value?: string) {
	return value === undefined ? null : Number(value);
}

function summarizeVideo(video: VideoResource) {
	return {
		videoId: video.id,
		title: video.snippet?.title,
		publishedAt: video.snippet?.publishedAt,
		duration: video.contentDetails?.duration,
		privacyStatus: video.status?.privacyStatus,
		madeForKids: video.status?.madeForKids,
		// YouTube echoes the AI label only in write responses; videos.list never returns it.
		aiLabel: video.status?.containsSyntheticMedia ?? "not reported by YouTube on read",
		views: toNumber(video.statistics?.viewCount),
		likes: toNumber(video.statistics?.likeCount),
		comments: toNumber(video.statistics?.commentCount),
		url: `https://www.youtube.com/watch?v=${video.id}`,
	};
}

/** Runs a tool body with the signed-in user's Google client and uniform error handling. */
async function withYouTube(
	props: Props | undefined,
	run: (yt: GoogleClient) => Promise<ToolResult>,
): Promise<ToolResult> {
	if (!props?.accessToken) {
		return fail("Google account is not connected. Complete OAuth authorization first.");
	}
	const access = checkAllowlist(props.email, (env as unknown as Env).ALLOWED_EMAILS, false);
	if (!access.allowed) {
		return fail(allowlistMessage(access.reason));
	}
	try {
		return await run(createGoogleClient(props));
	} catch (error) {
		if (error instanceof YouTubeApiError) {
			if (error.status === 403 && /insufficient|scope|permission/i.test(error.message)) {
				return fail(
					`${error.message}. The connector needs broader YouTube permission: disconnect and reconnect it so Google can ask for the new access.`,
				);
			}
			return fail(error.message);
		}
		return fail(`Unexpected error: ${error instanceof Error ? error.message : String(error)}`);
	}
}

function isoDate(daysAgo: number) {
	const date = new Date(Date.now() - daysAgo * 86_400_000);
	return date.toISOString().slice(0, 10);
}

function createServer() {
	const server = new McpServer({
		name: "Little Wonder Crew YouTube",
		version: "1.3.1",
	});

	const auth = getMcpAuthContext();
	const props = auth?.props as Props | undefined;

	server.registerTool(
		"get_youtube_connection",
		{
			description:
				"Check which Google account is connected to Little Wonder Crew. Never reveals access tokens or refresh tokens.",
			annotations: { readOnlyHint: true },
		},
		async () => {
			if (!props?.accessToken || !props?.refreshToken) {
				return fail("Google account is not connected. Complete OAuth authorization first.");
			}
			const access = checkAllowlist(props.email, (env as unknown as Env).ALLOWED_EMAILS, false);
			if (!access.allowed) {
				return fail(allowlistMessage(access.reason));
			}
			return ok({
				connected: true,
				accountName: props.name,
				accountEmail: props.email,
				youtubeAccess: "OAuth credentials present",
			});
		},
	);

	server.registerTool(
		"list_youtube_videos",
		{
			description:
				"List the newest videos on the connected YouTube channel with privacy, Made for Kids and view, like and comment counts. YouTube does not report the AI label when listing videos; it is confirmed only in update_video's response.",
			inputSchema: z.object({
				maxResults: z.number().int().min(1).max(50).default(10).describe("How many videos to return (1-50)."),
			}),
			annotations: { readOnlyHint: true },
		},
		async ({ maxResults }) =>
			withYouTube(props, async (yt) => {
				const channel = await getMyChannel(yt);
				const uploads = channel.contentDetails?.relatedPlaylists?.uploads;
				if (!uploads) return ok({ channel: channel.snippet?.title, videos: [] });

				const playlist = await yt.get<{ items?: { contentDetails?: { videoId?: string } }[] }>(
					"playlistItems",
					{ part: "contentDetails", playlistId: uploads, maxResults: String(maxResults) },
				);
				const ids = (playlist.items ?? [])
					.map((item) => item.contentDetails?.videoId)
					.filter((id): id is string => Boolean(id));
				if (ids.length === 0) return ok({ channel: channel.snippet?.title, videos: [] });

				const videos = await yt.get<VideoListResponse>("videos", {
					part: "snippet,status,statistics,contentDetails",
					id: ids.join(","),
				});
				return ok({
					channel: channel.snippet?.title,
					videos: (videos.items ?? []).map(summarizeVideo),
				});
			}),
	);

	server.registerTool(
		"get_channel_stats",
		{
			description:
				"Channel totals (subscribers, views, video count) plus YouTube Analytics for a recent window: views, watch minutes, average view duration, likes and subscribers gained or lost, and the top videos in that window.",
			inputSchema: z.object({
				days: z
					.number()
					.int()
					.min(1)
					.max(365)
					.default(28)
					.describe("Size of the analytics window in days, ending 2 days ago (YouTube Analytics lags about 2 days)."),
			}),
			annotations: { readOnlyHint: true },
		},
		async ({ days }) =>
			withYouTube(props, async (yt) => {
				const channel = await getMyChannel(yt);
				const startDate = isoDate(days + 2);
				const endDate = isoDate(2);

				type Report = { columnHeaders?: { name: string }[]; rows?: (string | number)[][] };
				const toObjects = (report: Report) =>
					(report.rows ?? []).map((row) =>
						Object.fromEntries((report.columnHeaders ?? []).map((h, i) => [h.name, row[i]])),
					);

				let analytics: unknown = null;
				let topVideos: unknown[] = [];
				let analyticsNote: string | undefined;
				try {
					const totals = await yt.analytics<Report>({
						ids: "channel==MINE",
						startDate,
						endDate,
						metrics:
							"views,estimatedMinutesWatched,averageViewDuration,likes,subscribersGained,subscribersLost",
					});
					analytics = toObjects(totals)[0] ?? {};
					const top = await yt.analytics<Report>({
						ids: "channel==MINE",
						startDate,
						endDate,
						dimensions: "video",
						metrics: "views,estimatedMinutesWatched,averageViewDuration",
						sort: "-views",
						maxResults: "10",
					});
					topVideos = toObjects(top).map((row) => ({
						...row,
						url: `https://www.youtube.com/watch?v=${row.video}`,
					}));
				} catch (error) {
					analyticsNote =
						error instanceof Error
							? `Analytics unavailable: ${error.message}. Check that the YouTube Analytics API is enabled in Google Cloud.`
							: "Analytics unavailable.";
				}

				const stats = channel.statistics;
				return ok({
					channel: {
						id: channel.id,
						title: channel.snippet?.title,
						handle: channel.snippet?.customUrl,
						subscribers: stats?.hiddenSubscriberCount ? "hidden" : toNumber(stats?.subscriberCount),
						totalViews: toNumber(stats?.viewCount),
						videoCount: toNumber(stats?.videoCount),
					},
					window: { startDate, endDate, days },
					analytics,
					topVideos,
					...(analyticsNote ? { note: analyticsNote } : {}),
				});
			}),
	);

	server.registerTool(
		"update_video",
		{
			description:
				"Change an existing video's details: title, description, tags, category, privacy, Made for Kids and the AI (altered or synthetic content) label. Only the fields you pass change; everything else is kept. The server refuses to make a video public or unlisted: the channel owner publishes in YouTube Studio.",
			inputSchema: z.object({
				videoId: z.string().min(5).describe("The YouTube video ID, e.g. 07w0MNIr3gc."),
				title: z.string().min(1).max(100).optional(),
				description: z.string().max(5000).optional(),
				tags: z.array(z.string().min(1)).max(50).optional().describe("Replaces the whole tag list."),
				categoryId: z.string().optional().describe("27 = Education, 24 = Entertainment, 23 = Comedy."),
				privacyStatus: z.enum(["private", "unlisted", "public"]).optional(),
				madeForKids: z.boolean().optional(),
				containsSyntheticMedia: z
					.boolean()
					.optional()
					.describe("True adds YouTube's 'Altered or synthetic content' (AI) label."),
			}),
			annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true },
		},
		async (input) =>
			withYouTube(props, async (yt) => {
				const current = await yt.get<VideoListResponse>("videos", {
					part: "snippet,status",
					id: input.videoId,
				});
				const video = current.items?.[0];
				if (!video?.snippet || !video.status) {
					return fail(`Video ${input.videoId} was not found on the connected channel.`);
				}

				const wantsSnippet =
					input.title !== undefined ||
					input.description !== undefined ||
					input.tags !== undefined ||
					input.categoryId !== undefined;
				const wantsStatus =
					input.privacyStatus !== undefined ||
					input.madeForKids !== undefined ||
					input.containsSyntheticMedia !== undefined;
				if (!wantsSnippet && !wantsStatus) {
					return fail("Nothing to change: pass at least one field to update.");
				}

				const privacyBlock = checkPrivacyChange(input.privacyStatus, video.status.privacyStatus);
				if (privacyBlock) {
					return fail(privacyBlock);
				}

				const parts: string[] = [];
				const body: Record<string, unknown> = { id: input.videoId };

				if (wantsSnippet) {
					parts.push("snippet");
					const s = video.snippet;
					body.snippet = {
						title: input.title ?? s.title,
						description: input.description ?? s.description ?? "",
						tags: input.tags ?? s.tags ?? [],
						categoryId: input.categoryId ?? s.categoryId,
						...(s.defaultLanguage ? { defaultLanguage: s.defaultLanguage } : {}),
						...(s.defaultAudioLanguage ? { defaultAudioLanguage: s.defaultAudioLanguage } : {}),
					};
				}

				if (wantsStatus) {
					parts.push("status");
					const st = video.status;
					body.status = {
						privacyStatus: input.privacyStatus ?? st.privacyStatus,
						selfDeclaredMadeForKids: input.madeForKids ?? st.selfDeclaredMadeForKids ?? st.madeForKids,
						containsSyntheticMedia: input.containsSyntheticMedia ?? st.containsSyntheticMedia ?? false,
						...(st.embeddable !== undefined ? { embeddable: st.embeddable } : {}),
						...(st.license ? { license: st.license } : {}),
						...(st.publicStatsViewable !== undefined
							? { publicStatsViewable: st.publicStatsViewable }
							: {}),
						...(st.publishAt && (input.privacyStatus ?? st.privacyStatus) === "private"
							? { publishAt: st.publishAt }
							: {}),
					};
				}

				const updated = await yt.put<VideoResource>("videos", { part: parts.join(",") }, body);
				return ok({
					updated: true,
					changedParts: parts,
					video: {
						videoId: updated.id,
						title: updated.snippet?.title ?? video.snippet.title,
						privacyStatus: updated.status?.privacyStatus ?? video.status.privacyStatus,
						madeForKids: updated.status?.selfDeclaredMadeForKids ?? updated.status?.madeForKids,
						containsSyntheticMedia: updated.status?.containsSyntheticMedia,
						tags: updated.snippet?.tags,
						url: `https://www.youtube.com/watch?v=${input.videoId}`,
					},
				});
			}),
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
